"""M3 - Validación de reglas virtuales contra tráfico benigno y ataques.

Carga las reglas en modo DETECTION, mide falsos positivos sobre un dataset
reproducible y confirma que el ataque dispara la regla esperada. Siempre
restaura el archivo de reglas previo al finalizar.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import requests

from .config import (
    DVWA_PASSWORD,
    DVWA_USERNAME,
    PROXY_BASE_URL,
    VPATCH_RULES_PATH,
)
from .m1_ingest import _login_dvwa
from .m2_generator import generate_rule, generate_rules, render_rules_file
from .models import (
    NormalizedFinding,
    RuleMode,
    ValidationResult,
    ValidationStatus,
    VirtualPatchRule,
)
from .waf_adapter import (
    apply_rules_safely,
    extract_triggered_rule_ids,
    get_audit_log_offset,
    read_audit_log_since,
    reload_nginx,
)

REQUEST_TIMEOUT = 15
DEFAULT_BENIGN_VALUES: tuple[str, ...] = ("1", "test", "usuario")

# ModSecurity escribe la transacción en el audit log de forma asíncrona tras
# responder. Una lectura inmediata puede no ver aún la regla disparada.
AUDIT_LOG_READ_ATTEMPTS = 3
AUDIT_LOG_RETRY_SECONDS = 0.2

# ZAP puede reportar sondas mínimas (por ejemplo "'") que libinjection no
# clasifica como SQLi. Se complementan con cargas canónicas del mismo CWE.
CANONICAL_ATTACK_PROBES: dict[str, tuple[str, ...]] = {
    "89": ("' OR '1'='1", "1' UNION SELECT 1,2--"),
    "79": ("<script>alert(1)</script>",),
}


def build_attack_probes(finding: NormalizedFinding) -> list[str]:
    """Devuelve la sonda de ZAP seguida de cargas canónicas del CWE."""

    probes = [finding.attack]
    for probe in CANONICAL_ATTACK_PROBES.get(finding.cwe_id, ()):
        if probe not in probes:
            probes.append(probe)
    return probes


def _load_benign_dataset(path: Path) -> dict[str, list[dict[str, Any]]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if isinstance(payload, list):
        entries = payload
    elif isinstance(payload, dict):
        entries = payload.get("requests", [])
    else:
        raise ValueError("El dataset benigno debe ser un objeto o una lista JSON.")

    if not isinstance(entries, list):
        raise ValueError("El dataset benigno no contiene una lista 'requests'.")

    index: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_path = entry.get("path")
        if not isinstance(entry_path, str) or not entry_path.strip():
            continue
        index.setdefault(entry_path.strip(), []).append(entry)
    return index


def _default_benign_specs(finding: NormalizedFinding) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    for value in DEFAULT_BENIGN_VALUES:
        if finding.method == "POST":
            data = {finding.param: value}
            data.setdefault("Submit", "Submit")
            specs.append({"method": "POST", "data": data})
        else:
            specs.append(
                {"method": "GET", "params": {finding.param: value}}
            )
    return specs


def _build_benign_specs(
    finding: NormalizedFinding,
    entries: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []

    for entry in entries:
        method = str(entry.get("method") or finding.method).upper()

        cases = entry.get("cases")
        if isinstance(cases, list):
            for case in cases:
                if isinstance(case, dict):
                    specs.append({"method": "POST", "data": dict(case)})
            continue

        param = str(entry.get("param") or finding.param)
        values = entry.get("values")
        if not isinstance(values, list):
            values = []
        extra_params = entry.get("extra_params")
        if not isinstance(extra_params, dict):
            extra_params = {}

        for value in values:
            if method == "POST":
                data = {param: value, **extra_params}
                data.setdefault("Submit", "Submit")
                specs.append({"method": "POST", "data": data})
            else:
                specs.append(
                    {
                        "method": "GET",
                        "params": {param: value, **extra_params},
                    }
                )

    return specs or _default_benign_specs(finding)


def _absolute_url(base_url: str, path: str) -> str:
    normalized_path = path if path.startswith("/") else "/" + path
    return base_url.rstrip("/") + normalized_path


def _send_benign_specs(
    session: requests.Session,
    url: str,
    specs: list[dict[str, Any]],
) -> None:
    for spec in specs:
        if spec.get("method") == "POST":
            session.post(
                url,
                data=spec.get("data", {}),
                timeout=REQUEST_TIMEOUT,
                allow_redirects=True,
            )
        else:
            session.get(
                url,
                params=spec.get("params", {}),
                timeout=REQUEST_TIMEOUT,
                allow_redirects=True,
            )


def _send_attack(
    session: requests.Session,
    proxy_base_url: str,
    finding: NormalizedFinding,
    value: str | None = None,
) -> None:
    payload = finding.attack if value is None else value
    url = _absolute_url(proxy_base_url, finding.path)
    if finding.method == "POST":
        data = {finding.param: payload}
        data.setdefault("Submit", "Submit")
        session.post(
            url,
            data=data,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )
        return
    params = {finding.param: payload}
    params.setdefault("Submit", "Submit")
    session.get(
        url,
        params=params,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=True,
    )


def _count_rule_hits(
    transactions: list[dict],
    rule_id: int,
) -> int:
    return sum(
        1
        for transaction in transactions
        if rule_id in extract_triggered_rule_ids([transaction])
    )


def _detection_rules(
    findings: list[NormalizedFinding],
    rules: list[VirtualPatchRule],
) -> list[VirtualPatchRule]:
    finding_by_id = {finding.finding_id: finding for finding in findings}
    detection: list[VirtualPatchRule] = []

    for rule in sorted(rules, key=lambda item: item.rule_id):
        finding = finding_by_id.get(rule.finding_id)
        if finding is None:
            continue
        detection.append(
            generate_rule(
                finding,
                mode=RuleMode.DETECTION,
                version=rule.version,
                rule_id=rule.rule_id,
            )
        )

    return detection or generate_rules(findings, mode=RuleMode.DETECTION)


def _rejected_results(
    rules: list[VirtualPatchRule],
    detail: str,
    benign_requests: int = 0,
) -> list[ValidationResult]:
    return [
        ValidationResult(
            rule_id=rule.rule_id,
            finding_id=rule.finding_id,
            status=ValidationStatus.REJECTED,
            attack_detected=False,
            false_positives=0,
            benign_requests_sent=benign_requests,
            detail=detail,
        )
        for rule in rules
    ]


def _restore_previous_rules(
    rules_path: Path,
    previous_content: str | None,
) -> None:
    rules_path.parent.mkdir(parents=True, exist_ok=True)
    rules_path.write_text(
        "" if previous_content is None else previous_content,
        encoding="utf-8",
    )


def validate_rules(
    findings: list[NormalizedFinding],
    rules: list[VirtualPatchRule],
    benign_dataset_path: Path,
    proxy_base_url: str = PROXY_BASE_URL,
) -> list[ValidationResult]:
    """Valida reglas con tráfico benigno y ataques a través del WAF proxy."""

    detection_rules = _detection_rules(findings, rules)
    rules_text = render_rules_file(detection_rules)
    findings_by_id = {finding.finding_id: finding for finding in findings}

    previous_content: str | None = None
    if VPATCH_RULES_PATH.exists():
        previous_content = VPATCH_RULES_PATH.read_text(encoding="utf-8")

    results: list[ValidationResult] = []

    try:
        applied, apply_detail = apply_rules_safely(rules_text)
        if not applied:
            return _rejected_results(
                detection_rules,
                f"No se pudieron cargar las reglas de validación: {apply_detail}",
            )

        session = requests.Session()
        try:
            _login_dvwa(
                session,
                proxy_base_url,
                DVWA_USERNAME,
                DVWA_PASSWORD,
            )
        except requests.RequestException as exc:
            return _rejected_results(
                detection_rules,
                f"No se pudo iniciar sesión en DVWA vía proxy: {exc}",
            )

        benign_index = _load_benign_dataset(benign_dataset_path)

        for finding in sorted(
            findings, key=lambda item: item.finding_id
        ):
            rule = next(
                (
                    item
                    for item in detection_rules
                    if item.finding_id == finding.finding_id
                ),
                None,
            )
            if rule is None:
                continue

            benign_specs = _build_benign_specs(
                finding,
                benign_index.get(finding.path, []),
            )
            url = _absolute_url(proxy_base_url, finding.path)

            offset = get_audit_log_offset()
            _send_benign_specs(session, url, benign_specs)
            benign_transactions, new_offset = read_audit_log_since(offset)
            false_positives = _count_rule_hits(
                benign_transactions, rule.rule_id
            )

            for probe in build_attack_probes(finding):
                _send_attack(session, proxy_base_url, finding, probe)

            attack_transactions: list[dict] = []
            attack_detected = False
            for attempt in range(AUDIT_LOG_READ_ATTEMPTS):
                if attempt:
                    time.sleep(AUDIT_LOG_RETRY_SECONDS)
                attack_transactions, _ = read_audit_log_since(new_offset)
                if rule.rule_id in extract_triggered_rule_ids(
                    attack_transactions
                ):
                    attack_detected = True
                    break

            approved = attack_detected and false_positives == 0

            if approved:
                detail = (
                    "Aprobada: ataque detectado y 0 falsos positivos en "
                    f"{len(benign_specs)} peticiones benignas."
                )
            else:
                reasons: list[str] = []
                if false_positives > 0:
                    reasons.append(
                        f"{false_positives} transacción(es) benigna(s) "
                        "dispararon la regla"
                    )
                if not attack_detected:
                    reasons.append("el ataque no disparó la regla")
                detail = "Rechazada: " + "; ".join(reasons) + "."

            results.append(
                ValidationResult(
                    rule_id=rule.rule_id,
                    finding_id=rule.finding_id,
                    status=(
                        ValidationStatus.APPROVED
                        if approved
                        else ValidationStatus.REJECTED
                    ),
                    attack_detected=attack_detected,
                    false_positives=false_positives,
                    benign_requests_sent=len(benign_specs),
                    detail=detail,
                )
            )

        return results

    finally:
        try:
            _restore_previous_rules(VPATCH_RULES_PATH, previous_content)
        except OSError:
            pass
        try:
            reload_nginx()
        except Exception:
            pass


__all__ = ["build_attack_probes", "validate_rules"]
