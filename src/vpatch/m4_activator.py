"""M4 - Activación en tiempo real, verificación y rollback de parches.

Solo se activan reglas previamente aprobadas por M3. Cada activación se
verifica contra DVWA a través del WAF: el ataque debe devolver HTTP 403 y
ninguna petición benigna del dataset debe ser bloqueada. Si la verificación
falla, se restaura el archivo de reglas anterior y el parche se marca como
``REVERTED``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import requests

from .config import (
    DVWA_PASSWORD,
    DVWA_USERNAME,
    PROXY_BASE_URL,
    VPATCH_RULES_PATH,
)
from .m1_ingest import _login_dvwa, build_post_data
from .m2_generator import compute_rule_id, generate_rule, render_rules_text
from .m3_validator import (
    _absolute_url,
    _build_benign_specs,
    _load_benign_dataset,
    build_attack_probes,
)
from .m5_reporter import (
    _utc_now_iso,
    load_state,
    record_patch_transition,
    save_state,
)
from .models import (
    NormalizedFinding,
    PatchRecord,
    PatchStateStore,
    PatchStatus,
    RuleMode,
    ValidationResult,
    ValidationStatus,
    VirtualPatchRule,
)
from .waf_adapter import apply_rules_safely, reload_nginx

REQUEST_TIMEOUT = 15


class PatchNotFoundError(ValueError):
    """No existe un parche registrado con el ``finding_id`` solicitado."""


class PatchStateError(ValueError):
    """Fallo al aplicar o persistir el estado de un parche."""


def _rules_text_from_records(
    records: list[PatchRecord],
    candidate: VirtualPatchRule | None = None,
) -> str:
    """Reconstruye el archivo usando el ``secrule_text`` ya persistido.

    Los registros heredados pueden tener un ``rule_id`` de un rango anterior;
    no se revalidan como reglas nuevas para no bloquear su activación/retiro.
    """

    entries = [
        (record.rule_id, record.secrule_text)
        for record in records
    ]
    if candidate is not None:
        entries.append((candidate.rule_id, candidate.secrule_text))
    return render_rules_text(entries)


def _active_rules_text(
    store: PatchStateStore,
    exclude_finding_id: str,
    candidate: VirtualPatchRule | None = None,
) -> str:
    active_records = [
        record
        for record in store.patches.values()
        if record.status is PatchStatus.ACTIVE
        and record.finding_id != exclude_finding_id
    ]
    return _rules_text_from_records(active_records, candidate)


def _restore_rules_file(
    rules_path: Path,
    previous_content: str | None,
) -> None:
    rules_path.parent.mkdir(parents=True, exist_ok=True)
    rules_path.write_text(
        "" if previous_content is None else previous_content,
        encoding="utf-8",
    )


def _send_attack(
    session: requests.Session,
    proxy_base_url: str,
    finding: NormalizedFinding,
    value: str | None = None,
) -> Any:
    payload = finding.attack if value is None else value
    url = _absolute_url(proxy_base_url, finding.path)
    if finding.method == "POST":
        return session.post(
            url,
            data=build_post_data(finding, payload),
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )
    params = {finding.param: payload}
    params.setdefault("Submit", "Submit")
    return session.get(
        url,
        params=params,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=True,
    )


def _send_benign_spec(
    session: requests.Session,
    url: str,
    spec: dict[str, Any],
) -> Any:
    if spec.get("method") == "POST":
        return session.post(
            url,
            data=spec.get("data", {}),
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )
    return session.get(
        url,
        params=spec.get("params", {}),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=True,
    )


def _verify_candidate(
    session: requests.Session,
    proxy_base_url: str,
    finding: NormalizedFinding,
    benign_specs: list[dict[str, Any]],
) -> tuple[bool, str]:
    """Comprueba bloqueo del ataque y ausencia de falsos positivos."""

    url = _absolute_url(proxy_base_url, finding.path)
    probes = build_attack_probes(finding)
    try:
        attack_blocked = False
        attack_statuses: list[int] = []
        for probe in probes:
            attack_response = _send_attack(
                session, proxy_base_url, finding, probe
            )
            attack_statuses.append(attack_response.status_code)
            if attack_response.status_code == 403:
                attack_blocked = True
                break

        if not attack_blocked:
            statuses = ", ".join(str(code) for code in attack_statuses)
            return (
                False,
                "el ataque no fue bloqueado: ninguna de las "
                f"{len(probes)} sondas fue bloqueada "
                f"(HTTP observados: {statuses}; se esperaba 403)",
            )

        for spec in benign_specs:
            benign_response = _send_benign_spec(session, url, spec)
            if benign_response.status_code == 403:
                return (
                    False,
                    "una petición benigna fue bloqueada con HTTP 403",
                )
    except requests.RequestException as exc:
        return False, f"error de red durante la verificación: {exc}"

    return (
        True,
        "al menos una sonda de ataque fue bloqueada con HTTP 403 y "
        f"{len(benign_specs)} peticiones benignas sin bloqueo",
    )


def _blocking_rule_for_record(
    finding: NormalizedFinding,
    rule_id: int,
    existing: PatchRecord | None,
) -> VirtualPatchRule:
    version = existing.version if existing is not None else 1
    if existing is not None and existing.status is not PatchStatus.ACTIVE:
        version = existing.version + 1

    rule = generate_rule(
        finding,
        mode=RuleMode.BLOCKING,
        version=version,
        rule_id=rule_id,
    )

    if (
        existing is not None
        and existing.status is PatchStatus.ACTIVE
        and existing.secrule_text != rule.secrule_text
    ):
        version += 1
        rule = generate_rule(
            finding,
            mode=RuleMode.BLOCKING,
            version=version,
            rule_id=rule_id,
        )
    return rule


def _record_rejected(
    store: PatchStateStore,
    finding: NormalizedFinding,
    validation: ValidationResult | None,
) -> PatchRecord:
    existing = store.patches.get(finding.finding_id)
    if validation is not None:
        rule_id = validation.rule_id
    elif existing is not None:
        rule_id = existing.rule_id
    else:
        rule_id = compute_rule_id(finding.finding_id)
    rule = _blocking_rule_for_record(finding, rule_id, existing)
    detail = (
        validation.detail
        if validation is not None and validation.detail
        else "Rechazada por M3; no se activa."
    )
    return record_patch_transition(
        store,
        finding,
        rule,
        PatchStatus.REJECTED,
        detail,
    )


def activate_and_verify(
    findings: list[NormalizedFinding],
    validation_results: list[ValidationResult],
    benign_dataset_path: Path,
    state_path: Path,
    rules_path: Path = VPATCH_RULES_PATH,
    proxy_base_url: str = PROXY_BASE_URL,
) -> list[PatchRecord]:
    """Activa los parches aprobados, verificándolos y revirtiendo si fallan."""

    store = load_state(state_path)
    validations = {
        result.finding_id: result for result in validation_results
    }
    ordered = sorted(findings, key=lambda item: item.finding_id)
    records: list[PatchRecord] = []

    approved = [
        finding
        for finding in ordered
        if (
            validations.get(finding.finding_id) is not None
            and validations[finding.finding_id].status
            is ValidationStatus.APPROVED
        )
    ]

    session: requests.Session | None = None
    login_error = ""
    if approved:
        session = requests.Session()
        try:
            _login_dvwa(
                session,
                proxy_base_url,
                DVWA_USERNAME,
                DVWA_PASSWORD,
            )
        except requests.RequestException as exc:
            login_error = str(exc)

    benign_index: dict[str, list[dict[str, Any]]] | None = None
    if approved and not login_error:
        benign_index = _load_benign_dataset(benign_dataset_path)

    try:
        for finding in ordered:
            validation = validations.get(finding.finding_id)

            if validation is None:
                records.append(_record_rejected(store, finding, None))
                save_state(store, state_path)
                continue

            if validation.status is ValidationStatus.REJECTED:
                records.append(
                    _record_rejected(store, finding, validation)
                )
                save_state(store, state_path)
                continue

            existing = store.patches.get(finding.finding_id)
            rule = _blocking_rule_for_record(
                finding,
                validation.rule_id,
                existing,
            )

            if login_error or session is None or benign_index is None:
                records.append(
                    record_patch_transition(
                        store,
                        finding,
                        rule,
                        PatchStatus.REVERTED,
                        "Rollback automático: no se pudo iniciar sesión "
                        f"en DVWA vía proxy ({login_error or 'sin sesión'}).",
                    )
                )
                save_state(store, state_path)
                continue

            previous_content: str | None = None
            if Path(rules_path).exists():
                previous_content = Path(rules_path).read_text(
                    encoding="utf-8"
                )

            rules_text = _active_rules_text(
                store,
                exclude_finding_id=finding.finding_id,
                candidate=rule,
            )
            applied, apply_detail = apply_rules_safely(
                rules_text, rules_path
            )
            if not applied:
                records.append(
                    record_patch_transition(
                        store,
                        finding,
                        rule,
                        PatchStatus.REVERTED,
                        (
                            "Rollback automático: no se pudieron aplicar "
                            f"las reglas ({apply_detail})."
                        ),
                    )
                )
                save_state(store, state_path)
                continue

            benign_specs = _build_benign_specs(
                finding,
                benign_index.get(finding.path, []),
            )
            verified, verify_detail = _verify_candidate(
                session,
                proxy_base_url,
                finding,
                benign_specs,
            )

            if not verified:
                try:
                    _restore_rules_file(rules_path, previous_content)
                    reload_nginx()
                except Exception as exc:  # noqa: BLE001
                    verify_detail = (
                        f"{verify_detail}; además falló la restauración: {exc}"
                    )
                records.append(
                    record_patch_transition(
                        store,
                        finding,
                        rule,
                        PatchStatus.REVERTED,
                        f"Rollback automático: {verify_detail}.",
                    )
                )
                save_state(store, state_path)
                continue

            records.append(
                record_patch_transition(
                    store,
                    finding,
                    rule,
                    PatchStatus.ACTIVE,
                    f"Activada y verificada: {verify_detail}.",
                )
            )
            save_state(store, state_path)

        return records

    finally:
        save_state(store, state_path)


def retire_patch(
    finding_id: str,
    state_path: Path,
    rules_path: Path = VPATCH_RULES_PATH,
    reason: str = "Vulnerabilidad corregida en código",
) -> PatchRecord:
    """Retira un parche y reconstruye el archivo solo con parches activos."""

    store = load_state(state_path)
    existing = store.patches.get(finding_id)
    if existing is None:
        raise PatchNotFoundError(
            f"No existe un parche registrado para finding_id={finding_id!r}"
        )

    remaining = [
        record
        for record in store.patches.values()
        if record.status is PatchStatus.ACTIVE
        and record.finding_id != finding_id
    ]
    rules_text = _rules_text_from_records(remaining)

    applied, apply_detail = apply_rules_safely(rules_text, rules_path)
    if not applied:
        raise PatchStateError(
            "No se pudo retirar el parche: "
            f"fallo al aplicar las reglas ({apply_detail})"
        )

    retired = existing.model_copy(
        update={
            "status": PatchStatus.RETIRED,
            "updated_at": _utc_now_iso(),
            "detail": reason,
        }
    )
    store.patches[finding_id] = retired
    save_state(store, state_path)
    return retired


__all__ = [
    "activate_and_verify",
    "retire_patch",
    "PatchNotFoundError",
    "PatchStateError",
]
