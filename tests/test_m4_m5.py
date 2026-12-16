"""Tests de M4 (activación/rollback) y M5 (estado/reportes) con mocks."""

import json
from pathlib import Path

import pytest

import vpatch.m4_activator as m4
import vpatch.m5_reporter as m5
from vpatch.m2_generator import generate_rule, generate_rules
from vpatch.models import (
    NormalizedFinding,
    PatchRecord,
    PatchStateStore,
    PatchStatus,
    RuleMode,
    ValidationResult,
    ValidationStatus,
    VulnType,
)


def _finding(
    cwe_id: str,
    path: str,
    param: str,
    attack: str,
    evidence: str = "",
) -> NormalizedFinding:
    vuln_type = VulnType.SQLI if cwe_id == "89" else VulnType.XSS
    return NormalizedFinding(
        cwe_id=cwe_id,
        vuln_type=vuln_type,
        method="GET",
        path=path,
        param=param,
        attack=attack,
        evidence=evidence,
        zap_alert_name="test alert",
        zap_alert_refs=["101", "202"],
        sample_uri=f"http://192.168.56.103{path}",
    )


SQLI = _finding(
    "89",
    "/dvwa/vulnerabilities/sqli/",
    "id",
    "' OR 1=1--",
    "You have an error in your SQL syntax",
)
XSS = _finding(
    "79",
    "/dvwa/vulnerabilities/xss_r/",
    "name",
    "<script>alert(1)</script>",
)


def _approved(finding: NormalizedFinding) -> ValidationResult:
    rule = generate_rules([finding], mode=RuleMode.DETECTION)[0]
    return ValidationResult(
        rule_id=rule.rule_id,
        finding_id=finding.finding_id,
        status=ValidationStatus.APPROVED,
        attack_detected=True,
        false_positives=0,
        benign_requests_sent=2,
        detail="Aprobada por M3.",
    )


def _rejected(finding: NormalizedFinding) -> ValidationResult:
    rule = generate_rules([finding], mode=RuleMode.DETECTION)[0]
    return ValidationResult(
        rule_id=rule.rule_id,
        finding_id=finding.finding_id,
        status=ValidationStatus.REJECTED,
        attack_detected=False,
        false_positives=0,
        benign_requests_sent=2,
        detail="Rechazada: el ataque no disparó la regla.",
    )


def _write_dataset(tmp_path: Path) -> Path:
    payload = {
        "requests": [
            {
                "path": SQLI.path,
                "method": "GET",
                "param": "id",
                "values": ["1", "2"],
                "extra_params": {"Submit": "Submit"},
            },
            {
                "path": XSS.path,
                "method": "GET",
                "param": "name",
                "values": ["Juan", "Maria Perez"],
            },
        ]
    }
    path = tmp_path / "benign.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


class _FakeResponse:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


class _FakeSession:
    def __init__(
        self,
        attack: str,
        attack_status: int = 403,
        benign_status: int | list[int] = 200,
    ) -> None:
        self.attack = attack
        self.attack_status = attack_status
        self.benign_status = benign_status
        self.benign_count = 0
        self.calls: list[tuple[str, dict]] = []

    def _is_attack(self, params, data) -> bool:
        values: list[str] = []
        if isinstance(params, dict):
            values.extend(str(value) for value in params.values())
        if isinstance(data, dict):
            values.extend(str(value) for value in data.values())
        return self.attack in values

    def _next_benign_status(self) -> int:
        if isinstance(self.benign_status, list):
            index = min(self.benign_count, len(self.benign_status) - 1)
            status = self.benign_status[index]
            self.benign_count += 1
            return status
        return self.benign_status

    def get(self, url, params=None, **kwargs):
        self.calls.append(("GET", {"url": url, "params": params}))
        if self._is_attack(params, None):
            return _FakeResponse(self.attack_status)
        return _FakeResponse(self._next_benign_status())

    def post(self, url, data=None, **kwargs):
        self.calls.append(("POST", {"url": url, "data": data}))
        if self._is_attack(None, data):
            return _FakeResponse(self.attack_status)
        return _FakeResponse(self._next_benign_status())


def _patch_waf(
    monkeypatch,
    tmp_path: Path,
    session: _FakeSession,
) -> tuple[Path, Path]:
    rules_path = tmp_path / "vpatch_rules.conf"
    rules_path.write_text("# PREVIO\n", encoding="utf-8")

    def fake_apply(text: str, path: Path = rules_path) -> tuple[bool, str]:
        Path(path).write_text(text, encoding="utf-8")
        return True, "OK"

    monkeypatch.setattr(m4, "apply_rules_safely", fake_apply)
    monkeypatch.setattr(m4, "reload_nginx", lambda: (True, "OK"))
    monkeypatch.setattr(m4, "_login_dvwa", lambda *args, **kwargs: None)
    monkeypatch.setattr(m4.requests, "Session", lambda: session)

    return rules_path, tmp_path / "patch_state.json"


def test_activation_success_marks_patch_active(
    monkeypatch, tmp_path: Path
) -> None:
    session = _FakeSession(attack=SQLI.attack, attack_status=403)
    rules_path, state_path = _patch_waf(monkeypatch, tmp_path, session)
    dataset = _write_dataset(tmp_path)

    records = m4.activate_and_verify(
        [SQLI],
        [_approved(SQLI)],
        dataset,
        state_path,
        rules_path=rules_path,
    )

    assert len(records) == 1
    assert records[0].status is PatchStatus.ACTIVE
    assert records[0].version == 1
    assert "Activada y verificada" in records[0].detail

    state = m5.load_state(state_path)
    assert state.patches[SQLI.finding_id].status is PatchStatus.ACTIVE

    content = rules_path.read_text(encoding="utf-8")
    assert "deny,status:403,log,auditlog" in content
    assert str(records[0].rule_id) in content
    assert "pass,log,auditlog" not in content

    # El ataque se envió y después las dos peticiones benignas.
    assert len(session.calls) == 3


def test_activation_rolls_back_when_attack_is_not_blocked(
    monkeypatch, tmp_path: Path
) -> None:
    session = _FakeSession(attack=SQLI.attack, attack_status=200)
    rules_path, state_path = _patch_waf(monkeypatch, tmp_path, session)
    dataset = _write_dataset(tmp_path)

    records = m4.activate_and_verify(
        [SQLI],
        [_approved(SQLI)],
        dataset,
        state_path,
        rules_path=rules_path,
    )

    assert records[0].status is PatchStatus.REVERTED
    assert "Rollback automático" in records[0].detail
    assert "no fue bloqueado" in records[0].detail
    assert rules_path.read_text(encoding="utf-8") == "# PREVIO\n"

    state = m5.load_state(state_path)
    assert state.patches[SQLI.finding_id].status is PatchStatus.REVERTED


def test_activation_rolls_back_when_benign_traffic_is_blocked(
    monkeypatch, tmp_path: Path
) -> None:
    session = _FakeSession(
        attack=SQLI.attack,
        attack_status=403,
        benign_status=403,
    )
    rules_path, state_path = _patch_waf(monkeypatch, tmp_path, session)
    dataset = _write_dataset(tmp_path)

    records = m4.activate_and_verify(
        [SQLI],
        [_approved(SQLI)],
        dataset,
        state_path,
        rules_path=rules_path,
    )

    assert records[0].status is PatchStatus.REVERTED
    assert "benigna" in records[0].detail
    assert rules_path.read_text(encoding="utf-8") == "# PREVIO\n"

    state = m5.load_state(state_path)
    assert state.patches[SQLI.finding_id].status is PatchStatus.REVERTED


def test_rejected_validation_is_never_activated(
    monkeypatch, tmp_path: Path
) -> None:
    session = _FakeSession(attack=SQLI.attack)
    rules_path, state_path = _patch_waf(monkeypatch, tmp_path, session)
    dataset = _write_dataset(tmp_path)

    records = m4.activate_and_verify(
        [SQLI],
        [_rejected(SQLI)],
        dataset,
        state_path,
        rules_path=rules_path,
    )

    assert records[0].status is PatchStatus.REJECTED
    assert rules_path.read_text(encoding="utf-8") == "# PREVIO\n"
    assert session.calls == []

    state = m5.load_state(state_path)
    assert state.patches[SQLI.finding_id].status is PatchStatus.REJECTED


def test_retire_patch_marks_retired_and_removes_rule(
    monkeypatch, tmp_path: Path
) -> None:
    session = _FakeSession(attack=SQLI.attack, attack_status=403)
    rules_path, state_path = _patch_waf(monkeypatch, tmp_path, session)
    dataset = _write_dataset(tmp_path)

    records = m4.activate_and_verify(
        [SQLI],
        [_approved(SQLI)],
        dataset,
        state_path,
        rules_path=rules_path,
    )
    rule_id = records[0].rule_id
    assert str(rule_id) in rules_path.read_text(encoding="utf-8")

    retired = m4.retire_patch(
        SQLI.finding_id,
        state_path,
        rules_path=rules_path,
        reason="Corregido en el código de la aplicación",
    )

    assert retired.status is PatchStatus.RETIRED
    assert retired.detail == "Corregido en el código de la aplicación"
    assert str(rule_id) not in rules_path.read_text(encoding="utf-8")

    state = m5.load_state(state_path)
    assert state.patches[SQLI.finding_id].status is PatchStatus.RETIRED


def test_versioning_increments_on_change_and_reactivation() -> None:
    store = PatchStateStore()
    rule_v1 = generate_rules([SQLI], mode=RuleMode.BLOCKING)[0]

    first = m5.record_patch_transition(
        store, SQLI, rule_v1, PatchStatus.ACTIVE, "primera activación"
    )
    assert first.version == 1

    same = m5.record_patch_transition(
        store, SQLI, rule_v1, PatchStatus.ACTIVE, "reverificación"
    )
    assert same.version == 1

    reverted = m5.record_patch_transition(
        store, SQLI, rule_v1, PatchStatus.REVERTED, "rollback"
    )
    assert reverted.version == 1

    reactivated = m5.record_patch_transition(
        store, SQLI, rule_v1, PatchStatus.ACTIVE, "reactivación"
    )
    assert reactivated.version == 2

    rule_v2 = generate_rule(
        SQLI,
        mode=RuleMode.BLOCKING,
        version=2,
        rule_id=rule_v1.rule_id,
    )
    changed = m5.record_patch_transition(
        store, SQLI, rule_v2, PatchStatus.ACTIVE, "regla modificada"
    )
    assert changed.version == 3


def test_generate_status_report_includes_traceability_and_writes_json(
    tmp_path: Path,
) -> None:
    store = PatchStateStore()
    rule = generate_rules([SQLI], mode=RuleMode.BLOCKING)[0]
    m5.record_patch_transition(
        store, SQLI, rule, PatchStatus.ACTIVE, "activada"
    )

    out_path = tmp_path / "report.json"
    report = m5.generate_status_report(store, out_path)

    assert report["total_patches"] == 1
    assert report["by_status"] == {
        "active": 1,
        "rejected": 0,
        "reverted": 0,
        "retired": 0,
    }
    patch = report["patches"][0]
    assert patch["finding_id"] == SQLI.finding_id
    assert patch["rule_id"] == rule.rule_id
    assert patch["zap_alert_refs"] == ["101", "202"]
    assert patch["version"] == 1
    assert patch["status"] == "active"
    assert patch["detail"] == "activada"
    assert "deny,status:403,log,auditlog" in patch["secrule_text"]

    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert written == report


def test_load_save_state_roundtrip_is_atomic_and_preserves_records(
    tmp_path: Path,
) -> None:
    store = PatchStateStore()
    rule = generate_rules([SQLI], mode=RuleMode.BLOCKING)[0]
    m5.record_patch_transition(
        store, SQLI, rule, PatchStatus.ACTIVE, "activada"
    )

    state_path = tmp_path / "patch_state.json"
    m5.save_state(store, state_path)

    loaded = m5.load_state(state_path)
    assert loaded == store

    # No deben quedar archivos temporales tras la escritura atómica.
    leftovers = list(tmp_path.glob("*.tmp"))
    assert leftovers == []


def test_activation_xss_s_post_sends_full_form_data(
    monkeypatch, tmp_path: Path
) -> None:
    stored = NormalizedFinding(
        cwe_id="79",
        vuln_type=VulnType.XSS,
        method="POST",
        path="/dvwa/vulnerabilities/xss_s/",
        param="mtxMessage",
        attack="<script>alert(1)</script>",
        zap_alert_name="test alert",
        zap_alert_refs=["101"],
        sample_uri="http://192.168.56.103/dvwa/vulnerabilities/xss_s/",
    )
    session = _FakeSession(attack=stored.attack, attack_status=403)
    rules_path, state_path = _patch_waf(monkeypatch, tmp_path, session)
    dataset = _write_dataset(tmp_path)

    records = m4.activate_and_verify(
        [stored],
        [_approved(stored)],
        dataset,
        state_path,
        rules_path=rules_path,
    )

    assert records[0].status is PatchStatus.ACTIVE
    attack_call = next(
        call
        for call in session.calls
        if call[0] == "POST"
        and call[1]["data"].get("mtxMessage") == stored.attack
    )
    data = attack_call[1]["data"]
    assert data["btnSign"] == "Sign Guestbook"
    assert data["txtName"] == "Juan"


def test_retire_patch_with_legacy_rule_ids_uses_persisted_secrule_text(
    monkeypatch, tmp_path: Path
) -> None:
    rules_path = tmp_path / "vpatch_rules.conf"
    state_path = tmp_path / "patch_state.json"

    legacy_sqli = PatchRecord(
        rule_id=902632,
        finding_id=SQLI.finding_id,
        cwe_id="89",
        method="GET",
        path=SQLI.path,
        param=SQLI.param,
        zap_alert_refs=["101", "202"],
        version=1,
        status=PatchStatus.ACTIVE,
        secrule_text=(
            'SecRule REQUEST_FILENAME "@streq /dvwa/vulnerabilities/sqli/" '
            '"id:902632,phase:2,deny,status:403,log,auditlog,chain"\n'
            'SecRule ARGS:id "@detectSQLi" "t:none,t:lowercase"'
        ),
        updated_at="2026-12-08T00:00:00+00:00",
        detail="legacy",
    )
    legacy_xss = PatchRecord(
        rule_id=906682,
        finding_id=XSS.finding_id,
        cwe_id="79",
        method="GET",
        path=XSS.path,
        param=XSS.param,
        zap_alert_refs=["101", "202"],
        version=1,
        status=PatchStatus.ACTIVE,
        secrule_text=(
            'SecRule REQUEST_FILENAME "@streq /dvwa/vulnerabilities/xss_r/" '
            '"id:906682,phase:2,deny,status:403,log,auditlog,chain"\n'
            'SecRule ARGS:name "@detectXSS" "t:none,t:lowercase"'
        ),
        updated_at="2026-12-08T00:00:00+00:00",
        detail="legacy",
    )
    store = PatchStateStore(
        patches={
            legacy_sqli.finding_id: legacy_sqli,
            legacy_xss.finding_id: legacy_xss,
        }
    )
    m5.save_state(store, state_path)
    rules_path.write_text(
        legacy_sqli.secrule_text + "\n\n" + legacy_xss.secrule_text + "\n",
        encoding="utf-8",
    )

    applied_texts: list[str] = []

    def fake_apply(text: str, path: Path = rules_path) -> tuple[bool, str]:
        applied_texts.append(text)
        Path(path).write_text(text, encoding="utf-8")
        return True, "OK"

    monkeypatch.setattr(m4, "apply_rules_safely", fake_apply)

    retired = m4.retire_patch(
        SQLI.finding_id,
        state_path,
        rules_path=rules_path,
        reason="Limpieza de parche heredado",
    )

    assert retired.status is PatchStatus.RETIRED
    content = rules_path.read_text(encoding="utf-8")
    assert "Total de reglas: 1" in content
    assert "id:902632" not in content
    assert "id:906682" in content
    assert "SecRule ARGS:name" in content
    assert applied_texts and "Total de reglas: 1" in applied_texts[0]

    loaded = m5.load_state(state_path)
    assert loaded.patches[SQLI.finding_id].status is PatchStatus.RETIRED
    assert loaded.patches[XSS.finding_id].status is PatchStatus.ACTIVE

    retired_xss = m4.retire_patch(
        XSS.finding_id,
        state_path,
        rules_path=rules_path,
        reason="Limpieza de parche heredado",
    )

    assert retired_xss.status is PatchStatus.RETIRED
    content = rules_path.read_text(encoding="utf-8")
    assert "Total de reglas: 0" in content
    assert "id:906682" not in content
