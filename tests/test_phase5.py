"""Tests de Fase 5: login, sondas canónicas, pipeline y API FastAPI."""

import json
from pathlib import Path

import pytest
import requests
from fastapi.testclient import TestClient

import vpatch.m1_ingest as m1
import vpatch.m3_validator as m3
import vpatch.m4_activator as m4
import vpatch.m5_reporter as m5
import vpatch.pipeline as pipeline
import vpatch.trigger_api as trigger_api
from vpatch.m2_generator import generate_rules
from vpatch.models import (
    NormalizedFinding,
    PatchRecord,
    PatchStateStore,
    PatchStatus,
    RuleMode,
    ValidationResult,
    ValidationStatus,
    VirtualPatchRule,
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
        zap_alert_refs=["101"],
        sample_uri=f"http://192.168.56.103{path}",
    )


SQLI = _finding(
    "89",
    "/dvwa/vulnerabilities/sqli/",
    "id",
    "' OR 1=1--",
    "You have an error in your SQL syntax",
)
SQLI_MINIMAL = _finding(
    "89",
    "/dvwa/vulnerabilities/sqli_blind/",
    "id",
    "'",
)
XSS = _finding(
    "79",
    "/dvwa/vulnerabilities/xss_r/",
    "name",
    "<script>alert(1)</script>",
)

SQLI_PROBES = ["' OR 1=1--", "' OR '1'='1", "1' UNION SELECT 1,2--"]


def _write_dataset(tmp_path: Path, *findings: NormalizedFinding) -> Path:
    requests = []
    for finding in findings:
        requests.append(
            {
                "path": finding.path,
                "method": finding.method,
                "param": finding.param,
                "values": ["1", "2"],
                "extra_params": {"Submit": "Submit"},
            }
        )
    path = tmp_path / "benign.json"
    path.write_text(
        json.dumps({"requests": requests}),
        encoding="utf-8",
    )
    return path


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


class _FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        url: str = "",
        text: str = "",
    ) -> None:
        self.status_code = status_code
        self.url = url
        self.text = text


class _AttackSession:
    """Sesión falsa que distingue sondas de ataque de tráfico benigno."""

    def __init__(
        self,
        attack_statuses: dict[str, int],
        benign_status: int = 200,
    ) -> None:
        self.attack_statuses = attack_statuses
        self.benign_status = benign_status
        self.attack_calls: list[str] = []
        self.calls: list[tuple[str, dict]] = []

    @staticmethod
    def _payload(params, data) -> str:
        if isinstance(params, dict) and "id" in params:
            return str(params["id"])
        if isinstance(params, dict) and "name" in params:
            return str(params["name"])
        if isinstance(data, dict) and "id" in data:
            return str(data["id"])
        if isinstance(data, dict) and "name" in data:
            return str(data["name"])
        return ""

    def get(self, url, params=None, **kwargs):
        value = self._payload(params, None)
        self.calls.append(("GET", {"url": url, "params": params}))
        if value in self.attack_statuses:
            self.attack_calls.append(value)
            return _FakeResponse(self.attack_statuses[value])
        return _FakeResponse(self.benign_status)

    def post(self, url, data=None, **kwargs):
        value = self._payload(None, data)
        self.calls.append(("POST", {"url": url, "data": data}))
        if value in self.attack_statuses:
            self.attack_calls.append(value)
            return _FakeResponse(self.attack_statuses[value])
        return _FakeResponse(self.benign_status)


def _patch_m4(monkeypatch, tmp_path: Path, session: _AttackSession) -> Path:
    rules_path = tmp_path / "vpatch_rules.conf"
    rules_path.write_text("# PREVIO\n", encoding="utf-8")

    def fake_apply(text: str, path: Path = rules_path):
        Path(path).write_text(text, encoding="utf-8")
        return True, "OK"

    monkeypatch.setattr(m4, "apply_rules_safely", fake_apply)
    monkeypatch.setattr(m4, "reload_nginx", lambda: (True, "OK"))
    monkeypatch.setattr(m4, "_login_dvwa", lambda *args, **kwargs: None)
    monkeypatch.setattr(m4.requests, "Session", lambda: session)
    return rules_path


def test_build_attack_probes_for_minimal_zap_payload() -> None:
    assert m3.build_attack_probes(SQLI_MINIMAL) == [
        "'",
        "' OR '1'='1",
        "1' UNION SELECT 1,2--",
    ]
    assert m3.build_attack_probes(XSS) == [
        "<script>alert(1)</script>",
    ]


def test_m3_uses_canonical_probes_when_attack_is_minimal(
    monkeypatch, tmp_path: Path
) -> None:
    rules = generate_rules([SQLI_MINIMAL], mode=RuleMode.DETECTION)
    rule_id = rules[0].rule_id
    session = _AttackSession({probe: 200 for probe in m3.build_attack_probes(SQLI_MINIMAL)})
    dataset = _write_dataset(tmp_path, SQLI_MINIMAL)
    rules_path = tmp_path / "vpatch_rules.conf"
    rules_path.write_text("# PREVIO\n", encoding="utf-8")

    monkeypatch.setattr(m3, "VPATCH_RULES_PATH", rules_path)
    monkeypatch.setattr(m3, "apply_rules_safely", lambda text: (True, "OK"))
    monkeypatch.setattr(m3, "_login_dvwa", lambda *args, **kwargs: None)
    monkeypatch.setattr(m3, "reload_nginx", lambda: (True, "OK"))
    monkeypatch.setattr(m3.requests, "Session", lambda: session)
    monkeypatch.setattr(m3, "get_audit_log_offset", lambda log_path=None: 0)

    reads = [
        ([], 10),
        (
            [
                {
                    "transaction": {
                        "messages": [
                            {"details": {"ruleId": str(rule_id)}}
                        ]
                    }
                }
            ],
            20,
        ),
    ]

    def fake_read(offset, log_path=None):
        return reads.pop(0)

    monkeypatch.setattr(m3, "read_audit_log_since", fake_read)

    results = m3.validate_rules(
        [SQLI_MINIMAL],
        rules,
        dataset,
        proxy_base_url="http://127.0.0.1:8080",
    )

    assert results[0].status is ValidationStatus.APPROVED
    sent = [
        call[1]["params"]["id"]
        for call in session.calls
        if call[0] == "GET" and call[1]["params"].get("id") != "1"
        and call[1]["params"].get("id") != "2"
    ]
    assert sent == m3.build_attack_probes(SQLI_MINIMAL)


def test_m4_accepts_canonical_probe_that_returns_403(
    monkeypatch, tmp_path: Path
) -> None:
    session = _AttackSession(
        {
            "'": 200,
            "' OR '1'='1": 403,
            "1' UNION SELECT 1,2--": 403,
        }
    )
    rules_path = _patch_m4(monkeypatch, tmp_path, session)
    dataset = _write_dataset(tmp_path, SQLI_MINIMAL)
    state_path = tmp_path / "patch_state.json"

    records = m4.activate_and_verify(
        [SQLI_MINIMAL],
        [_approved(SQLI_MINIMAL)],
        dataset,
        state_path,
        rules_path=rules_path,
    )

    assert records[0].status is PatchStatus.ACTIVE
    assert session.attack_calls == ["'", "' OR '1'='1"]


def test_run_patch_pipeline_end_to_end_with_mocked_stages(
    monkeypatch, tmp_path: Path
) -> None:
    session = _AttackSession(
        {probe: 403 for probe in SQLI_PROBES}
    )
    rules_path = _patch_m4(monkeypatch, tmp_path, session)
    dataset = _write_dataset(tmp_path, SQLI)
    state_path = tmp_path / "patch_state.json"
    report_path = tmp_path / "report.json"
    report_path.write_text("{}", encoding="utf-8")

    confirmed = SQLI.model_copy(update={"confirmed": True})

    monkeypatch.setattr(
        pipeline, "parse_zap_report", lambda path: [SQLI]
    )
    monkeypatch.setattr(
        pipeline,
        "confirm_findings",
        lambda findings, target_base_url: ([confirmed], []),
    )
    monkeypatch.setattr(
        pipeline,
        "validate_rules",
        lambda findings, rules, benign, proxy_base_url: [_approved(SQLI)],
    )

    result = pipeline.run_patch_pipeline(
        report_path,
        dataset,
        state_path,
        confirm=True,
        rules_path=rules_path,
    )

    assert result["ingested_count"] == 1
    assert result["confirmed_count"] == 1
    assert result["discarded_count"] == 0
    assert result["rules_generated"] == 1
    assert result["validation_results"][0]["status"] == "approved"
    assert result["patch_records"][0]["status"] == "active"
    assert result["status_report"]["by_status"]["active"] == 1

    stored = m5.load_state(state_path)
    assert stored.patches[SQLI.finding_id].status is PatchStatus.ACTIVE
    assert "deny,status:403,log,auditlog" in rules_path.read_text(
        encoding="utf-8"
    )


class _LoginResponse(_FakeResponse):
    pass


class _LoginCookies:
    def __init__(self) -> None:
        self.values: dict[str, tuple[str, dict]] = {}

    def set(self, name: str, value: str, **kwargs) -> None:
        self.values[name] = (value, kwargs)


class _LoginSession:
    def __init__(self, final_url: str) -> None:
        self.final_url = final_url
        self.cookies = _LoginCookies()
        self.calls: list[tuple[str, str, dict]] = []

    def get(self, url: str, **kwargs) -> _LoginResponse:
        self.calls.append(("GET", url, kwargs))
        return _LoginResponse(
            text="<input type='hidden' name='user_token' value='tok-1'>",
            url=url,
        )

    def post(self, url: str, **kwargs) -> _LoginResponse:
        self.calls.append(("POST", url, kwargs))
        return _LoginResponse(
            text="<html>login</html>",
            url=self.final_url,
        )


def test_login_failure_is_reported_in_confirmation_detail(monkeypatch) -> None:
    session = _LoginSession(
        "http://192.168.56.103/dvwa/login.php"
    )
    monkeypatch.setattr(m1.requests, "Session", lambda: session)

    confirmed, discarded = m1.confirm_findings(
        [SQLI],
        target_base_url="http://192.168.56.103",
    )

    assert confirmed == []
    assert len(discarded) == 1
    assert "No se pudo iniciar sesión" in discarded[0].confirmation_detail
    assert "login.php" in discarded[0].confirmation_detail

    login_post = next(
        call for call in session.calls if call[0] == "POST"
    )
    data = login_post[2]["data"]
    assert data["username"] == "admin"
    assert data["password"] == "admin"
    assert data["Login"] == "Login"
    assert data["user_token"] == "tok-1"


class _CookieSession:
    def __init__(self) -> None:
        self.cookies = requests.cookies.RequestsCookieJar()
        self.cookies.set(
            "PHPSESSID", "abc", domain="192.168.56.103", path="/"
        )
        self.cookies.set(
            "security", "high", domain="192.168.56.103", path="/"
        )
        self.cookies.set(
            "security", "medium", domain="192.168.56.103", path="/dvwa"
        )

    def get(self, url: str, **kwargs) -> _LoginResponse:
        return _LoginResponse(
            text="<input type='hidden' name='user_token' value='tok-1'>",
            url=url,
        )

    def post(self, url: str, **kwargs) -> _LoginResponse:
        return _LoginResponse(
            text="<html>ok</html>",
            url="http://192.168.56.103/dvwa/index.php",
        )


def test_login_clears_duplicate_security_cookies() -> None:
    session = _CookieSession()

    m1._login_dvwa(
        session,
        "http://192.168.56.103",
        "admin",
        "admin",
    )

    security = [
        (cookie.value, cookie.path)
        for cookie in session.cookies
        if cookie.name == "security"
    ]
    assert security == [("low", "/")]


@pytest.fixture
def client(monkeypatch, tmp_path: Path) -> TestClient:
    reports_dir = tmp_path / "zap_reports"
    reports_dir.mkdir()
    state_path = tmp_path / "patch_state.json"
    benign_path = tmp_path / "benign.json"
    benign_path.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(trigger_api, "REPORTS_DIR", reports_dir)
    monkeypatch.setattr(trigger_api, "DEFAULT_STATE", state_path)
    monkeypatch.setattr(trigger_api, "DEFAULT_BENIGN_DATASET", benign_path)

    store = PatchStateStore()
    rule = generate_rules([SQLI], mode=RuleMode.BLOCKING)[0]
    m5.record_patch_transition(
        store, SQLI, rule, PatchStatus.ACTIVE, "activada"
    )
    m5.save_state(store, state_path)

    return TestClient(trigger_api.app)


def test_get_index_contains_apply_button(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "Aplicar parche" in response.text
    assert "Retirar parche" in response.text


def test_ui_retire_uses_delegation_without_blocking_confirm(
    client: TestClient,
) -> None:
    html = client.get("/").text

    assert 'addEventListener("click"' in html
    assert 'closest("button[data-finding-id]")' in html
    assert "window.confirm" not in html
    assert 'button.disabled = true' in html
    assert '"Retirando…"' in html
    assert '"/api/retire/" + encodeURIComponent(findingId)' in html


def test_get_api_status_returns_m5_report(client: TestClient) -> None:
    response = client.get("/api/status")

    assert response.status_code == 200
    payload = response.json()
    assert payload["total_patches"] == 1
    assert payload["by_status"]["active"] == 1
    assert payload["patches"][0]["finding_id"] == SQLI.finding_id


def test_get_api_reports_lists_json_and_xml_only(
    client: TestClient, monkeypatch, tmp_path: Path
) -> None:
    reports_dir = trigger_api.REPORTS_DIR
    (reports_dir / "a.json").write_text("{}", encoding="utf-8")
    (reports_dir / "b.xml").write_text("<xml/>", encoding="utf-8")
    (reports_dir / "c.txt").write_text("ignored", encoding="utf-8")

    response = client.get("/api/reports")

    assert response.status_code == 200
    assert response.json() == {"reports": ["a.json", "b.xml"]}


def test_post_api_apply_with_existing_report(
    client: TestClient, monkeypatch
) -> None:
    report = trigger_api.REPORTS_DIR / "existing.json"
    report.write_text("{}", encoding="utf-8")
    calls: list[tuple] = []

    def fake_pipeline(report_path, benign, state, confirm=True):
        calls.append((report_path, benign, state, confirm))
        return {
            "ingested_count": 1,
            "confirmed_count": 1,
            "discarded_count": 0,
            "patch_records": [],
            "status_report": {"total_patches": 0},
        }

    monkeypatch.setattr(trigger_api, "run_patch_pipeline", fake_pipeline)

    response = client.post(
        "/api/apply",
        data={"report_name": "existing.json", "confirm": "true"},
    )

    assert response.status_code == 200
    assert response.json()["ingested_count"] == 1
    assert calls == [
        (
            report,
            trigger_api.DEFAULT_BENIGN_DATASET,
            trigger_api.DEFAULT_STATE,
            True,
        )
    ]


def test_post_api_apply_with_uploaded_report(
    client: TestClient, monkeypatch
) -> None:
    calls: list[tuple] = []

    def fake_pipeline(report_path, benign, state, confirm=True):
        calls.append((Path(report_path), confirm))
        return {
            "ingested_count": 2,
            "confirmed_count": 2,
            "discarded_count": 0,
            "patch_records": [],
            "status_report": {"total_patches": 0},
        }

    monkeypatch.setattr(trigger_api, "run_patch_pipeline", fake_pipeline)

    response = client.post(
        "/api/apply",
        data={"confirm": "false"},
        files={
            "report_file": (
                "uploaded.xml",
                b"<report/>",
                "application/xml",
            )
        },
    )

    assert response.status_code == 200
    assert response.json()["ingested_count"] == 2
    assert calls == [
        (trigger_api.REPORTS_DIR / "uploaded.xml", False)
    ]
    assert (trigger_api.REPORTS_DIR / "uploaded.xml").read_bytes() == b"<report/>"


def test_post_api_retire_returns_updated_record(
    client: TestClient, monkeypatch
) -> None:
    retired = PatchRecord(
        rule_id=12632,
        finding_id=SQLI.finding_id,
        cwe_id="89",
        method="GET",
        path=SQLI.path,
        param="id",
        zap_alert_refs=["101"],
        version=1,
        status=PatchStatus.RETIRED,
        secrule_text="SecRule ...",
        updated_at="2026-12-08T00:00:00+00:00",
        detail="Vulnerabilidad corregida en código",
    )
    monkeypatch.setattr(
        trigger_api,
        "retire_patch",
        lambda finding_id, state_path: retired,
    )

    response = client.post(f"/api/retire/{SQLI.finding_id}")

    assert response.status_code == 200
    payload = response.json()
    assert payload["finding_id"] == SQLI.finding_id
    assert payload["status"] == "retired"


def test_post_api_retire_missing_returns_404(
    client: TestClient, monkeypatch
) -> None:
    def fake_retire(finding_id, state_path):
        raise m4.PatchNotFoundError("No existe un parche registrado")

    monkeypatch.setattr(trigger_api, "retire_patch", fake_retire)

    response = client.post("/api/retire/does-not-exist")

    assert response.status_code == 404


def test_post_api_retire_validation_error_returns_422(
    client: TestClient, monkeypatch
) -> None:
    def fake_retire(finding_id, state_path):
        VirtualPatchRule(
            rule_id=906682,
            finding_id=SQLI.finding_id,
            cwe_id="89",
            method="GET",
            path=SQLI.path,
            param="id",
            mode=RuleMode.BLOCKING,
            secrule_text="SecRule ...",
        )

    monkeypatch.setattr(trigger_api, "retire_patch", fake_retire)

    response = client.post(f"/api/retire/{SQLI.finding_id}")

    assert response.status_code == 422
    assert "19999" in response.json()["detail"]


def test_post_api_retire_state_error_returns_500(
    client: TestClient, monkeypatch
) -> None:
    def fake_retire(finding_id, state_path):
        raise m4.PatchStateError("No se pudo aplicar la regla")

    monkeypatch.setattr(trigger_api, "retire_patch", fake_retire)

    response = client.post(f"/api/retire/{SQLI.finding_id}")

    assert response.status_code == 500
    assert "No se pudo aplicar la regla" in response.json()["detail"]
