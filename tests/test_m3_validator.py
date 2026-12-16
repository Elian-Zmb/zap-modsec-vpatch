"""Tests de M3: parsing del audit log y validación con mocks."""

import json
from pathlib import Path

import pytest

import vpatch.m3_validator as m3
import vpatch.waf_adapter as waf_adapter
from vpatch.m2_generator import generate_rules
from vpatch.models import (
    NormalizedFinding,
    RuleMode,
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
        zap_alert_refs=["1"],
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


def _transaction(rule_ids: list[int]) -> dict:
    return {
        "transaction": {
            "messages": [
                {"details": {"ruleId": str(rule_id)}} for rule_id in rule_ids
            ]
        }
    }


class _FakeSession:
    def __init__(self) -> None:
        self.get_calls: list[tuple] = []
        self.post_calls: list[tuple] = []

    def get(self, url, **kwargs):
        self.get_calls.append((url, kwargs))

    def post(self, url, **kwargs):
        self.post_calls.append((url, kwargs))


@pytest.fixture
def benign_dataset(tmp_path: Path) -> Path:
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


def _patch_common(monkeypatch, tmp_path: Path, fake_session):
    rules_path = tmp_path / "vpatch_rules.conf"
    rules_path.write_text("# PREVIO\n", encoding="utf-8")

    monkeypatch.setattr(m3, "VPATCH_RULES_PATH", rules_path)
    monkeypatch.setattr(m3, "apply_rules_safely", lambda text: (True, "OK"))
    monkeypatch.setattr(m3, "_login_dvwa", lambda *args, **kwargs: None)
    monkeypatch.setattr(m3, "reload_nginx", lambda: (True, "OK"))
    monkeypatch.setattr(m3.requests, "Session", lambda: fake_session)
    # Los reintentos de lectura del audit log no deben dormir en tests.
    monkeypatch.setattr(m3.time, "sleep", lambda _seconds: None)
    return rules_path


def _queue_reads(monkeypatch, responses):
    queue = list(responses)

    def fake_read(offset, log_path=None):
        transactions, new_offset = queue.pop(0)
        return transactions, new_offset

    monkeypatch.setattr(m3, "read_audit_log_since", fake_read)
    monkeypatch.setattr(m3, "get_audit_log_offset", lambda log_path=None: 0)


def test_read_audit_log_since_parses_json_and_skips_malformed(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    first = json.dumps(_transaction([10001]))
    second = json.dumps(_transaction([10002, 10003]))
    log.write_text(
        first + "\n"
        "\n"
        "{ not valid json\n"
        + second + "\n",
        encoding="utf-8",
    )

    transactions, new_offset = waf_adapter.read_audit_log_since(0, log)

    assert len(transactions) == 2
    assert new_offset == log.stat().st_size
    assert waf_adapter.extract_triggered_rule_ids(transactions) == {
        10001,
        10002,
        10003,
    }


def test_read_audit_log_since_respects_offset(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    first = json.dumps(_transaction([10001]))
    second = json.dumps(_transaction([10002]))
    log.write_text(first + "\n" + second + "\n", encoding="utf-8")

    offset = len(first.encode("utf-8")) + 1
    transactions, new_offset = waf_adapter.read_audit_log_since(offset, log)

    assert waf_adapter.extract_triggered_rule_ids(transactions) == {10002}
    assert new_offset == log.stat().st_size


def test_validate_rules_approves_when_attack_detected_without_false_positives(
    monkeypatch, tmp_path: Path, benign_dataset: Path
) -> None:
    rules = generate_rules([SQLI], mode=RuleMode.DETECTION)
    rule_id = rules[0].rule_id
    session = _FakeSession()
    _patch_common(monkeypatch, tmp_path, session)
    _queue_reads(
        monkeypatch,
        [
            ([], 10),
            ([_transaction([rule_id])], 20),
        ],
    )

    results = m3.validate_rules(
        [SQLI],
        rules,
        benign_dataset,
        proxy_base_url="http://127.0.0.1:8080",
    )

    assert len(results) == 1
    result = results[0]
    assert result.status is ValidationStatus.APPROVED
    assert result.attack_detected is True
    assert result.false_positives == 0
    assert result.benign_requests_sent == 2
    assert result.rule_id == rule_id
    assert session.get_calls
    assert session.post_calls == []


def test_validate_rules_rejects_on_false_positive(
    monkeypatch, tmp_path: Path, benign_dataset: Path
) -> None:
    rules = generate_rules([SQLI], mode=RuleMode.DETECTION)
    rule_id = rules[0].rule_id
    session = _FakeSession()
    _patch_common(monkeypatch, tmp_path, session)
    _queue_reads(
        monkeypatch,
        [
            (
                [_transaction([rule_id]), _transaction([rule_id])],
                10,
            ),
            ([_transaction([rule_id])], 20),
        ],
    )

    results = m3.validate_rules(
        [SQLI],
        rules,
        benign_dataset,
        proxy_base_url="http://127.0.0.1:8080",
    )

    result = results[0]
    assert result.status is ValidationStatus.REJECTED
    assert result.attack_detected is True
    assert result.false_positives == 2
    assert "falso" in result.detail.lower() or "benigna" in result.detail.lower()


def test_validate_rules_rejects_when_attack_is_not_detected(
    monkeypatch, tmp_path: Path, benign_dataset: Path
) -> None:
    rules = generate_rules([SQLI], mode=RuleMode.DETECTION)
    session = _FakeSession()
    _patch_common(monkeypatch, tmp_path, session)
    _queue_reads(
        monkeypatch,
        [
            ([], 10),
            ([], 20),
            ([], 30),
            ([], 40),
        ],
    )

    results = m3.validate_rules(
        [SQLI],
        rules,
        benign_dataset,
        proxy_base_url="http://127.0.0.1:8080",
    )

    result = results[0]
    assert result.status is ValidationStatus.REJECTED
    assert result.attack_detected is False
    assert result.false_positives == 0
    assert "no dispar" in result.detail.lower()


def test_validate_rules_retries_audit_log_read_until_rule_appears(
    monkeypatch, tmp_path: Path, benign_dataset: Path
) -> None:
    rules = generate_rules([SQLI], mode=RuleMode.DETECTION)
    rule_id = rules[0].rule_id
    session = _FakeSession()
    _patch_common(monkeypatch, tmp_path, session)
    _queue_reads(
        monkeypatch,
        [
            ([], 10),
            ([], 20),
            ([_transaction([rule_id])], 30),
        ],
    )

    results = m3.validate_rules(
        [SQLI],
        rules,
        benign_dataset,
        proxy_base_url="http://127.0.0.1:8080",
    )

    result = results[0]
    assert result.status is ValidationStatus.APPROVED
    assert result.attack_detected is True
    assert result.false_positives == 0


def test_validate_rules_renders_detection_mode_even_for_blocking_input(
    monkeypatch, tmp_path: Path, benign_dataset: Path
) -> None:
    rules = generate_rules([SQLI], mode=RuleMode.BLOCKING)
    session = _FakeSession()
    _patch_common(monkeypatch, tmp_path, session)

    captured: dict[str, str] = {}

    def fake_apply(text: str) -> tuple[bool, str]:
        captured["text"] = text
        return True, "OK"

    monkeypatch.setattr(m3, "apply_rules_safely", fake_apply)
    _queue_reads(
        monkeypatch,
        [
            ([], 10),
            ([_transaction([rules[0].rule_id])], 20),
        ],
    )

    m3.validate_rules(
        [SQLI],
        rules,
        benign_dataset,
        proxy_base_url="http://127.0.0.1:8080",
    )

    assert "pass,log,auditlog" in captured["text"]
    assert "deny,status:403" not in captured["text"]


def test_validate_rules_restores_previous_rules_in_finally(
    monkeypatch, tmp_path: Path, benign_dataset: Path
) -> None:
    rules = generate_rules([SQLI], mode=RuleMode.DETECTION)
    session = _FakeSession()
    rules_path = _patch_common(monkeypatch, tmp_path, session)
    _queue_reads(
        monkeypatch,
        [
            ([], 10),
            ([_transaction([rules[0].rule_id])], 20),
        ],
    )

    m3.validate_rules(
        [SQLI],
        rules,
        benign_dataset,
        proxy_base_url="http://127.0.0.1:8080",
    )

    assert rules_path.read_text(encoding="utf-8") == "# PREVIO\n"


def test_apply_rules_safely_restores_previous_file_when_nginx_test_fails(
    monkeypatch, tmp_path: Path
) -> None:
    rules_path = tmp_path / "vpatch_rules.conf"
    rules_path.write_text("# ORIGINAL\n", encoding="utf-8")

    monkeypatch.setattr(
        waf_adapter,
        "test_nginx_config",
        lambda: (False, "syntax error"),
    )
    reload_calls: list[bool] = []
    monkeypatch.setattr(
        waf_adapter,
        "reload_nginx",
        lambda: (reload_calls.append(True) or (True, "OK")),
    )

    ok, detail = waf_adapter.apply_rules_safely(
        "# NUEVAS REGLAS\n", rules_path
    )

    assert ok is False
    assert "syntax error" in detail
    assert rules_path.read_text(encoding="utf-8") == "# ORIGINAL\n"
    assert reload_calls == []


def test_apply_rules_safely_restores_when_reload_fails(
    monkeypatch, tmp_path: Path
) -> None:
    rules_path = tmp_path / "vpatch_rules.conf"
    rules_path.write_text("# ORIGINAL\n", encoding="utf-8")

    monkeypatch.setattr(waf_adapter, "test_nginx_config", lambda: (True, "OK"))
    monkeypatch.setattr(
        waf_adapter,
        "reload_nginx",
        lambda: (False, "reload refused"),
    )

    ok, detail = waf_adapter.apply_rules_safely(
        "# NUEVAS REGLAS\n", rules_path
    )

    assert ok is False
    assert "reload refused" in detail
    assert rules_path.read_text(encoding="utf-8") == "# ORIGINAL\n"


def test_send_attack_xss_s_post_includes_required_form_fields() -> None:
    stored = NormalizedFinding(
        cwe_id="79",
        vuln_type=VulnType.XSS,
        method="POST",
        path="/dvwa/vulnerabilities/xss_s/",
        param="txtName",
        attack="<script>alert(1)</script>",
        zap_alert_name="test alert",
        zap_alert_refs=["1"],
        sample_uri="http://192.168.56.103/dvwa/vulnerabilities/xss_s/",
    )
    session = _FakeSession()

    m3._send_attack(
        session,
        "http://127.0.0.1:8080",
        stored,
        value="<img src=x onerror=alert(1)>",
    )

    assert len(session.post_calls) == 1
    url, kwargs = session.post_calls[0]
    assert url == "http://127.0.0.1:8080/dvwa/vulnerabilities/xss_s/"
    data = kwargs["data"]
    assert data["txtName"] == "<img src=x onerror=alert(1)>"
    assert data["mtxMessage"] == "Hola a todos"
    assert data["btnSign"] == "Sign Guestbook"
