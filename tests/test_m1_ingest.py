"""Tests de M1: parsing JSON/XML y confirmación de hallazgos."""

from pathlib import Path

import vpatch.m1_ingest as m1
from vpatch.models import NormalizedFinding, VulnType, compute_finding_id

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_json_consolidates_filters_and_normalizes() -> None:
    findings = m1.parse_zap_report(FIXTURES / "zap_report.json")

    assert len(findings) == 2
    by_cwe = {finding.cwe_id: finding for finding in findings}
    assert set(by_cwe) == {"89", "79"}
    assert all(finding.cwe_id != "200" for finding in findings)

    sqli = by_cwe["89"]
    assert sqli.vuln_type == VulnType.SQLI
    assert sqli.method == "GET"
    assert sqli.path == "/dvwa/vulnerabilities/sqli/"
    assert sqli.param == "id"
    assert sqli.attack == "' OR 1=1--"
    assert "You have an error" in sqli.evidence
    assert sqli.zap_alert_refs == ["40018", "40019"]
    assert sqli.sample_uri.startswith(
        "http://192.168.56.103/dvwa/vulnerabilities/sqli/"
    )
    assert sqli.finding_id == compute_finding_id(
        "GET", sqli.path, "id", "89"
    )
    assert len(sqli.finding_id) == 12
    assert all(char in "0123456789abcdef" for char in sqli.finding_id)

    xss = by_cwe["79"]
    assert xss.vuln_type == VulnType.XSS
    assert xss.method == "GET"
    assert xss.path == "/dvwa/vulnerabilities/xss_r/"
    assert xss.param == "name"
    assert xss.attack == "<script>alert(1)</script>"
    assert xss.zap_alert_refs == ["40012"]


def test_parse_xml_matches_json_finding_ids() -> None:
    json_findings = m1.parse_zap_report(FIXTURES / "zap_report.json")
    xml_findings = m1.parse_zap_report(FIXTURES / "zap_report.xml")

    assert len(xml_findings) == 2
    json_by_cwe = {finding.cwe_id: finding for finding in json_findings}
    xml_by_cwe = {finding.cwe_id: finding for finding in xml_findings}

    for cwe_id in ("89", "79"):
        assert (
            xml_by_cwe[cwe_id].finding_id
            == json_by_cwe[cwe_id].finding_id
        )
        assert xml_by_cwe[cwe_id].path == json_by_cwe[cwe_id].path
        assert xml_by_cwe[cwe_id].method == "GET"

    sqli = xml_by_cwe["89"]
    assert sqli.attack == "' OR 1=1--"
    assert sqli.zap_alert_refs == ["40018", "40019"]


def test_parse_detects_format_by_content(tmp_path: Path) -> None:
    source = FIXTURES / "zap_report.json"
    disguised = tmp_path / "report.data"
    disguised.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")

    findings = m1.parse_zap_report(disguised)

    assert {finding.cwe_id for finding in findings} == {"89", "79"}


class _FakeResponse:
    def __init__(self, text: str, status_code: int = 200) -> None:
        self.text = text
        self.status_code = status_code


class _FakeCookies:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def set(self, name: str, value: str, **kwargs: object) -> None:
        self.values[name] = value


class _FakeSession:
    def __init__(self, responder: object) -> None:
        self.responder = responder
        self.cookies = _FakeCookies()
        self.calls: list[tuple[str, str, dict[str, object]]] = []

    def get(self, url: str, **kwargs: object) -> _FakeResponse:
        self.calls.append(("GET", url, kwargs))
        return self.responder("GET", url, kwargs)  # type: ignore[operator]

    def post(self, url: str, **kwargs: object) -> _FakeResponse:
        self.calls.append(("POST", url, kwargs))
        return self.responder("POST", url, kwargs)  # type: ignore[operator]


def _make_finding(
    method: str,
    path: str,
    param: str,
    attack: str,
    cwe_id: str,
    evidence: str = "",
) -> NormalizedFinding:
    vuln_type = VulnType.SQLI if cwe_id == "89" else VulnType.XSS
    return NormalizedFinding(
        cwe_id=cwe_id,
        vuln_type=vuln_type,
        method=method,
        path=path,
        param=param,
        attack=attack,
        evidence=evidence,
        zap_alert_name="test alert",
        zap_alert_refs=["1"],
        sample_uri=f"http://192.168.56.103{path}",
    )


def test_confirm_findings_xss_sqli_and_discarded(monkeypatch) -> None:
    def responder(method: str, url: str, kwargs: dict[str, object]) -> _FakeResponse:
        if url.endswith("/dvwa/login.php"):
            if method == "GET":
                return _FakeResponse(
                    "<input type='hidden' name='user_token' value='tok-abc' />"
                )
            return _FakeResponse("<html>login ok</html>")

        if "xss_r" in url:
            return _FakeResponse("<html><body><script>alert(1)</script></body></html>")

        if "sqli_blind" in url:
            return _FakeResponse("<html><body>No results.</body></html>")

        if "sqli" in url:
            data = kwargs.get("data") or kwargs.get("params") or {}
            if data.get("id") == "1":  # type: ignore[union-attr]
                return _FakeResponse("<html><body>Normal page</body></html>")
            return _FakeResponse(
                "<html><body>You have an error in your SQL syntax; "
                "check the manual</body></html>"
            )

        return _FakeResponse("<html><body>ok</body></html>")

    fake = _FakeSession(responder)
    monkeypatch.setattr("vpatch.m1_ingest.requests.Session", lambda: fake)

    xss = _make_finding(
        "get",
        "/dvwa/vulnerabilities/xss_r/",
        "name",
        "<script>alert(1)</script>",
        "79",
    )
    sqli = _make_finding(
        "post",
        "/dvwa/vulnerabilities/sqli/",
        "id",
        "' OR 1=1--",
        "89",
        "You have an error in your SQL syntax",
    )
    not_reproducible = _make_finding(
        "get",
        "/dvwa/vulnerabilities/sqli_blind/",
        "id",
        "'",
        "89",
        "You have an error in your SQL syntax",
    )

    confirmed, discarded = m1.confirm_findings(
        [xss, sqli, not_reproducible],
        target_base_url="http://192.168.56.103",
    )

    assert len(confirmed) == 2
    assert len(discarded) == 1

    confirmed_by_path = {finding.path: finding for finding in confirmed}
    assert confirmed_by_path[xss.path].confirmed is True
    assert confirmed_by_path[xss.path].confirmation_detail.startswith("XSS confirmado")
    assert confirmed_by_path[sqli.path].confirmed is True
    assert confirmed_by_path[sqli.path].confirmation_detail.startswith(
        "SQLi confirmado"
    )

    assert discarded[0].finding_id == not_reproducible.finding_id
    assert discarded[0].confirmed is False
    assert "no confirmado" in discarded[0].confirmation_detail.lower()

    assert fake.cookies.values.get("security") == "low"
    login_posts = [
        call
        for call in fake.calls
        if call[0] == "POST" and call[1].endswith("/dvwa/login.php")
    ]
    assert login_posts
    assert login_posts[0][2]["data"]["user_token"] == "tok-abc"  # type: ignore[index]
    assert login_posts[0][2]["data"]["username"] == "admin"  # type: ignore[index]

    xss_calls = [
        call for call in fake.calls if call[0] == "GET" and "xss_r" in call[1]
    ]
    assert xss_calls[0][2]["params"] == {  # type: ignore[index]
        "name": "<script>alert(1)</script>",
        "Submit": "Submit",
    }

    sqli_posts = [
        call for call in fake.calls if call[0] == "POST" and "sqli/" in call[1]
    ]
    assert len(sqli_posts) == 2
    assert all(
        call[2]["data"].get("Submit") == "Submit"  # type: ignore[union-attr]
        for call in sqli_posts
    )


def test_build_post_data_includes_xss_s_form_fields() -> None:
    message = _make_finding(
        "post",
        "/dvwa/vulnerabilities/xss_s/",
        "mtxMessage",
        "<script>alert(1)</script>",
        "79",
    )
    data = m1.build_post_data(message, "<script>alert(1)</script>")

    assert data["mtxMessage"] == "<script>alert(1)</script>"
    assert data["txtName"] == "Juan"
    assert data["btnSign"] == "Sign Guestbook"

    name = _make_finding(
        "post",
        "/dvwa/vulnerabilities/xss_s/",
        "txtName",
        "<script>alert(2)</script>",
        "79",
    )
    name_data = m1.build_post_data(name, "<script>alert(2)</script>")

    assert name_data["txtName"] == "<script>alert(2)</script>"
    assert name_data["mtxMessage"] == "Hola a todos"
    assert name_data["btnSign"] == "Sign Guestbook"

    sqli = _make_finding(
        "post",
        "/dvwa/vulnerabilities/sqli/",
        "id",
        "' OR 1=1--",
        "89",
    )
    assert m1.build_post_data(sqli, "' OR 1=1--") == {
        "id": "' OR 1=1--",
        "Submit": "Submit",
    }


def test_confirm_findings_stored_xss_post(monkeypatch) -> None:
    payload = "<script>alert(1)</script>"

    def responder(method: str, url: str, kwargs: dict[str, object]) -> _FakeResponse:
        if url.endswith("/dvwa/login.php"):
            return _FakeResponse("<html>login ok</html>")
        if "xss_s" in url:
            data = kwargs.get("data") or {}
            if (  # type: ignore[union-attr]
                data.get("btnSign") == "Sign Guestbook"  # type: ignore[union-attr]
                and data.get("txtName")  # type: ignore[union-attr]
                and data.get("mtxMessage")  # type: ignore[union-attr]
            ):
                return _FakeResponse(
                    f"<html><body>{data['mtxMessage']}</body></html>"  # type: ignore[index]
                )
            return _FakeResponse("<html><body>sin guestbook</body></html>")
        return _FakeResponse("<html><body>ok</body></html>")

    fake = _FakeSession(responder)
    monkeypatch.setattr("vpatch.m1_ingest.requests.Session", lambda: fake)

    stored = _make_finding(
        "post",
        "/dvwa/vulnerabilities/xss_s/",
        "mtxMessage",
        payload,
        "79",
    )
    confirmed, discarded = m1.confirm_findings(
        [stored],
        target_base_url="http://192.168.56.103",
    )

    assert len(confirmed) == 1
    assert discarded == []
    assert confirmed[0].confirmed is True
    xss_posts = [
        call for call in fake.calls if call[0] == "POST" and "xss_s" in call[1]
    ]
    assert xss_posts[0][2]["data"]["btnSign"] == "Sign Guestbook"  # type: ignore[index]
