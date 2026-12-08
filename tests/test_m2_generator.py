"""Tests de M2: determinismo, plantillas y modos de regla."""

import vpatch.m2_generator as m2
from vpatch.models import NormalizedFinding, RuleMode, VulnType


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


def test_generate_is_byte_for_byte_deterministic() -> None:
    first = m2.generate_rules([SQLI, XSS])
    second = m2.generate_rules([XSS, SQLI])

    assert [
        (rule.rule_id, rule.secrule_text) for rule in first
    ] == [
        (rule.rule_id, rule.secrule_text) for rule in second
    ]
    assert m2.render_rules_file(first) == m2.render_rules_file(second)

    assert m2.generate_rule(SQLI).secrule_text == m2.generate_rule(SQLI).secrule_text


def test_rules_are_anchored_to_filename_and_parameter() -> None:
    rules = m2.generate_rules([SQLI, XSS])
    by_cwe = {rule.cwe_id: rule for rule in rules}

    sqli = by_cwe["89"]
    assert f'REQUEST_FILENAME "@streq {SQLI.path}"' in sqli.secrule_text
    assert f"ARGS:{SQLI.param}" in sqli.secrule_text

    xss = by_cwe["79"]
    assert f'REQUEST_FILENAME "@streq {XSS.path}"' in xss.secrule_text
    assert f"ARGS:{XSS.param}" in xss.secrule_text


def test_operators_and_transforms_are_present() -> None:
    by_cwe = {rule.cwe_id: rule for rule in m2.generate_rules([SQLI, XSS])}

    sqli_text = by_cwe["89"].secrule_text
    assert "@detectSQLi" in sqli_text
    for transform in ("t:urlDecodeUni", "t:htmlEntityDecode", "t:lowercase"):
        assert transform in sqli_text

    xss_text = by_cwe["79"].secrule_text
    assert "@detectXSS" in xss_text
    for transform in (
        "t:urlDecodeUni",
        "t:htmlEntityDecode",
        "t:jsDecode",
        "t:cssDecode",
        "t:lowercase",
    ):
        assert transform in xss_text


def test_detection_and_blocking_modes_differ_exactly() -> None:
    detection = m2.generate_rule(SQLI, mode=RuleMode.DETECTION)
    blocking = m2.generate_rule(SQLI, mode=RuleMode.BLOCKING)

    assert "pass,log,auditlog" in detection.secrule_text
    assert "deny,status:403,log,auditlog" in blocking.secrule_text
    assert detection.secrule_text.replace(
        "pass,log,auditlog",
        "deny,status:403,log,auditlog",
        1,
    ) == blocking.secrule_text


def test_rule_ids_are_bounded_and_match_computation() -> None:
    for finding in (SQLI, XSS):
        rule = m2.generate_rule(finding)
        assert 900000 <= rule.rule_id <= 909999
        assert rule.rule_id == m2.compute_rule_id(finding.finding_id)
        assert rule.version == 1
        assert "ver:'vpatch/1'" in rule.secrule_text


def test_generate_rules_resolves_rule_id_collisions(monkeypatch) -> None:
    monkeypatch.setattr(m2, "compute_rule_id", lambda finding_id: 900123)

    rules = m2.generate_rules([SQLI, XSS])

    assert sorted(rule.rule_id for rule in rules) == [900123, 900124]
    assert len({rule.rule_id for rule in rules}) == 2


def test_template_escapes_single_quotes_in_message() -> None:
    finding = _finding(
        "89",
        "/dvwa/o'brien/",
        "id",
        "'",
    )

    rule = m2.generate_rule(finding)

    assert "o\\'brien" in rule.secrule_text


def test_render_rules_file_has_header_and_separators() -> None:
    content = m2.render_rules_file(m2.generate_rules([SQLI, XSS]))

    assert content.startswith("# =====")
    assert "# Total de reglas: 2" in content
    assert "\n\nSecRule " in content
    assert content.endswith("\n")
