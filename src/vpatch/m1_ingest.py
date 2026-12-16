"""M1 - Ingesta de reportes de OWASP ZAP.

Soporta los formatos JSON y XML estándar de ZAP, filtra CWE-89/CWE-79,
normaliza y consolida hallazgos, y opcionalmente los confirma contra DVWA
sin pasar por el WAF.
"""

from __future__ import annotations

import difflib
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

import requests

from .config import DVWA_PASSWORD, DVWA_USERNAME, TARGET_BASE_URL
from .models import CWE_TO_VULN_TYPE, NormalizedFinding

SQL_ERROR_PATTERNS: tuple[str, ...] = (
    "you have an error in your sql syntax",
    "mysql_fetch",
    "warning: mysql_",
    "sql syntax",
)

INPUT_TAG_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
USER_TOKEN_NAME_RE = re.compile(
    r"""name\s*=\s*(?:"user_token"|'user_token'|user_token)""", re.IGNORECASE
)
VALUE_ATTR_RE = re.compile(
    r"""value\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE
)

REQUEST_TIMEOUT = 15

# DVWA xss_s solo procesa el POST si llegan los tres campos del formulario.
DVWA_XSS_S_PATH = "/dvwa/vulnerabilities/xss_s"
DVWA_XSS_S_DEFAULT_FIELDS: dict[str, str] = {
    "txtName": "Juan",
    "mtxMessage": "Hola a todos",
    "btnSign": "Sign Guestbook",
}


class DVWALoginError(requests.RequestException):
    """Error explícito de autenticación contra DVWA."""


@dataclass(slots=True)
class _AlertInstance:
    """Instancia cruda extraída de una alerta ZAP."""

    cwe_id: str
    alert_name: str
    alert_ref: str
    method: str
    path: str
    uri: str
    param: str
    attack: str
    evidence: str


# ---------------------------------------------------------------------------
# Utilidades de parsing
# ---------------------------------------------------------------------------


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _raw_text(value: Any) -> str:
    return "" if value is None else str(value)


def _extract_path(uri: str, site_name: str = "") -> str:
    """Obtiene la ruta sin esquema, host, query string ni fragmento."""

    for candidate in (uri, site_name):
        text = candidate.strip()
        if not text:
            continue
        path = urlparse(text).path
        if path:
            return path if path.startswith("/") else "/" + path
    return ""


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(element: ET.Element, name: str) -> str:
    for child in list(element):
        if _local_name(child.tag) == name:
            return (child.text or "").strip()
    return ""


def _child_raw(element: ET.Element, name: str) -> str:
    for child in list(element):
        if _local_name(child.tag) == name:
            return child.text or ""
    return ""


def _iter_json_instances(report: Any) -> Iterator[_AlertInstance]:
    if isinstance(report, list):
        sites = report
    elif isinstance(report, dict):
        sites = _as_list(report.get("site"))
    else:
        return

    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = _text(site.get("@name"))
        for alert in _as_list(site.get("alerts")):
            if not isinstance(alert, dict):
                continue
            cwe_id = _text(alert.get("cweid"))
            if cwe_id not in CWE_TO_VULN_TYPE:
                continue

            alert_name = _text(alert.get("alert")) or _text(alert.get("name"))
            alert_ref = _text(alert.get("pluginid")) or _text(alert.get("alertRef"))

            for instance in _as_list(alert.get("instances")):
                if not isinstance(instance, dict):
                    continue
                param = _text(instance.get("param"))
                if not param:
                    continue

                uri = _text(instance.get("uri")) or _text(instance.get("url"))
                method = (
                    _text(instance.get("method"))
                    or _text(site.get("method"))
                    or "GET"
                )
                path = _extract_path(uri, site_name)
                if not path:
                    continue

                yield _AlertInstance(
                    cwe_id=cwe_id,
                    alert_name=alert_name,
                    alert_ref=alert_ref,
                    method=method,
                    path=path,
                    uri=uri or (site_name.rstrip("/") + path if site_name else path),
                    param=param,
                    attack=_raw_text(instance.get("attack")),
                    evidence=_raw_text(instance.get("evidence")),
                )


def _iter_xml_instances(root: ET.Element) -> Iterator[_AlertInstance]:
    sites = [element for element in root.iter() if _local_name(element.tag) == "site"]

    for site in sites:
        site_name = site.get("name", "")
        for alert in site.iter():
            if _local_name(alert.tag) != "alertitem":
                continue

            cwe_id = _child_text(alert, "cweid")
            if cwe_id not in CWE_TO_VULN_TYPE:
                continue

            alert_name = _child_text(alert, "alert") or _child_text(alert, "name")
            alert_ref = _child_text(alert, "pluginid") or _child_text(alert, "alertRef")

            for instance in alert.iter():
                if _local_name(instance.tag) != "instance":
                    continue
                param = _child_text(instance, "param")
                if not param:
                    continue

                uri = _child_text(instance, "uri") or _child_text(instance, "url")
                method = _child_text(instance, "method") or "GET"
                path = _extract_path(uri, site_name)
                if not path:
                    continue

                yield _AlertInstance(
                    cwe_id=cwe_id,
                    alert_name=alert_name,
                    alert_ref=alert_ref,
                    method=method,
                    path=path,
                    uri=uri or (site_name.rstrip("/") + path if site_name else path),
                    param=param,
                    attack=_child_raw(instance, "attack"),
                    evidence=_child_raw(instance, "evidence"),
                )


def _consolidate(raw_findings: list[_AlertInstance]) -> list[NormalizedFinding]:
    consolidated: dict[tuple[str, str, str, str], NormalizedFinding] = {}

    for item in raw_findings:
        finding = NormalizedFinding(
            cwe_id=item.cwe_id,
            vuln_type=CWE_TO_VULN_TYPE[item.cwe_id],
            method=item.method,
            path=item.path,
            param=item.param,
            attack=item.attack,
            evidence=item.evidence,
            zap_alert_name=item.alert_name,
            zap_alert_refs=[item.alert_ref] if item.alert_ref else [],
            sample_uri=item.uri,
        )

        key = (finding.method, finding.path, finding.param, finding.cwe_id)
        existing = consolidated.get(key)
        if existing is None:
            consolidated[key] = finding
            continue

        if item.alert_ref and item.alert_ref not in existing.zap_alert_refs:
            existing.zap_alert_refs.append(item.alert_ref)
        if not existing.attack and finding.attack:
            existing.attack = finding.attack
        if not existing.evidence and finding.evidence:
            existing.evidence = finding.evidence
        if not existing.sample_uri and finding.sample_uri:
            existing.sample_uri = finding.sample_uri
        if not existing.zap_alert_name and finding.zap_alert_name:
            existing.zap_alert_name = finding.zap_alert_name

    return list(consolidated.values())


def parse_zap_report(report_path: Path) -> list[NormalizedFinding]:
    """Parsea un reporte ZAP JSON o XML y devuelve hallazgos normalizados."""

    path = Path(report_path)
    if not path.is_file():
        raise FileNotFoundError(f"No existe el reporte: {path}")

    text = path.read_text(encoding="utf-8-sig")
    stripped = text.lstrip()
    if not stripped:
        raise ValueError(f"El reporte está vacío: {path}")

    suffix = path.suffix.lower()

    # El contenido manda; la extensión solo se usa como respaldo.
    if stripped.startswith(("{", "[")):
        report_format = "json"
    elif stripped.startswith("<"):
        report_format = "xml"
    elif suffix == ".json":
        report_format = "json"
    elif suffix == ".xml":
        report_format = "xml"
    else:
        raise ValueError(f"Formato de reporte no reconocido: {path}")

    if report_format == "json":
        try:
            report = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSON inválido en {path}: {exc}") from exc
        return _consolidate(list(_iter_json_instances(report)))

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"XML inválido en {path}: {exc}") from exc
    return _consolidate(list(_iter_xml_instances(root)))


# ---------------------------------------------------------------------------
# Confirmación de hallazgos contra DVWA (sin WAF)
# ---------------------------------------------------------------------------


def _extract_user_token(html: str) -> str:
    for tag in INPUT_TAG_RE.findall(html):
        if not USER_TOKEN_NAME_RE.search(tag):
            continue
        match = VALUE_ATTR_RE.search(tag)
        if match:
            return next((group for group in match.groups() if group is not None), "")
    return ""


def _login_dvwa(
    session: requests.Session,
    target_base_url: str,
    username: str,
    password: str,
) -> None:
    login_url = f"{target_base_url.rstrip('/')}/dvwa/login.php"
    response = session.get(login_url, timeout=REQUEST_TIMEOUT, allow_redirects=True)

    token = _extract_user_token(response.text)
    data = {"username": username, "password": password, "Login": "Login"}
    if token:
        data["user_token"] = token

    login_response = session.post(
        login_url,
        data=data,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=True,
    )

    final_url = str(getattr(login_response, "url", "") or "")
    final_path = urlparse(final_url).path.lower()
    if "login.php" in final_path or "login.php" in final_url.lower():
        raise DVWALoginError(
            "DVWA rechazó las credenciales o mantuvo la sesión en "
            f"login.php (URL final: {final_url or 'desconocida'})"
        )

    status_code = int(getattr(login_response, "status_code", 200) or 200)
    if status_code >= 400:
        raise DVWALoginError(
            "DVWA devolvió HTTP "
            f"{status_code} durante el login (URL final: "
            f"{final_url or 'desconocida'})"
        )

    host = urlparse(target_base_url).hostname or ""
    clear = getattr(session.cookies, "clear", None)
    if callable(clear):
        try:
            cookies = list(session.cookies)
        except TypeError:
            cookies = []
        for cookie in cookies:
            if cookie.name != "security":
                continue
            try:
                clear(
                    domain=cookie.domain or host,
                    path=cookie.path or "/",
                    name=cookie.name,
                )
            except (KeyError, TypeError):
                continue

    if host:
        session.cookies.set("security", "low", domain=host, path="/")
    else:
        session.cookies.set("security", "low", path="/")


def _absolute_url(target_base_url: str, path: str) -> str:
    normalized_path = path if path.startswith("/") else "/" + path
    return target_base_url.rstrip("/") + normalized_path


def build_post_data(finding: NormalizedFinding, value: str) -> dict[str, str]:
    """Construye el formulario POST; completa los campos fijos de DVWA xss_s."""

    data: dict[str, str] = {}
    if finding.path.rstrip("/") == DVWA_XSS_S_PATH:
        data.update(DVWA_XSS_S_DEFAULT_FIELDS)
    data[finding.param] = value
    data.setdefault("Submit", "Submit")
    return data


def _send_payload(
    session: requests.Session,
    target_base_url: str,
    finding: NormalizedFinding,
    value: str,
) -> requests.Response:
    url = _absolute_url(target_base_url, finding.path)
    if finding.method == "POST":
        return session.post(
            url,
            data=build_post_data(finding, value),
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
        )
    params = {finding.param: value}
    params.setdefault("Submit", "Submit")
    return session.get(
        url,
        params=params,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=True,
    )


def _significant_difference(benign_body: str, attack_body: str) -> bool:
    if attack_body == benign_body:
        return False
    if not attack_body or not benign_body:
        return True

    max_length = max(len(attack_body), len(benign_body))
    length_delta = abs(len(attack_body) - len(benign_body)) / max_length
    if length_delta >= 0.20:
        return True

    ratio = difflib.SequenceMatcher(
        None, benign_body, attack_body
    ).quick_ratio()
    return ratio < 0.85


def _confirm_xss(
    session: requests.Session,
    target_base_url: str,
    finding: NormalizedFinding,
) -> tuple[bool, str]:
    if not finding.attack:
        return False, "XSS no confirmado: el hallazgo no tiene payload de ataque."

    response = _send_payload(session, target_base_url, finding, finding.attack)
    body = response.text or ""

    if finding.attack in body:
        return (
            True,
            "XSS confirmado: payload reflejado sin escapar en la respuesta "
            f"(HTTP {response.status_code}).",
        )
    return (
        False,
        "XSS no confirmado: el payload no aparece sin escapar en la respuesta "
        f"(HTTP {response.status_code}).",
    )


def _confirm_sqli(
    session: requests.Session,
    target_base_url: str,
    finding: NormalizedFinding,
) -> tuple[bool, str]:
    attack_response = _send_payload(session, target_base_url, finding, finding.attack)
    benign_response = _send_payload(session, target_base_url, finding, "1")

    attack_body = attack_response.text or ""
    benign_body = benign_response.text or ""
    attack_lower = attack_body.lower()
    benign_lower = benign_body.lower()

    evidence = finding.evidence.strip().lower()
    if evidence and evidence in attack_lower and evidence not in benign_lower:
        return (
            True,
            "SQLi confirmado: la evidencia de ZAP aparece en la respuesta "
            f"(HTTP {attack_response.status_code}).",
        )

    for pattern in SQL_ERROR_PATTERNS:
        if pattern in attack_lower and pattern not in benign_lower:
            return (
                True,
                f"SQLi confirmado: patrón de error SQL '{pattern}' detectado "
                f"(HTTP {attack_response.status_code}).",
            )

    if _significant_difference(benign_body, attack_body):
        return (
            True,
            "SQLi confirmado: diferencia significativa frente a la petición "
            f"benigna con valor '1' (HTTP {attack_response.status_code}).",
        )

    return (
        False,
        "SQLi no confirmado: sin evidencia, sin patrón de error SQL y sin "
        "diferencia significativa frente a la petición benigna "
        f"(HTTP {attack_response.status_code}).",
    )


def confirm_findings(
    findings: list[NormalizedFinding],
    target_base_url: str = TARGET_BASE_URL,
    username: str = DVWA_USERNAME,
    password: str = DVWA_PASSWORD,
) -> tuple[list[NormalizedFinding], list[NormalizedFinding]]:
    """Reproduce hallazgos contra DVWA y los separa en confirmados/descartados."""

    confirmed: list[NormalizedFinding] = []
    discarded: list[NormalizedFinding] = []
    if not findings:
        return confirmed, discarded

    session = requests.Session()
    try:
        _login_dvwa(session, target_base_url, username, password)
    except requests.RequestException as exc:
        detail = f"No se pudo iniciar sesión en DVWA: {exc}"
        discarded = [
            finding.model_copy(
                update={"confirmed": False, "confirmation_detail": detail}
            )
            for finding in findings
        ]
        return confirmed, discarded

    for finding in findings:
        try:
            if finding.cwe_id == "79":
                ok, detail = _confirm_xss(session, target_base_url, finding)
            elif finding.cwe_id == "89":
                ok, detail = _confirm_sqli(session, target_base_url, finding)
            else:
                ok, detail = False, "Tipo de vulnerabilidad no soportado por M1."
        except requests.RequestException as exc:
            ok = False
            detail = f"Error de red al reproducir el hallazgo: {exc}"

        result = finding.model_copy(
            update={"confirmed": ok, "confirmation_detail": detail}
        )
        if ok:
            confirmed.append(result)
        else:
            discarded.append(result)

    return confirmed, discarded


__all__ = ["parse_zap_report", "confirm_findings", "build_post_data"]
