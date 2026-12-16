"""M2 - Generación determinista de parches virtuales.

Renderiza plantillas Jinja2 externas a reglas ModSecurity v3 y resuelve
identificadores de regla deterministas dentro del rango reservado.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, TemplateNotFound

from .models import NormalizedFinding, RuleMode, VirtualPatchRule

RULE_ID_MIN = 10000
RULE_ID_MAX = 19999
RULE_ID_SPAN = RULE_ID_MAX - RULE_ID_MIN + 1

DEFAULT_TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "templates"

TEMPLATE_BY_CWE: dict[str, str] = {
    "89": "cwe_89_sqli.conf.j2",
    "79": "cwe_79_xss.conf.j2",
}

ACTION_BY_MODE: dict[RuleMode, str] = {
    RuleMode.DETECTION: "pass,log,auditlog",
    RuleMode.BLOCKING: "deny,status:403,log,auditlog",
}


def compute_rule_id(finding_id: str) -> int:
    """Calcula un rule_id determinista en [10000, 19999]."""

    try:
        value = int(finding_id, 16)
    except ValueError as exc:
        raise ValueError(
            f"finding_id no es hexadecimal: {finding_id!r}"
        ) from exc
    return RULE_ID_MIN + (value % RULE_ID_SPAN)


@lru_cache(maxsize=8)
def _environment(templates_dir: str) -> Environment:
    return Environment(
        loader=FileSystemLoader(templates_dir),
        autoescape=False,
        keep_trailing_newline=True,
        undefined=StrictUndefined,
    )


def _coerce_mode(mode: RuleMode | str) -> RuleMode:
    return mode if isinstance(mode, RuleMode) else RuleMode(mode)


def _validate_version(version: int) -> int:
    if version < 1:
        raise ValueError("version debe ser >= 1")
    return version


def _validate_single_line(value: str, field_name: str) -> None:
    if "\n" in value or "\r" in value:
        raise ValueError(f"{field_name} no puede contener saltos de línea")


def _render_rule(
    finding: NormalizedFinding,
    rule_id: int,
    mode: RuleMode,
    version: int,
    templates_dir: Path,
) -> VirtualPatchRule:
    template_name = TEMPLATE_BY_CWE.get(finding.cwe_id)
    if template_name is None:
        raise ValueError(f"CWE no soportado por M2: {finding.cwe_id}")

    _validate_single_line(finding.path, "path")
    _validate_single_line(finding.param, "param")

    try:
        template = _environment(str(templates_dir)).get_template(template_name)
    except TemplateNotFound as exc:
        raise ValueError(
            f"No se encontró la plantilla {template_name} en {templates_dir}"
        ) from exc

    secrule_text = template.render(
        rule_id=rule_id,
        path=finding.path,
        param=finding.param,
        action=ACTION_BY_MODE[mode],
        version=version,
    )

    return VirtualPatchRule(
        rule_id=rule_id,
        finding_id=finding.finding_id,
        cwe_id=finding.cwe_id,
        method=finding.method,
        path=finding.path,
        param=finding.param,
        mode=mode,
        version=version,
        secrule_text=secrule_text,
    )


def generate_rule(
    finding: NormalizedFinding,
    mode: RuleMode = RuleMode.DETECTION,
    version: int = 1,
    templates_dir: Path | None = None,
    rule_id: int | None = None,
) -> VirtualPatchRule:
    """Genera una regla virtual para un hallazgo.

    ``rule_id`` permite reutilizar un ID ya resuelto (por ejemplo, para
    re-renderizar una regla existente en modo DETECTION). Si se omite, se
    calcula de forma determinista desde ``finding_id``.
    """

    normalized_mode = _coerce_mode(mode)
    _validate_version(version)
    resolved_rule_id = (
        compute_rule_id(finding.finding_id) if rule_id is None else rule_id
    )
    directory = (
        Path(templates_dir).expanduser().resolve()
        if templates_dir is not None
        else DEFAULT_TEMPLATES_DIR
    )
    return _render_rule(
        finding, resolved_rule_id, normalized_mode, version, directory
    )


def generate_rules(
    findings: list[NormalizedFinding],
    mode: RuleMode = RuleMode.DETECTION,
) -> list[VirtualPatchRule]:
    """Genera reglas ordenadas por finding_id y resuelve colisiones de ID."""

    normalized_mode = _coerce_mode(mode)

    unique_findings = {finding.finding_id: finding for finding in findings}
    ordered = sorted(unique_findings.values(), key=lambda item: item.finding_id)
    if len(ordered) > RULE_ID_SPAN:
        raise ValueError(
            f"Demasiados hallazgos para el rango de IDs reservado "
            f"({len(ordered)} > {RULE_ID_SPAN})"
        )

    used_ids: set[int] = set()
    rules: list[VirtualPatchRule] = []

    for finding in ordered:
        rule_id = compute_rule_id(finding.finding_id)
        while rule_id in used_ids:
            rule_id = RULE_ID_MIN + (
                (rule_id - RULE_ID_MIN + 1) % RULE_ID_SPAN
            )
        used_ids.add(rule_id)
        rules.append(
            _render_rule(
                finding,
                rule_id,
                normalized_mode,
                1,
                DEFAULT_TEMPLATES_DIR,
            )
        )

    return rules


def render_rules_text(entries: list[tuple[int, str]]) -> str:
    """Genera el archivo .conf a partir de pares ``(rule_id, secrule_text)``.

    Permite reconstruir reglas persistidas (por ejemplo, parches heredados con
    un ``rule_id`` de un rango anterior) sin volver a validarlas como si fueran
    reglas recién generadas.
    """

    ordered = sorted(entries, key=lambda item: item[0])
    header = (
        "# =============================================================================\n"
        "# Reglas virtuales generadas por zap-modsec-vpatch (M2)\n"
        "# NO EDITAR MANUALMENTE\n"
        "# Compatible con ModSecurity v3 / libmodsecurity3 3.0.6 + OWASP CRS v4\n"
        f"# Total de reglas: {len(ordered)}\n"
        "# ============================================================================="
    )

    if not ordered:
        return header + "\n"

    body = "\n\n".join(
        secrule_text.strip() for _, secrule_text in ordered
    )
    return header + "\n\n" + body + "\n"


def render_rules_file(rules: list[VirtualPatchRule]) -> str:
    """Genera el contenido completo de un archivo .conf reproducible."""

    return render_rules_text(
        [(rule.rule_id, rule.secrule_text) for rule in rules]
    )


__all__ = [
    "compute_rule_id",
    "generate_rule",
    "generate_rules",
    "render_rules_file",
    "render_rules_text",
]
