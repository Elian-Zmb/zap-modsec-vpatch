"""Punto de entrada de la CLI del motor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import TARGET_BASE_URL
from .m1_ingest import confirm_findings, parse_zap_report
from .m2_generator import generate_rules, render_rules_file
from .m3_validator import validate_rules
from .m4_activator import activate_and_verify, retire_patch
from .m5_reporter import generate_status_report, load_state
from .models import (
    NormalizedFinding,
    PatchStatus,
    RuleMode,
    ValidationResult,
)
from .pipeline import run_patch_pipeline

DEFAULT_M1_OUTPUT = Path("data/state/m1_findings.json")
DEFAULT_M2_OUTPUT = Path("data/state/m2_rules.conf")
DEFAULT_M3_OUTPUT = Path("data/state/m3_validation.json")
DEFAULT_BENIGN_DATASET = Path("data/benign_traffic/dvwa_benign.json")
DEFAULT_STATE = Path("data/state/patch_state.json")
DEFAULT_STATUS_OUTPUT = Path("data/state/report.json")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vpatch",
        description=(
            "Motor determinista de parcheo virtual para ModSecurity v3 + CRS v4"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    ingest = subparsers.add_parser(
        "ingest",
        help="Parsea un reporte de OWASP ZAP (M1).",
    )
    ingest.add_argument(
        "report",
        type=Path,
        help="Ruta al reporte ZAP en formato JSON o XML.",
    )
    ingest.add_argument(
        "--confirm",
        action="store_true",
        help="Reproduce los hallazgos contra DVWA y marca confirmados/descartados.",
    )
    ingest.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_M1_OUTPUT,
        help=f"Archivo JSON de salida (por defecto: {DEFAULT_M1_OUTPUT}).",
    )

    generate = subparsers.add_parser(
        "generate",
        help="Genera reglas ModSecurity desde hallazgos normalizados (M2).",
    )
    generate.add_argument(
        "findings_json",
        type=Path,
        help="JSON de hallazgos generado por M1.",
    )
    generate.add_argument(
        "--mode",
        choices=[mode.value for mode in RuleMode],
        default=RuleMode.DETECTION.value,
        help="Modo de las reglas (por defecto: detection).",
    )
    generate.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_M2_OUTPUT,
        help=f"Archivo .conf de salida (por defecto: {DEFAULT_M2_OUTPUT}).",
    )

    validate = subparsers.add_parser(
        "validate",
        help="Valida reglas con tráfico benigno y ataques (M3).",
    )
    validate.add_argument(
        "findings_json",
        type=Path,
        help="JSON de hallazgos generado por M1.",
    )
    validate.add_argument(
        "--benign",
        type=Path,
        default=DEFAULT_BENIGN_DATASET,
        help=(
            "Dataset JSON de tráfico legítimo "
            f"(por defecto: {DEFAULT_BENIGN_DATASET})."
        ),
    )
    validate.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_M3_OUTPUT,
        help=f"Archivo JSON de resultados (por defecto: {DEFAULT_M3_OUTPUT}).",
    )

    activate = subparsers.add_parser(
        "activate",
        help="Activa y verifica parches aprobados (M4).",
    )
    activate.add_argument(
        "findings_json",
        type=Path,
        help="JSON de hallazgos generado por M1.",
    )
    activate.add_argument(
        "validation_json",
        type=Path,
        help="JSON de resultados generado por M3.",
    )
    activate.add_argument(
        "--benign",
        type=Path,
        default=DEFAULT_BENIGN_DATASET,
        help=(
            "Dataset JSON de tráfico legítimo "
            f"(por defecto: {DEFAULT_BENIGN_DATASET})."
        ),
    )
    activate.add_argument(
        "--state",
        type=Path,
        default=DEFAULT_STATE,
        help=f"Estado JSON de parches (por defecto: {DEFAULT_STATE}).",
    )

    retire = subparsers.add_parser(
        "retire",
        help="Retira un parche activo (M4).",
    )
    retire.add_argument(
        "finding_id",
        help="ID determinista del hallazgo.",
    )
    retire.add_argument(
        "--state",
        type=Path,
        default=DEFAULT_STATE,
        help=f"Estado JSON de parches (por defecto: {DEFAULT_STATE}).",
    )
    retire.add_argument(
        "--reason",
        default="Vulnerabilidad corregida en código",
        help="Motivo del retiro.",
    )

    status = subparsers.add_parser(
        "status",
        help="Genera el reporte de estado de parches (M5).",
    )
    status.add_argument(
        "--state",
        type=Path,
        default=DEFAULT_STATE,
        help=f"Estado JSON de parches (por defecto: {DEFAULT_STATE}).",
    )
    status.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_STATUS_OUTPUT,
        help=f"Reporte JSON de salida (por defecto: {DEFAULT_STATUS_OUTPUT}).",
    )

    apply_cmd = subparsers.add_parser(
        "apply",
        help="Ejecuta el pipeline completo M1 -> M5 sobre un reporte ZAP.",
    )
    apply_cmd.add_argument(
        "report",
        type=Path,
        help="Reporte OWASP ZAP (.json o .xml).",
    )
    apply_cmd.add_argument(
        "--no-confirm",
        action="store_true",
        help="Omite la confirmación de hallazgos contra DVWA (M1).",
    )
    apply_cmd.add_argument(
        "--benign",
        type=Path,
        default=DEFAULT_BENIGN_DATASET,
        help=(
            "Dataset JSON de tráfico legítimo "
            f"(por defecto: {DEFAULT_BENIGN_DATASET})."
        ),
    )
    apply_cmd.add_argument(
        "--state",
        type=Path,
        default=DEFAULT_STATE,
        help=f"Estado JSON de parches (por defecto: {DEFAULT_STATE}).",
    )

    serve = subparsers.add_parser(
        "serve",
        help="Arranca la interfaz web de disparo (FastAPI).",
    )
    serve.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host de escucha (por defecto: 127.0.0.1).",
    )
    serve.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Puerto de escucha (por defecto: 8000).",
    )
    return parser


def _dump_findings(findings: list[NormalizedFinding]) -> list[dict[str, object]]:
    return [finding.model_dump(mode="json") for finding in findings]


def _load_findings(path: Path) -> list[NormalizedFinding]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError("El JSON de hallazgos debe ser una lista.")
    return [NormalizedFinding.model_validate(item) for item in payload]


def _load_validation_results(path: Path) -> list[ValidationResult]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError("El JSON de validación debe ser una lista.")
    return [ValidationResult.model_validate(item) for item in payload]


def _cmd_ingest(args: argparse.Namespace) -> int:
    findings = parse_zap_report(args.report)
    confirmed: list[NormalizedFinding] = []
    discarded: list[NormalizedFinding] = []

    if args.confirm:
        confirmed, discarded = confirm_findings(
            findings,
            target_base_url=TARGET_BASE_URL,
        )
        results = confirmed + discarded
    else:
        results = findings

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(_dump_findings(results), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Reporte: {args.report}")
    print(f"Hallazgos normalizados: {len(findings)}")
    if args.confirm:
        print(f"Confirmados: {len(confirmed)} | Descartados: {len(discarded)}")
    for finding in results:
        print(
            f"  - {finding.finding_id} {finding.cwe_id} "
            f"{finding.method} {finding.path} param={finding.param}"
        )
    print(f"Salida: {args.out}")
    return 0


def _cmd_generate(args: argparse.Namespace) -> int:
    findings = _load_findings(args.findings_json)
    mode = RuleMode(args.mode)
    rules = generate_rules(findings, mode=mode)
    content = render_rules_file(rules)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(content, encoding="utf-8")

    print(f"Hallazgos de entrada: {len(findings)}")
    print(f"Reglas generadas: {len(rules)} | Modo: {mode.value}")
    for rule in rules:
        print(
            f"  - {rule.rule_id} {rule.cwe_id} "
            f"{rule.method} {rule.path} param={rule.param}"
        )
    print(f"Salida: {args.out}")
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    findings = _load_findings(args.findings_json)
    rules = generate_rules(findings, mode=RuleMode.DETECTION)
    results = validate_rules(findings, rules, args.benign)

    approved = sum(1 for item in results if item.status.value == "approved")
    rejected = len(results) - approved

    payload = [
        result.model_dump(mode="json")
        for result in results
    ]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Hallazgos de entrada: {len(findings)}")
    print(f"Reglas validadas: {len(results)} | Aprobadas: {approved} | Rechazadas: {rejected}")
    for result in results:
        print(
            f"  - {result.rule_id} {result.status.value} "
            f"ataque={result.attack_detected} "
            f"falsos_positivos={result.false_positives} "
            f"benignas={result.benign_requests_sent}"
        )
        print(f"    {result.detail}")
    print(f"Salida: {args.out}")
    return 0 if rejected == 0 else 1


def _cmd_activate(args: argparse.Namespace) -> int:
    findings = _load_findings(args.findings_json)
    validations = _load_validation_results(args.validation_json)
    records = activate_and_verify(
        findings,
        validations,
        args.benign,
        args.state,
    )

    active = sum(
        1 for record in records if record.status is PatchStatus.ACTIVE
    )
    rejected = sum(
        1 for record in records if record.status is PatchStatus.REJECTED
    )
    reverted = sum(
        1 for record in records if record.status is PatchStatus.REVERTED
    )

    print(f"Hallazgos de entrada: {len(findings)}")
    print(
        f"Parches procesados: {len(records)} | Activos: {active} | "
        f"Rechazados: {rejected} | Revertidos: {reverted}"
    )
    for record in records:
        print(
            f"  - {record.rule_id} {record.finding_id} "
            f"{record.status.value} v{record.version} "
            f"{record.method} {record.path} param={record.param}"
        )
        if record.detail:
            print(f"    {record.detail}")
    print(f"Estado: {args.state}")
    return 0 if reverted == 0 else 1


def _cmd_retire(args: argparse.Namespace) -> int:
    record = retire_patch(
        args.finding_id,
        args.state,
        reason=args.reason,
    )
    print(
        f"Parche retirado: {record.rule_id} {record.finding_id} "
        f"v{record.version} -> {record.status.value}"
    )
    print(f"Motivo: {record.detail}")
    print(f"Estado: {args.state}")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    store = load_state(args.state)
    report = generate_status_report(store, args.out)

    print(f"Estado: {args.state}")
    print(f"Total de parches: {report['total_patches']}")
    counts = report["by_status"]
    print(
        "  active={active} rejected={rejected} "
        "reverted={reverted} retired={retired}".format(**counts)
    )
    for patch in report["patches"]:
        print(
            f"  - {patch['rule_id']} {patch['finding_id']} "
            f"{patch['status']} v{patch['version']} "
            f"{patch['method']} {patch['path']} "
            f"param={patch['param']}"
        )
        if patch["detail"]:
            print(f"    {patch['detail']}")
    print(f"Reporte: {args.out}")
    return 0


def _cmd_apply(args: argparse.Namespace) -> int:
    result = run_patch_pipeline(
        args.report,
        args.benign,
        args.state,
        confirm=not args.no_confirm,
    )

    validations = result["validation_results"]
    approved = sum(
        1 for item in validations if item["status"] == "approved"
    )
    rejected = sum(
        1 for item in validations if item["status"] == "rejected"
    )

    patch_records = result["patch_records"]
    active = sum(
        1 for item in patch_records if item["status"] == "active"
    )
    patch_rejected = sum(
        1 for item in patch_records if item["status"] == "rejected"
    )
    reverted = sum(
        1 for item in patch_records if item["status"] == "reverted"
    )

    print(f"Reporte: {result['report_path']}")
    print(
        f"Hallazgos ingeridos: {result['ingested_count']} | "
        f"Confirmados: {result['confirmed_count']} | "
        f"Descartados: {result['discarded_count']}"
    )
    print(f"Reglas generadas (detección): {result['rules_generated']}")
    print(
        f"Validación M3: aprobadas={approved} rechazadas={rejected}"
    )
    print(
        f"Parches M4: activos={active} rechazados={patch_rejected} "
        f"revertidos={reverted}"
    )

    status_report = result["status_report"]
    counts = status_report["by_status"]
    print(
        "Estado M5: "
        f"total={status_report['total_patches']} "
        f"active={counts['active']} "
        f"rejected={counts['rejected']} "
        f"reverted={counts['reverted']} "
        f"retired={counts['retired']}"
    )
    for record in patch_records:
        print(
            f"  - {record['rule_id']} {record['finding_id']} "
            f"{record['status']} v{record['version']} "
            f"{record['method']} {record['path']} "
            f"param={record['param']}"
        )
        if record["detail"]:
            print(f"    {record['detail']}")
    print(f"Estado persistido: {args.state}")
    return 0 if reverted == 0 else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .trigger_api import app

    print(f"Interfaz web: http://{args.host}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "ingest":
            return _cmd_ingest(args)
        if args.command == "generate":
            return _cmd_generate(args)
        if args.command == "validate":
            return _cmd_validate(args)
        if args.command == "activate":
            return _cmd_activate(args)
        if args.command == "retire":
            return _cmd_retire(args)
        if args.command == "status":
            return _cmd_status(args)
        if args.command == "apply":
            return _cmd_apply(args)
        if args.command == "serve":
            return _cmd_serve(args)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    parser.error(f"Comando no soportado: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
