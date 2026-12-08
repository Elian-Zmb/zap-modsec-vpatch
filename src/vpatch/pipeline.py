"""Orquestador unificado M1 -> M2 -> M3 -> M4 -> M5.

Ejecuta el ciclo completo de parcheo virtual desde un reporte de OWASP ZAP
hasta el estado persistido y el reporte final, devolviendo un resumen
estructurado apto para CLI o API.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .config import (
    PROXY_BASE_URL,
    TARGET_BASE_URL,
    VPATCH_RULES_PATH,
)
from .m1_ingest import confirm_findings, parse_zap_report
from .m2_generator import generate_rules
from .m3_validator import validate_rules
from .m4_activator import activate_and_verify
from .m5_reporter import generate_status_report, load_state
from .models import (
    NormalizedFinding,
    RuleMode,
    ValidationResult,
    VirtualPatchRule,
)


def _dump(model: Any) -> dict[str, Any]:
    return model.model_dump(mode="json")


def run_patch_pipeline(
    report_path: Path,
    benign_dataset_path: Path,
    state_path: Path,
    confirm: bool = True,
    rules_path: Path = VPATCH_RULES_PATH,
    target_base_url: str = TARGET_BASE_URL,
    proxy_base_url: str = PROXY_BASE_URL,
) -> dict[str, Any]:
    """Ejecuta el flujo completo y devuelve un resumen estructurado."""

    ingested = parse_zap_report(Path(report_path))

    confirmed: list[NormalizedFinding]
    discarded: list[NormalizedFinding]
    if confirm:
        confirmed, discarded = confirm_findings(
            ingested,
            target_base_url=target_base_url,
        )
    else:
        confirmed = list(ingested)
        discarded = []

    detection_rules: list[VirtualPatchRule] = []
    validation_results: list[ValidationResult] = []
    patch_records = []

    if confirmed:
        detection_rules = generate_rules(
            confirmed,
            mode=RuleMode.DETECTION,
        )
        validation_results = validate_rules(
            confirmed,
            detection_rules,
            Path(benign_dataset_path),
            proxy_base_url=proxy_base_url,
        )
        patch_records = activate_and_verify(
            confirmed,
            validation_results,
            Path(benign_dataset_path),
            Path(state_path),
            rules_path=Path(rules_path),
            proxy_base_url=proxy_base_url,
        )

    store = load_state(Path(state_path))
    status_report = generate_status_report(store)

    return {
        "report_path": str(Path(report_path)),
        "ingested_count": len(ingested),
        "confirmed_count": len(confirmed),
        "discarded_count": len(discarded),
        "rules_generated": len(detection_rules),
        "confirmed_findings": [_dump(item) for item in confirmed],
        "discarded_findings": [_dump(item) for item in discarded],
        "validation_results": [
            _dump(item) for item in validation_results
        ],
        "patch_records": [_dump(item) for item in patch_records],
        "status_report": status_report,
    }


__all__ = ["run_patch_pipeline"]
