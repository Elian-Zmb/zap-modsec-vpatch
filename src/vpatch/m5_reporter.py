"""M5 - Persistencia de estado, versionado y reportes de parches.

El estado se guarda como JSON en ``data/state/patch_state.json`` mediante una
escritura atómica (archivo temporal + ``os.replace``), de modo que una
interrupción nunca deje un JSON truncado.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import (
    NormalizedFinding,
    PatchRecord,
    PatchStateStore,
    PatchStatus,
    VirtualPatchRule,
)


def _utc_now_iso() -> str:
    """Devuelve la marca temporal actual en ISO-8601 UTC."""

    return datetime.now(timezone.utc).isoformat()


def _write_json_atomic(path: Path, payload: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    descriptor, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    except BaseException:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass
        raise


def load_state(state_path: Path) -> PatchStateStore:
    """Carga el estado de parches; devuelve un estado vacío si no existe."""

    path = Path(state_path)
    if not path.exists():
        return PatchStateStore()

    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return PatchStateStore()

    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("El estado de parches debe ser un objeto JSON.")
    return PatchStateStore.model_validate(payload)


def save_state(store: PatchStateStore, state_path: Path) -> None:
    """Guarda el estado de forma atómica."""

    _write_json_atomic(
        Path(state_path),
        store.model_dump(mode="json"),
    )


def _next_version(
    existing: PatchRecord | None,
    rule: VirtualPatchRule,
    status: PatchStatus,
) -> int:
    if existing is None:
        return max(rule.version, 1)

    reactivation = (
        status is PatchStatus.ACTIVE
        and existing.status is not PatchStatus.ACTIVE
    )
    if rule.version > existing.version:
        return rule.version
    if rule.secrule_text != existing.secrule_text or reactivation:
        return existing.version + 1
    return existing.version


def record_patch_transition(
    store: PatchStateStore,
    finding: NormalizedFinding,
    rule: VirtualPatchRule,
    status: PatchStatus,
    detail: str,
) -> PatchRecord:
    """Registra una transición y resuelve el versionado incremental.

    Se incrementa la versión si la regla cambia de texto o si un parche que no
    estaba activo vuelve a activarse. Una transición entre estados sin cambio
    de regla conserva la versión.
    """

    existing = store.patches.get(finding.finding_id)
    version = _next_version(existing, rule, status)

    record = PatchRecord(
        rule_id=rule.rule_id,
        finding_id=finding.finding_id,
        cwe_id=finding.cwe_id,
        method=finding.method,
        path=finding.path,
        param=finding.param,
        zap_alert_refs=list(finding.zap_alert_refs),
        version=version,
        status=status,
        secrule_text=rule.secrule_text,
        updated_at=_utc_now_iso(),
        detail=detail,
    )
    store.patches[finding.finding_id] = record
    return record


def generate_status_report(
    store: PatchStateStore,
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Genera el reporte estructurado de trazabilidad del estado."""

    ordered = sorted(
        store.patches.values(),
        key=lambda record: (record.finding_id, record.rule_id),
    )

    by_status = {status.value: 0 for status in PatchStatus}
    for record in ordered:
        by_status[record.status.value] += 1

    report: dict[str, Any] = {
        "total_patches": len(ordered),
        "by_status": by_status,
        "patches": [
            record.model_dump(mode="json") for record in ordered
        ],
    }

    if out_path is not None:
        _write_json_atomic(Path(out_path), report)

    return report


__all__ = [
    "load_state",
    "save_state",
    "record_patch_transition",
    "generate_status_report",
]
