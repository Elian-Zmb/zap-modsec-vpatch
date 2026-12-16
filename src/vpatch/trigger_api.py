"""Disparador externo del motor (FastAPI + interfaz web ligera).

Expone el flujo unificado M1 -> M5 y el retiro de parches. La interfaz no usa
frameworks externos: solo HTML/CSS/JS embebidos en ``templates/ui.html``.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import ValidationError

from .m4_activator import PatchNotFoundError, PatchStateError, retire_patch
from .m5_reporter import generate_status_report, load_state
from .pipeline import run_patch_pipeline

PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = PROJECT_ROOT / "data" / "zap_reports"
DEFAULT_BENIGN_DATASET = (
    PROJECT_ROOT / "data" / "benign_traffic" / "dvwa_benign.json"
)
DEFAULT_STATE = PROJECT_ROOT / "data" / "state" / "patch_state.json"
UI_TEMPLATE = PROJECT_ROOT / "templates" / "ui.html"

ALLOWED_REPORT_SUFFIXES = {".json", ".xml"}

app = FastAPI(
    title="zap-modsec-vpatch",
    description="Disparador del pipeline de parcheo virtual",
)


def _available_reports() -> list[str]:
    if not REPORTS_DIR.exists():
        return []
    return sorted(
        item.name
        for item in REPORTS_DIR.iterdir()
        if item.is_file() and item.suffix.lower() in ALLOWED_REPORT_SUFFIXES
    )


def _validate_report_name(name: str) -> str:
    safe_name = Path(name).name
    if not safe_name or safe_name != name:
        raise ValueError("Nombre de reporte no válido.")
    if Path(safe_name).suffix.lower() not in ALLOWED_REPORT_SUFFIXES:
        raise ValueError("El reporte debe ser .json o .xml.")
    return safe_name


async def _resolve_report(
    report_file: UploadFile | None,
    report_name: str | None,
) -> Path:
    if report_file is not None and report_file.filename:
        safe_name = _validate_report_name(
            Path(report_file.filename).name
        )
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        destination = REPORTS_DIR / safe_name
        destination.write_bytes(await report_file.read())
        return destination

    if report_name and report_name.strip():
        safe_name = _validate_report_name(report_name.strip())
        destination = REPORTS_DIR / safe_name
        if not destination.is_file():
            raise FileNotFoundError(
                f"No existe el reporte '{safe_name}' en {REPORTS_DIR}."
            )
        return destination

    raise ValueError(
        "Debe subir un reporte ZAP o seleccionar uno existente."
    )


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    if UI_TEMPLATE.exists():
        return HTMLResponse(
            UI_TEMPLATE.read_text(encoding="utf-8")
        )
    return HTMLResponse(
        "<h1>zap-modsec-vpatch</h1>"
        "<p>No se encontró templates/ui.html.</p>",
        status_code=500,
    )


@app.get("/api/status")
def api_status() -> dict:
    return generate_status_report(load_state(DEFAULT_STATE))


@app.get("/api/reports")
def api_reports() -> dict:
    return {"reports": _available_reports()}


@app.post("/api/apply")
async def api_apply(
    report_file: UploadFile | None = File(default=None),
    report_name: str | None = Form(default=None),
    confirm: bool = Form(default=True),
) -> dict:
    try:
        report_path = await _resolve_report(report_file, report_name)
        return run_patch_pipeline(
            report_path,
            DEFAULT_BENIGN_DATASET,
            DEFAULT_STATE,
            confirm=confirm,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/retire/{finding_id}")
def api_retire(finding_id: str) -> dict:
    try:
        record = retire_patch(finding_id, DEFAULT_STATE)
    except PatchNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except PatchStateError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return record.model_dump(mode="json")


__all__ = ["app"]
