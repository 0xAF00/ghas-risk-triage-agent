"""App web en vivo del MVP (FastAPI). Sirve la demo y recalcula escenarios en memoria.

  uvicorn app.main:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from triage.engine import SCENARIOS, diff, run
from triage.ingest import parse_sarif_doc

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("TRIAGE_DATA", ROOT / "data"))
TEMPLATE = (ROOT / "web" / "template.html").read_text(encoding="utf-8")
MAX_UPLOAD = 1_000_000

app = FastAPI(title="Agente de priorización GHAS — MVP", docs_url="/api/docs", redoc_url=None)
BASE = run(DATA)


def _page(results: dict) -> str:
    payload = json.dumps(results, ensure_ascii=False, default=str).replace("</", "<\\/")
    return TEMPLATE.replace("/*__RESULTS__*/null", payload).replace("/*__LIVE__*/false", "true")


class SimRequest(BaseModel):
    escenarios: list[str] = []


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    return _page(BASE)


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True, "hallazgos": len(BASE["hallazgos"])}


@app.get("/api/escenarios")
def escenarios() -> dict:
    return SCENARIOS


@app.get("/api/results")
def results() -> JSONResponse:
    return JSONResponse(json.loads(json.dumps(BASE, default=str)))


@app.post("/api/simulate")
def simulate(req: SimRequest) -> JSONResponse:
    unknown = [s for s in req.escenarios if s not in SCENARIOS]
    if unknown:
        raise HTTPException(400, f"Escenarios desconocidos: {unknown}")
    r = run(DATA, req.escenarios)
    r["cambios"] = diff(BASE, r)
    return JSONResponse(json.loads(json.dumps(r, default=str)))


@app.post("/api/upload-sarif")
async def upload_sarif(file: UploadFile = File(...), escenarios: str = "") -> JSONResponse:
    raw = await file.read(MAX_UPLOAD + 1)
    if len(raw) > MAX_UPLOAD:
        raise HTTPException(413, "El SARIF supera 1 MB")
    try:
        alerts = parse_sarif_doc(json.loads(raw.decode("utf-8")))
    except Exception as exc:  # SARIF inválido: se responde sin detalle interno
        raise HTTPException(400, "No es un SARIF 2.1.0 válido") from exc
    if not alerts:
        raise HTTPException(400, "El SARIF no tiene resultados")
    for i, a in enumerate(alerts, 1):  # refs propias para no chocar con las alertas base
        a["ref"] = f"UP-{i:03d}"
    sel = [s for s in escenarios.split(",") if s in SCENARIOS]
    r = run(DATA, sel, extra_alerts=alerts)
    r["cambios"] = diff(BASE, r)
    return JSONResponse(json.loads(json.dumps(r, default=str)))
