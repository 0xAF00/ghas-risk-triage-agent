"""App web en vivo del MVP (FastAPI). Sirve la demo y recalcula escenarios en memoria.

  uvicorn app.main:app --host 0.0.0.0 --port 8000
"""
from __future__ import annotations

import json
import os
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from triage import azure_runtime, intel
from triage.executive import build as build_executive
from triage.engine import SCENARIOS, diff, run
from triage.audit import AuditLog, decision_record
from triage.ingest import parse_sarif_doc
from triage.kb import load_kb
from triage.resumen import build as build_resumen
from triage import bandeja, llm, perception
from triage.pipeline_view import build as build_pipeline
from triage.webhook import DeliveryCache, WebhookError, parse_close, parse_event, verify_signature, reclasificar
from triage.workitem import ado_patch

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("TRIAGE_DATA", ROOT / "data"))
TEMPLATE = (ROOT / "web" / "template.html").read_text(encoding="utf-8")
PIPELINE_PAGE = (ROOT / "web" / "pipeline.html").read_text(encoding="utf-8")
EXEC_PAGE = (ROOT / "web" / "ejecutivo.html").read_text(encoding="utf-8")
RESUMEN_PAGE = (ROOT / "web" / "resumen.html").read_text(encoding="utf-8")
BANDEJA_PAGE = (ROOT / "web" / "bandeja.html").read_text(encoding="utf-8")
PERCEPTION_PAGE = (ROOT / "web" / "perception.html").read_text(encoding="utf-8")
MSAL_JS = (ROOT / "web" / "vendor" / "msal-browser-4.30.0.min.js").read_text(encoding="utf-8")
MAX_UPLOAD = 1_000_000

app = FastAPI(title="Agente de priorización GHAS — MVP", docs_url="/api/docs", redoc_url=None)
BASE = run(DATA)
KB = load_kb(DATA)
AUDIT = AuditLog(ROOT)
DELIVERIES = DeliveryCache()
# Alertas recibidas por webhook: única memoria de la app, efímera y acotada. La fuente de verdad es la auditoría.
FEED: deque[dict] = deque(maxlen=500)


def _rehydrate_feed() -> int:
    """Al arrancar, reconstruye el feed desde la auditoría (la fuente de verdad). Nunca bloquea el arranque.
    El estado de cada alerta es el de su último evento: priorización (abierta) o cierre (corregida/descartada)."""
    try:
        seen: set[str] = set()
        cierres: dict[str, dict] = {}
        for rec in reversed(AUDIT.recent(7)):  # del más reciente al más antiguo
            ref = rec.get("alerta")
            if rec.get("evento") == "cierre":
                if ref not in seen and ref not in cierres:
                    cierres[ref] = rec
                continue
            a = rec.get("alerta_datos")
            if not a or a.get("ref") in seen or len(FEED) >= FEED.maxlen:
                continue
            a = reclasificar(a)
            seen.add(a["ref"])
            c = cierres.get(a["ref"])
            FEED.append({"alerta": a, "hallazgo": rec.get("hallazgo"), "prioridad": rec.get("prioridad"),
                         "prioridad_ghas": rec.get("prioridad_ghas"), "sla_dias": rec.get("sla_dias"),
                         "sustento": rec.get("sustento"), "auditoria_hash": rec.get("hash"),
                         "recibido": str(rec.get("ts", ""))[:19].replace("T", " ") + " UTC", "restaurado": True,
                         "estado": c["estado"] if c else "abierta",
                         "cierre": ({k: c.get(k) for k in ("accion", "motivo", "por")}
                                    | {"cuando": str(c.get("ts", ""))[:19].replace("T", " ") + " UTC"}) if c else None})
    except Exception:  # sin permisos de lectura o sin auditoría: se arranca con el feed vacío
        return 0
    return len(FEED)


def _abiertas() -> list[dict]:
    """Alertas que siguen en la cola de trabajo (las corregidas y descartadas salen de la priorización)."""
    return [x["alerta"] for x in FEED if x.get("estado", "abierta") == "abierta"]


_rehydrate_feed()
try:
    perception.rehidratar(AUDIT.recent(30))
except Exception:  # sin auditoría legible: se arranca vacío
    pass
azure_runtime.start_background()


def _cves_conocidos() -> list[str]:
    base = [f.get("cve") for f in BASE["hallazgos"]]
    return [c for c in base + [x["alerta"].get("cve") for x in FEED] if c]


intel.start_background(_cves_conocidos)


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
    return {"ok": True, "hallazgos": len(BASE["hallazgos"]), "webhook": bool(os.environ.get("GITHUB_WEBHOOK_SECRET")),
            "auditoria": "blob" if os.environ.get("AUDIT_STORAGE_ACCOUNT") else "local",
            "alertas_webhook": len(FEED), "azure_runtime": azure_runtime.current()["estado"],
            "intel": intel.current()["estado"], "ia": "activa" if llm.enabled() else "inactiva"}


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


@app.post("/api/webhook/github", status_code=202)
async def github_webhook(request: Request) -> JSONResponse:
    """Recibe eventos de GHAS firmados, prioriza la alerta y deja el registro en la auditoría."""
    body = await request.body()
    if len(body) > MAX_UPLOAD:
        raise HTTPException(413, "Payload demasiado grande")
    event = request.headers.get("X-GitHub-Event", "")
    delivery = request.headers.get("X-GitHub-Delivery")
    try:
        verify_signature(os.environ.get("GITHUB_WEBHOOK_SECRET"), body, request.headers.get("X-Hub-Signature-256"))
        if event == "ping":
            return JSONResponse({"ok": True, "evento": "ping"}, status_code=200)
        if DELIVERIES.seen(delivery):
            return JSONResponse({"ok": True, "ignorado": "entrega repetida"}, status_code=200)
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise WebhookError(400, "JSON inválido") from exc
        cierre = parse_close(event, payload, KB)
        alert = None if cierre else parse_event(event, payload, KB)
    except WebhookError as e:
        raise HTTPException(e.status, e.detail) from e
    if cierre:
        item = next((x for x in FEED if x["alerta"]["ref"] == cierre["ref"]), None)
        rec = AUDIT.write({"evento": "cierre", "delivery": delivery, "alerta": cierre["ref"],
                           "hallazgo": item["hallazgo"] if item else None, **{k: cierre[k] for k in ("estado", "accion", "motivo", "por")}})
        if item:
            item["estado"] = cierre["estado"]
            item["cierre"] = {k: cierre[k] for k in ("accion", "motivo", "por")} | {
                "cuando": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}
        return JSONResponse({"ok": True, "alerta": cierre["ref"], "estado": cierre["estado"],
                             "en_cola": bool(item), "auditoria_hash": rec["hash"]}, status_code=202)
    if alert is None:
        return JSONResponse({"ok": True, "ignorado": f"acción {str(payload.get('action'))[:40]} no abre alerta"}, status_code=200)

    intel.pedir_epss([alert.get("cve")])
    r = run(DATA, extra_alerts=[*[a for a in _abiertas() if a["ref"] != alert["ref"]], alert])
    finding = next(f for f in r["hallazgos"] if alert["ref"] in f["refs"])
    rec = AUDIT.write(decision_record(finding, alert, r["meta"]["politica"], delivery))
    item = {"alerta": alert, "hallazgo": finding["id"], "prioridad": finding["prioridad"],
            "prioridad_ghas": finding["prioridad_antes"], "sla_dias": finding["sla_dias"],
            "sustento": finding["sustento"], "auditoria_hash": rec["hash"],
            "recibido": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "work_item_ado": ado_patch(finding, alert.get("html_url")), "estado": "abierta", "cierre": None}
    for viejo in [x for x in FEED if x["alerta"]["ref"] == alert["ref"]]:  # reapertura: reemplaza la entrada
        FEED.remove(viejo)
    # Las demás alertas del mismo hallazgo (p. ej. Bandit fusionado con CodeQL) muestran la prioridad vigente,
    # no la que tenían al llegar solas.
    for x in FEED:
        if x["alerta"]["ref"] in finding["refs"]:
            x.update({"hallazgo": finding["id"], "prioridad": finding["prioridad"], "sla_dias": finding["sla_dias"],
                      "sustento": finding["sustento"]})
    FEED.appendleft(item)
    return JSONResponse(json.loads(json.dumps(item, default=str)), status_code=202)


@app.get("/api/webhook/feed")
def webhook_feed() -> dict:
    return {"auditoria": AUDIT.where(), "alertas": [
        {k: v for k, v in x.items() if k != "work_item_ado"} for x in FEED]}


@app.get("/api/webhook/results")
def webhook_results() -> JSONResponse:
    """Línea base + todas las alertas recibidas por webhook, con los cambios frente a la base."""
    r = run(DATA, extra_alerts=_abiertas())
    r["cambios"] = diff(BASE, r)
    return JSONResponse(json.loads(json.dumps(r, default=str)))


@app.get("/api/azure-runtime")
def azure_runtime_api(refrescar: bool = False) -> dict:
    """Lo que el agente observa hoy en Azure (Resource Graph + Defender for Cloud), por repo.
    refrescar=true vuelve a consultar, como mucho una vez por minuto (solo lectura)."""
    return azure_runtime.refresh_throttled() if refrescar else azure_runtime.current()


@app.get("/pipeline", response_class=HTMLResponse)
def pipeline_page() -> str:
    return PIPELINE_PAGE


@app.get("/api/pipeline")
def pipeline_api(alcance: str = "auto") -> JSONResponse:
    """Etapas del flujo con conteos y la traza de cada hallazgo. alcance: auto | webhook | todo."""
    feed = list(FEED)
    solo = alcance == "webhook" or (alcance == "auto" and bool(feed))
    r = run(DATA, extra_alerts=_abiertas())
    return JSONResponse(json.loads(json.dumps(build_pipeline(r, feed, AUDIT.where(), solo, azure_runtime.current()), default=str)))


@app.get("/ejecutivo", response_class=HTMLResponse)
def ejecutivo_page() -> str:
    return EXEC_PAGE


@app.get("/api/ejecutivo")
def ejecutivo_api(alcance: str = "auto") -> JSONResponse:
    """Vista ejecutiva: riesgo por app y tendencia, SLA, ahorro y ruido, controles que más rinden y estrategias."""
    feed = list(FEED)
    solo = alcance == "webhook" or (alcance == "auto" and bool(feed))
    r = run(DATA, extra_alerts=_abiertas())
    try:
        recs = AUDIT.recent(30)
    except Exception:  # sin lectura de auditoría: la tendencia queda vacía, el resto sigue
        recs = []
    return JSONResponse(json.loads(json.dumps(build_executive(r, feed, recs, solo), default=str)))


@app.get("/resumen", response_class=HTMLResponse)
def resumen_page() -> str:
    return RESUMEN_PAGE


@app.get("/api/resumen")
def resumen_api(alcance: str = "auto") -> JSONResponse:
    """Vista simple para el banco: herramientas → contexto → ponderación → IA → runtime → resultado."""
    feed = list(FEED)
    solo = alcance == "webhook" or (alcance == "auto" and bool(feed))
    r = run(DATA, extra_alerts=_abiertas())
    return JSONResponse(json.loads(json.dumps(
        build_resumen(r, load_kb(DATA), feed, solo, azure_runtime.current(), intel.current()), default=str)))


@app.get("/bandeja", response_class=HTMLResponse)
def bandeja_page() -> str:
    return BANDEJA_PAGE


@app.get("/api/bandeja")
def bandeja_api(alcance: str = "auto") -> JSONResponse:
    """Lista simple de lo que hay que atender (solo alertas abiertas) y las cerradas con su motivo."""
    feed = list(FEED)
    solo = alcance == "webhook" or (alcance == "auto" and bool(feed))
    r = run(DATA, extra_alerts=_abiertas())
    return JSONResponse(json.loads(json.dumps(bandeja.lista(r, feed, solo), default=str)))


@app.get("/api/item/{hallazgo_id}")
def item_api(hallazgo_id: str) -> JSONResponse:
    """Zoom de un hallazgo: qué es, por qué tiene esa prioridad, evidencia, cómo se corrige y dónde está."""
    r = run(DATA, extra_alerts=_abiertas())
    d = bandeja.detalle(r, list(FEED), hallazgo_id[:120])
    if d is None:
        raise HTTPException(404, "Hallazgo no encontrado o ya cerrado")
    return JSONResponse(json.loads(json.dumps(d, default=str)))


@app.post("/api/item/{hallazgo_id}/ia")
def item_ia(hallazgo_id: str) -> JSONResponse:
    """Capa no determinista: el modelo redacta el sustento y propone hipótesis. No cambia la prioridad.
    Solo P1/P2, con caché y tope diario; ante cualquier falla devuelve el motivo y la vista sigue igual."""
    r = run(DATA, extra_alerts=_abiertas())
    f = next((x for x in r["hallazgos"] if x["id"] == hallazgo_id[:120]), None)
    if f is None:
        raise HTTPException(404, "Hallazgo no encontrado o ya cerrado")
    return JSONResponse(llm.redactar(f, AUDIT))


@app.get("/api/ia")
def ia_estado() -> JSONResponse:
    """Uso de la capa de IA: llamadas del día, tokens, descartes y errores."""
    return JSONResponse(llm.estado())


@app.get("/perception", response_class=HTMLResponse)
def perception_page() -> HTMLResponse:
    # Página con inicio de sesión: política de contenido estricta (scripts solo propios; Graph y Entra para conectar)
    csp = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
           "font-src https://fonts.gstatic.com; connect-src 'self' https://graph.microsoft.com https://login.microsoftonline.com; "
           "frame-src https://login.microsoftonline.com; img-src 'self' data:; base-uri 'none'; form-action 'self'")
    return HTMLResponse(PERCEPTION_PAGE, headers={"Content-Security-Policy": csp, "Referrer-Policy": "no-referrer"})


@app.get("/vendor/msal-browser.min.js")
def msal_js() -> Response:
    """MSAL.js 4.30.0 servido por la propia app (sin CDN en tiempo de ejecución)."""
    return Response(MSAL_JS, media_type="application/javascript", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/api/perception/config")
def perception_config() -> JSONResponse:
    return JSONResponse(perception.config())


@app.post("/api/perception/sesiones")
async def perception_registrar(request: Request) -> JSONResponse:
    """Registra en la auditoría el resultado de una sesión real de Perception lanzada por el analista."""
    raw = await request.body()
    if len(raw) > 200_000:
        raise HTTPException(413, "Resultado demasiado grande")
    try:
        s = perception.registrar(json.loads(raw or b"{}"), AUDIT)
    except (perception.PerceptionError, ValueError) as e:
        raise HTTPException(400, str(e)) from e
    return JSONResponse({"ok": True, "session_id": s["session_id"], "auditoria_hash": s["auditoria_hash"]}, status_code=201)


@app.get("/api/perception/sesiones")
def perception_listar() -> JSONResponse:
    return JSONResponse({"sesiones": list(perception.SESIONES)})


@app.get("/api/intel")
def intel_api() -> dict:
    """Estado de la inteligencia de amenazas real (CISA KEV y EPSS de FIRST)."""
    return intel.current()
