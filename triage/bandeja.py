"""Bandeja de trabajo: lista simple de lo que hay que atender y el detalle de cada ítem (zoom).

La lista responde "qué atiendo primero y para cuándo". El detalle responde "qué es, por qué tiene esta
prioridad, qué evidencia hay, cómo se corrige y dónde está". Todo sale del motor determinista y la
auditoría; la vista no decide nada.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from .resumen import _plano

PRIO = ["P1", "P2", "P3", "P4"]
TIPO = {"code": "Código", "dependency": "Dependencia", "iac": "Infraestructura (IaC)", "secret": "Secreto"}


def _hoy() -> date:
    return datetime.now(timezone.utc).date()


def _fecha(txt: str | None) -> date | None:
    try:
        return date.fromisoformat(str(txt)[:10])
    except (TypeError, ValueError):
        return None


def _por_ref(feed: list[dict]) -> dict:
    return {x["alerta"]["ref"]: x for x in feed}


def _ts(txt) -> datetime | None:
    try:
        return datetime.strptime(str(txt)[:19], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def _continua_de(f: dict, feed_ref: dict) -> list[dict]:
    """Alertas cerradas como 'fixed' que el mismo hallazgo continúa: misma CVE (o regla) y mismo repo, y la
    alerta nueva llegó como mucho 1 hora después del cierre. Pasa cuando el buscador cambia la ubicación
    (p. ej. Trivy tras editar requirements.txt) y GitHub cierra y reabre: el SLA no debe reiniciarse."""
    clave = f.get("cve") or f.get("rule")
    llegadas = [t for r in f["refs"] if (t := _ts((feed_ref.get(r) or {}).get("recibido")))]
    out = []
    for x in feed_ref.values():
        a, c = x["alerta"], x.get("cierre") or {}
        if x.get("estado") != "corregida" or c.get("accion") != "fixed" or a["ref"] in f["refs"]:
            continue
        if (a.get("cve") or a.get("rule")) != clave or a.get("repo") not in f["repos"]:
            continue
        cierre = _ts(c.get("cuando"))
        if cierre and any(timedelta(0) <= t - cierre <= timedelta(hours=1) or timedelta(0) <= cierre - t <= timedelta(hours=1)
                          for t in llegadas):
            out.append({"ref": a["ref"], "recibido": x.get("recibido")})
    return out


def _plazo(f: dict, feed_ref: dict, kb_hoy) -> dict:
    """Detectado = primera vez que llegó cualquiera de sus alertas, incluidas las que este hallazgo continúa
    (o la fecha de corte para datos de ejemplo)."""
    previas = _continua_de(f, feed_ref)
    fechas = [d for r in f["refs"] if (d := _fecha((feed_ref.get(r) or {}).get("recibido")))]
    fechas += [d for p in previas if (d := _fecha(p["recibido"]))]
    detectado = min(fechas) if fechas else (_fecha(kb_hoy) or _hoy())
    if f.get("sla_dias") is None:  # carril PR: se corrige antes del merge, no corre SLA
        return {"detectado": str(detectado), "vence": None, "dias": None, "estado": "gate",
                "continua_de": [p["ref"] for p in previas], "prs": f.get("prs") or []}
    vence = detectado + timedelta(days=f["sla_dias"])
    dias = (vence - _hoy()).days
    estado = "vencido" if dias < 0 else "por_vencer" if dias <= 7 else "en_plazo"
    return {"detectado": str(detectado), "vence": str(vence), "dias": dias, "estado": estado,
            "continua_de": [p["ref"] for p in previas]}


def _visible(f: dict, refs_webhook: set, solo: bool) -> bool:
    return not solo or any(r in refs_webhook for r in f["refs"])


def lista(results: dict, feed: list[dict], solo: bool) -> dict:
    fr = _por_ref(feed)
    refs_webhook = set(fr)
    kb_hoy = results["meta"].get("fecha_corte")
    items, gate = [], []
    for f in results["hallazgos"]:
        if not _visible(f, refs_webhook, solo):
            continue
        loc = f["locations"][0]
        destino = gate if f.get("carril") == "pr" else items
        destino.append({
            "id": f["id"], "prioridad": f["prioridad"], "antes": f["prioridad_antes"], "cambio": f["cambio"],
            "titulo": f["title"], "app": f.get("app_id") or "Sin app", "tipo": TIPO.get(f["kind"], f["kind"]),
            "herramientas": f["sources"], "repo": loc["repo"],
            "archivo": f'{loc["file"]}' + (f':{loc["line"]}' if loc.get("line") else ""),
            "plazo": _plazo(f, fr, kb_hoy), "regla": f.get("piso") or f.get("regla_fija") or f.get("regla_rebaja"),
            "validacion_pendiente": f.get("validacion_pendiente"), "gate": f.get("gate"),
        })
    items.sort(key=lambda i: (PRIO.index(i["prioridad"]), i["plazo"]["dias"], i["id"]))
    gate.sort(key=lambda i: (PRIO.index(i["prioridad"]), i["id"]))
    cerradas = [{"ref": x["alerta"]["ref"], "titulo": x["alerta"].get("title"), "estado": x.get("estado"),
                 "prioridad": x.get("prioridad"), "cierre": x.get("cierre"), "url": x["alerta"].get("html_url")}
                for x in feed if x.get("estado", "abierta") != "abierta"]
    return {
        "meta": {"solo_webhook": solo, "politica": results["meta"]["politica"], "hoy": str(_hoy())},
        "conteos": {**{p: sum(1 for i in items if i["prioridad"] == p) for p in PRIO},
                    "vencidos": sum(1 for i in items if i["plazo"]["estado"] == "vencido"),
                    "por_vencer": sum(1 for i in items if i["plazo"]["estado"] == "por_vencer"),
                    "corregidas": sum(1 for c in cerradas if c["estado"] == "corregida"),
                    "descartadas": sum(1 for c in cerradas if c["estado"] == "descartada"),
                    "gate_pr": len(gate),
                    "validaciones_pendientes": sum(1 for i in items if i.get("validacion_pendiente"))},
        "filtros": {"apps": sorted({i["app"] for i in items}), "tipos": sorted({i["tipo"] for i in items}),
                    "herramientas": sorted({h for i in items for h in i["herramientas"]}, key=str.lower)},
        "items": items, "gate": gate, "cerradas": cerradas,
    }


def detalle(results: dict, feed: list[dict], hallazgo_id: str) -> dict | None:
    f = next((x for x in results["hallazgos"] if x["id"] == hallazgo_id), None)
    if not f:
        return None
    fr = _por_ref(feed)
    ubic = [{**l, "url": (fr.get(l["ref"]) or {}).get("alerta", {}).get("html_url"),
             "recibido": (fr.get(l["ref"]) or {}).get("recibido"),
             "auditoria": (fr.get(l["ref"]) or {}).get("auditoria_hash")} for l in f["locations"]]
    az = f.get("azure") or {}
    return {
        "id": f["id"], "titulo": f["title"], "prioridad": f["prioridad"], "antes": f["prioridad_antes"],
        "sla_dias": f["sla_dias"], "carril": f.get("carril", "produccion"), "gate": f.get("gate"),
        "validacion_pendiente": f.get("validacion_pendiente"), "plazo": _plazo(f, fr, results["meta"].get("fecha_corte")),
        "que_es": {"tipo": TIPO.get(f["kind"], f["kind"]), "cwe": f["cwe"], "regla": f["rule"],
                   "severidad": f["severity"], "cve": f.get("cve"), "paquete": f.get("package"),
                   "app": f.get("app_id"), "app_nombre": f.get("app_nombre"), "tier": f.get("tier"),
                   "exposicion": f.get("exposicion"), "datos": f.get("dato"), "ubicaciones": ubic,
                   "duplicados": f.get("normalizacion")},
        "por_que": {"pasos": _plano(f), "puntaje": f.get("puntaje"), "traza": f.get("traza_puntaje"),
                    "regla": f.get("piso") or f.get("regla_fija") or f.get("regla_rebaja"),
                    "regla_detalle": f.get("regla_rebaja_detalle"), "sustento": f.get("sustento")},
        "evidencia": {
            "controles": [{k: c.get(k) for k in ("control", "elegible", "evidencia", "motivo", "suspendido", "validacion")}
                          for c in f.get("creditos") or []],
            "debate": f.get("debate") or [],
            "amenazas": [{"id": t["id"], "titulo": t.get("titulo")} for t in f.get("amenazas") or []],
            "amenaza": {"kev": f.get("kev"), "epss": f.get("epss"), "fuente": f.get("intel_fuente")},
            "runtime": {"azure_observado": az.get("observado"), "azure_recursos": az.get("recursos") or [],
                        "defender_devops": az.get("devops_recomendaciones") or len(az.get("recomendaciones") or []),
                        "perception": f.get("perception"), "drift": f.get("drift")},
            "ssvc": f.get("ssvc"), "mdash": f.get("mdash"),
        },
        "como": {"patron": f.get("patron"), "acciones": f.get("acciones_palanca") or []},
        "tecnico": f.get("steps"),
    }
