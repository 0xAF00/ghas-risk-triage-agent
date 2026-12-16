"""Modelo de la vista ejecutiva: riesgo por app y tendencia, SLA, ahorro y ruido, controles que más rinden, estrategias.

No decide nada: lee el resultado del motor, el feed del webhook y la auditoría (la tendencia sale de la auditoría,
que es la fuente de verdad). Los cálculos de horas y costo usan los SUPUESTOS de data/kb/impacto.yaml.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timedelta, timezone

from .outputs import PESO, app_summary, campaigns, impact, leverage
from .ssvc import summary as ssvc_summary

PRIO = ["P1", "P2", "P3", "P4"]


def _fecha(txt: str | None) -> date | None:
    if not txt:
        return None
    try:
        return datetime.strptime(str(txt)[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def build(results: dict, feed: list[dict], audit_records: list[dict], solo_webhook: bool,
          hoy: date | None = None, ventana_dias: int = 14) -> dict:
    hoy = hoy or datetime.now(timezone.utc).date()
    feed_by_ref = {x["alerta"]["ref"]: x for x in feed}
    fs = [f for f in results["hallazgos"]
          if not solo_webhook or any(r in feed_by_ref for r in f["refs"])]
    kb_like = {"policies": {"credito": {"tope_total_niveles": results["meta"].get("tope_credito", 1)},
                            "sla_dias": results["meta"].get("sla_dias") or {"P1": 7, "P2": 30, "P3": 90, "P4": 180}},
               "impacto": (results.get("impacto") or {}).get("supuestos")}
    corte = _fecha(results["meta"].get("fecha_corte")) or hoy

    # ---------------------------------------------------------------- SLA (abiertos: el MVP no recibe cierres)
    sla = []
    for f in fs:
        if f.get("sla_dias") is None:  # carril PR: gate del merge, fuera del SLA del backlog
            continue
        recibidos = [_fecha(feed_by_ref[r].get("recibido")) for r in f["refs"] if r in feed_by_ref]
        detectado = min([d for d in recibidos if d] or [corte])
        vence = detectado + timedelta(days=f["sla_dias"])
        restan = (vence - hoy).days
        estado = "vencido" if restan < 0 else "por_vencer" if restan <= 7 else "en_plazo"
        sla.append({"id": f["id"], "app_id": f["app_id"] or "SIN-ONBOARDING", "prioridad": f["prioridad"],
                    "detectado": str(detectado), "vence": str(vence), "dias_restantes": restan, "estado": estado,
                    "title": f["title"]})
    por_app_sla: dict[str, dict] = defaultdict(lambda: {"vencido": 0, "por_vencer": 0, "en_plazo": 0})
    for s in sla:
        por_app_sla[s["app_id"]][s["estado"]] += 1

    # ---------------------------------------------------------------- tendencia (desde la auditoría)
    vistos: set[str] = set()
    por_dia: dict[str, dict] = {}
    desde = hoy - timedelta(days=ventana_dias - 1)
    for d in range(ventana_dias):
        por_dia[str(desde + timedelta(days=d))] = {p: 0 for p in PRIO}
    for rec in sorted(audit_records, key=lambda r: str(r.get("ts", ""))):
        alerta = rec.get("alerta")
        dia = str(rec.get("ts", ""))[:10]
        if not alerta or alerta in vistos or dia not in por_dia or rec.get("prioridad") not in PRIO:
            continue
        vistos.add(alerta)
        por_dia[dia][rec["prioridad"]] += 1
    tendencia = [{"dia": k, **v} for k, v in por_dia.items()]

    # ---------------------------------------------------------------- riesgo por app
    apps = app_summary(fs, {"apps": {a["app_id"]: {"nombre": a["nombre"], "perfil_riesgo": a["perfil"]}
                                     for a in results["apps"] if a["perfil"]}})
    for a in apps:
        ids = set(a["hallazgos"])
        a["ssvc_act_attend"] = sum(1 for f in fs if f["id"] in ids and (f.get("ssvc") or {}).get("decision") in ("Act", "Attend"))
        a["sla"] = dict(por_app_sla.get(a["app_id"], {"vencido": 0, "por_vencer": 0, "en_plazo": 0}))

    # ---------------------------------------------------------------- ahorro y ruido
    antes = {p: sum(1 for f in fs if f["prioridad_antes"] == p) for p in PRIO}
    despues = {p: sum(1 for f in fs if f["prioridad"] == p) for p in PRIO}
    imp = impact(fs, kb_like) if kb_like["impacto"] else None

    return {
        "meta": {**results["meta"], "solo_webhook": solo_webhook, "hoy": str(hoy), "visibles": len(fs),
                 "intel": results.get("intel")},
        "kpis": {
            "urgentes_agente": despues["P1"] + despues["P2"], "urgentes_ghas": antes["P1"] + antes["P2"],
            "p1": despues["P1"], "p1_ghas": antes["P1"],
            "sla_vencidos": sum(1 for s in sla if s["estado"] == "vencido"),
            "sla_por_vencer": sum(1 for s in sla if s["estado"] == "por_vencer"),
            "horas_redirigidas": imp["horas_redirigidas"] if imp else None,
            "costo_redirigido_usd": imp["costo_redirigido_usd"] if imp else None,
            "dias_exposicion_evitados": imp["dias_exposicion_evitados"] if imp else None,
            "suben": sum(1 for f in fs if f["cambio"] > 0), "bajan": sum(1 for f in fs if f["cambio"] < 0),
            "ssvc_act": sum(1 for f in fs if (f.get("ssvc") or {}).get("decision") == "Act"),
            "indice_riesgo": sum(PESO[f["prioridad"]] for f in fs),
        },
        "apps": apps,
        "tendencia": tendencia,
        "sla": sorted(sla, key=lambda s: (s["dias_restantes"], s["prioridad"]))[:40],
        "ruido": {"antes": antes, "despues": despues, "impacto": imp},
        "controles": {"campanas": campaigns(fs, kb_like)[:8], "palanca": leverage(fs, kb_like)[:6]},
        "estrategias": ssvc_summary(fs),
    }
