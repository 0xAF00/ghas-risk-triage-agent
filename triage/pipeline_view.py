"""Modelo de la vista /pipeline: cada etapa del flujo de priorización con sus conteos y el camino de cada hallazgo.

Etapas, en orden: repos → buscadores → ingreso → normalizar → enriquecer (+Perception) → ¿piso? → mapear →
debatir → motor de reglas → salidas (backlog, Azure DevOps, auditoría). No calcula nada nuevo: lee el resultado
del motor (`run`) y el feed del webhook.
"""
from __future__ import annotations

from collections import Counter

from .outputs import campaigns
from .ssvc import summary as ssvc_summary

PRIO = ["P1", "P2", "P3", "P4"]
ETIQ = {"explotacion": "Explotación", "automatizable": "Automatizable", "impacto_tecnico": "Impacto técnico",
        "mision_bienestar": "Misión y bienestar"}
STEP_TO_STAGE = {"Normalizar": "normalizar", "Enriquecer": "enriquecer", "¿Piso?": "piso",
                 "Mapear": "mapear", "Debatir": "debatir", "Motor de reglas": "reglas"}
SOURCE_LABEL = {"CodeQL": "CodeQL", "Dependabot": "Dependabot", "Secret scanning": "Secret scanning", "MDASH": "MDASH"}


def _azure_nota(a: dict) -> str:
    if not a.get("observado"):
        return "Sin recurso en Azure con el tag repo: se mantiene el AS-IS"
    rec = "; ".join(f'{x["nombre"]}: {x["detalle"]}' for x in a["recursos"]) or "sin recursos de runtime"
    if a.get("recomendaciones"):
        rec += f' · Defender for Cloud: {len(a["recomendaciones"])} recomendación(es), p. ej. "{a["recomendaciones"][0]["nombre"]}"'
    return rec


def _origin(f: dict, webhook_refs: set[str]) -> str:
    return "webhook" if any(r in webhook_refs for r in f["refs"]) else "archivo"


def build(results: dict, feed: list[dict], audit_where: str, solo_webhook: bool, azure: dict | None = None) -> dict:
    webhook_refs = {x["alerta"]["ref"] for x in feed}
    feed_by_ref = {x["alerta"]["ref"]: x for x in feed}
    fs = [f for f in results["hallazgos"] if not solo_webhook or _origin(f, webhook_refs) == "webhook"]
    ids = {f["id"] for f in fs}

    # Alertas crudas que componen los hallazgos visibles (una por ref).
    n_alertas = sum(len(f["refs"]) for f in fs)
    por_fuente = Counter(loc["source"] for f in fs for loc in f["locations"])
    repos = sorted({r for f in fs for r in f["repos"]})

    trazas = []
    for f in fs:
        origen = _origin(f, webhook_refs)
        notas = {
            "repo": ", ".join(f["repos"]),
            "fuentes": " + ".join(f["sources"]),
            "ingreso": ("Webhook firmado (HMAC) desde GitHub" if origen == "webhook"
                        else "Archivo SARIF / export (datos de ejemplo)"),
        }
        for st in f["steps"]:
            stage = STEP_TO_STAGE.get(st["paso"])
            if stage:
                notas[stage] = f'{st["resultado"]} · {st["detalle"]}'
        if f.get("perception"):
            p = f["perception"]
            notas["perception"] = ("Drift: " + "; ".join(p["drift"])) if p.get("drift") else "Confirma el AS-IS"
        if f.get("azure"):
            notas["azure"] = _azure_nota(f["azure"])
        if f.get("ssvc"):
            sv = f["ssvc"]
            notas["ssvc"] = (f'{sv["decision"]} ({sv["vector"]}) · {sv["lectura"]} · '
                             + "; ".join(f"{ETIQ.get(k, k)}: {v}" for k, v in sv["puntos"].items()))
        if f.get("mdash"):
            notas["mdash"] = f'{f["mdash"]["veredicto"]} (etapa {f["mdash"]["etapa"]})'
        wh = next((feed_by_ref[r] for r in f["refs"] if r in feed_by_ref), None)
        notas["salidas"] = ((f'Gate de PR · {f["prioridad"]} · corregir antes del merge' if f.get("sla_dias") is None else
                             f'Backlog {f["app_id"] or "sin app"} · {f["prioridad"]} · SLA {f["sla_dias"]} d')
                            + (f' · auditoría {wh["auditoria_hash"][:12]}…' if wh else " · sin registro de auditoría (no vino por webhook)"))
        omitidos = [STEP_TO_STAGE[s["paso"]] for s in f["steps"] if s["resultado"] == "Omitido" and s["paso"] in STEP_TO_STAGE]
        trazas.append({
            "id": f["id"], "title": f["title"], "cwe": f["cwe"], "app_id": f["app_id"], "origen": origen,
            "fuentes": f["sources"], "prioridad": f["prioridad"], "prioridad_antes": f["prioridad_antes"],
            "cambio": f["cambio"], "piso": f["piso"], "omitidos": omitidos,
            "credito": next((c["control"] for c in f["creditos"] if c["elegible"]), None),
            "html_url": wh["alerta"].get("html_url") if wh else None,
            "recibido": wh.get("recibido") if wh else None,
            "auditoria_hash": wh["auditoria_hash"] if wh else None,
            "notas": notas,
            "ssvc": (f.get("ssvc") or {}).get("decision"), "ssvc_vector": (f.get("ssvc") or {}).get("vector"),
            "ssvc_disc": (f.get("ssvc") or {}).get("discrepancia", 0),
            "kev": f.get("kev"), "epss": f.get("epss"), "intel_fuente": f.get("intel_fuente"),
            "patron": f.get("patron"), "kind": f.get("kind"),
        })

    debatidos = [f for f in fs if f["debate"]]
    con_credito = [f for f in debatidos if any(c["elegible"] for c in f["creditos"])]
    con_cand = [f for f in fs if any(s["paso"] == "Mapear" and s["resultado"].startswith("Candidatos") for s in f["steps"])]
    drift = [f for f in fs if f.get("drift")]
    perc = [f for f in fs if f.get("perception")]
    md = [f for f in fs if f.get("mdash")]
    azure = azure or {"estado": "deshabilitado", "senales": {}}
    az_obs = [f for f in fs if (f.get("azure") or {}).get("observado")]
    if azure.get("estado") == "ok":
        repos_az = sorted(azure.get("senales", {}))
        az_det = (f'{len(az_obs)} hallazgos con runtime observado · repos en Azure: {", ".join(repos_az) or "ninguno"}'
                  f' · {sum(len(s["recomendaciones"]) for s in azure["senales"].values())} recomendaciones de Defender'
                  f' · visto {azure.get("visto")}')
    elif azure.get("estado") == "error":
        az_det = f'Error al consultar Azure; se usa el AS-IS ({azure.get("error")})'
    else:
        az_det = "Deshabilitado (AZURE_RUNTIME_SIGNALS≠1): se usa el AS-IS"
    wh_items = [x for x in feed if not solo_webhook or x["alerta"]["ref"] in {r for f in fs for r in f["refs"]}]

    stages = [
        {"id": "repo", "grupo": "Origen", "titulo": "Repositorios", "real": True,
         "cifra": len(repos), "unidad": "repos", "detalle": ", ".join(repos) or "—"},
        {"id": "fuentes", "grupo": "Origen", "titulo": "Buscadores", "real": True,
         "cifra": n_alertas, "unidad": "alertas",
         "detalle": " · ".join(f"{SOURCE_LABEL.get(k, k)} {v}" for k, v in sorted(por_fuente.items())) or "—"},
        {"id": "mdash", "grupo": "Origen", "titulo": "MDASH", "real": False,
         "cifra": len(md), "unidad": "validaciones",
         "detalle": f'{sum(1 for f in md if f["mdash"]["veredicto"] == "confirmado")} confirmadas · '
                    f'{sum(1 for f in md if f["mdash"]["veredicto"] == "no_alcanzable")} no alcanzables'},
        {"id": "ingreso", "grupo": "Ingreso", "titulo": "Webhook HMAC", "real": True,
         "cifra": len(wh_items), "unidad": "eventos",
         "detalle": (f'último {wh_items[0].get("recibido") or "—"}' if wh_items else "sin eventos aún")
                    + f' · {sum(1 for t in trazas if t["origen"] == "archivo")} desde archivo'},
        {"id": "normalizar", "grupo": "Agente", "titulo": "Normalizar", "real": True,
         "cifra": len(fs), "unidad": "hallazgos",
         "detalle": f"{n_alertas} alertas → {len(fs)} hallazgos · {n_alertas - len(fs)} duplicadas o agrupadas"},
        {"id": "enriquecer", "grupo": "Agente", "titulo": "Enriquecer", "real": True,
         "cifra": sum(1 for f in fs if f["app_id"]), "unidad": "con app",
         "detalle": f'{sum(1 for f in fs if not f["app_id"])} sin onboarding · '
                    + ", ".join(sorted({f["app_id"] for f in fs if f["app_id"]}))},
        {"id": "perception", "grupo": "Agente", "titulo": "Perception", "real": False,
         "cifra": len(perc), "unidad": "observados",
         "detalle": f"{len(drift)} con drift frente al AS-IS"},
        {"id": "azure", "grupo": "Agente", "titulo": "Exposición Azure", "real": True,
         "cifra": len(az_obs), "unidad": "con runtime", "detalle": az_det},
        {"id": "piso", "grupo": "Agente", "titulo": "¿Piso?", "real": True,
         "cifra": sum(1 for f in fs if f["piso"]), "unidad": "por piso",
         "detalle": " · ".join(f"{k} {v}" for k, v in Counter(f["piso"] for f in fs if f["piso"]).items()) or "ninguno"},
        {"id": "mapear", "grupo": "Agente", "titulo": "Mapear", "real": True,
         "cifra": len(con_cand), "unidad": "con candidato",
         "detalle": f"{len(fs) - len(con_cand)} sin control aplicable o resueltos antes"},
        {"id": "debatir", "grupo": "Agente", "titulo": "Debatir", "real": True,
         "cifra": len(debatidos), "unidad": "debates",
         "detalle": f"{len(con_credito)} con crédito · {len(debatidos) - len(con_credito)} denegados"},
        {"id": "reglas", "grupo": "Agente", "titulo": "Motor de reglas", "real": True,
         "cifra": sum(1 for f in fs if f["cambio"] != 0), "unidad": "cambian",
         "detalle": " · ".join(f'{p} {sum(1 for f in fs if f["prioridad"] == p)}' for p in PRIO)
                    + f' · ↑{sum(1 for f in fs if f["cambio"] > 0)} ↓{sum(1 for f in fs if f["cambio"] < 0)}'},
        {"id": "ssvc", "grupo": "Agente", "titulo": "SSVC (lente)", "real": True,
         "cifra": sum(1 for t in trazas if t["ssvc_disc"] != 0), "unidad": "discrepan",
         "detalle": " · ".join(f"{k} {v}" for k, v in ssvc_summary(fs)["decisiones"].items())
                    + f' · {sum(1 for t in trazas if t["ssvc_disc"] > 0)} más urgentes según SSVC'},
        {"id": "salidas", "grupo": "Salidas", "titulo": "Backlog · ADO · Auditoría", "real": True,
         "cifra": sum(1 for t in trazas if t["auditoria_hash"]), "unidad": "auditados",
         "detalle": f"WORM: {audit_where}"},
    ]
    return {"meta": {**results["meta"], "solo_webhook": solo_webhook, "visibles": len(ids),
                     "webhook_total": len(feed)},
            "etapas": stages, "trazas": trazas,
            "campanas": campaigns(fs, {"impacto": (results.get("impacto") or {}).get("supuestos")})[:10],
            "intel": results.get("intel")}
