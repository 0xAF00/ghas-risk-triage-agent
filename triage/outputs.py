"""Salidas: backlog por app, auditoría, métricas, modo sombra y acciones de mayor palanca."""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

import yaml

from .pipeline import PRIO, _n, _p
from .integrations import summary as integrations_summary
from .ssvc import summary as ssvc_summary

PESO = {"P1": 10, "P2": 5, "P3": 2, "P4": 1}


def shadow_metrics(findings: list[dict], labels_path: Path) -> dict:
    labels = yaml.safe_load(labels_path.read_text(encoding="utf-8"))["labels"]
    rows, exact, within1, bajadas_criticas = [], 0, 0, 0
    for f in findings:
        lab = labels.get(f["id"])
        if not lab:
            continue
        diff = _n(f["prioridad"]) - _n(lab["prioridad"])  # >0: agente prioriza más bajo que el analista
        exact += diff == 0
        within1 += abs(diff) <= 1
        critica = diff > 0 and lab["prioridad"] in ("P1", "P2")
        bajadas_criticas += critica
        rows.append({"id": f["id"], "agente": f["prioridad"], "analista": lab["prioridad"], "nota_analista": lab.get("nota", ""),
                     "coincide": diff == 0, "direccion": "igual" if diff == 0 else ("agente más bajo" if diff > 0 else "agente más alto"),
                     "bajada_critica": critica, "revision": lab.get("revision")})
    n = len(rows)
    return {"total": n, "coincidencia_exacta": exact / n if n else 0, "coincidencia_1_nivel": within1 / n if n else 0,
            "bajadas_incorrectas_p1p2": bajadas_criticas, "filas": rows}


def leverage(findings: list[dict], kb: dict) -> list[dict]:
    tope = kb["policies"]["credito"]["tope_total_niveles"]
    agg: dict[str, dict] = {}
    for f in findings:
        for a in f["acciones_palanca"]:
            if not a["unico_bloqueo"]:
                continue
            nueva = _p(_n(f.get("prioridad_sin_credito", f["prioridad"])) + min(a["niveles"], tope))
            if _n(nueva) <= _n(f["prioridad"]):
                continue
            item = agg.setdefault(a["accion"], {"accion": a["accion"], "controles": [], "hallazgos": []})
            if a["control"] not in item["controles"]:
                item["controles"].append(a["control"])
            item["hallazgos"].append({"id": f["id"], "de": f["prioridad"], "a": nueva})
    return sorted(agg.values(), key=lambda x: -len(x["hallazgos"]))


def app_summary(findings: list[dict], kb: dict) -> list[dict]:
    by_app: dict[str, list] = defaultdict(list)
    for f in findings:
        by_app[f["app_id"] or "SIN-ONBOARDING"].append(f)
    out = []
    for app_id, fs in by_app.items():
        app = kb["apps"].get(app_id)
        counts = {p: sum(1 for f in fs if f["prioridad"] == p) for p in PRIO}
        out.append({
            "app_id": app_id, "nombre": app["nombre"] if app else "Repos sin onboarding",
            "perfil": app["perfil_riesgo"] if app else None,
            "repos": sorted({r for f in fs for r in f["repos"]}),
            "conteo": counts, "indice_riesgo": sum(PESO[f["prioridad"]] for f in fs),
            "hallazgos": [f["id"] for f in sorted(fs, key=lambda f: (_n(f["prioridad"]), f["id"]))],
        })
    return sorted(out, key=lambda a: -a["indice_riesgo"])


def impact(findings: list[dict], kb: dict) -> dict | None:
    """Indicadores de impacto. Los conteos y días salen de la política; horas y costo son SUPUESTOS de impacto.yaml."""
    sup = kb.get("impacto")
    if not sup:
        return None
    sla = kb["policies"]["sla_dias"]
    horas = lambda f: sup["horas_remediacion"].get(f["kind"], 8)
    urg = ("P1", "P2")
    subestimados = [f for f in findings if f["prioridad"] == "P1" and f["prioridad_antes"] != "P1"]
    salen = [f for f in findings if f["prioridad_antes"] in urg and f["prioridad"] not in urg]
    entran = [f for f in findings if f["cambio"] > 0]
    dias = sum(sla[f["prioridad_antes"]] - sla[f["prioridad"]] for f in entran)
    h_salen = sum(horas(f) for f in salen)
    h_entran = sum(horas(f) for f in entran)
    return {
        "p1_subestimados": [{"id": f["id"], "de": f["prioridad_antes"], "cve": f.get("cve"), "app": f["app_id"]} for f in subestimados],
        "urgentes_antes": sum(1 for f in findings if f["prioridad_antes"] in urg),
        "urgentes_despues": sum(1 for f in findings if f["prioridad"] in urg),
        "ruido_fuera_de_ventana_urgente": [f["id"] for f in salen],
        "horas_liberadas": h_salen,
        "horas_reasignadas_a_riesgo_real": h_entran,
        "horas_redirigidas": h_salen + h_entran,
        "costo_redirigido_usd": (h_salen + h_entran) * sup["costo_hora_usd"],
        "dias_exposicion_evitados": dias,
        "mttr_objetivo_subestimados": {"sin_contexto": round(sum(sla[f["prioridad_antes"]] for f in subestimados) / len(subestimados)) if subestimados else None,
                                       "con_contexto": sla["P1"] if subestimados else None},
        "supuestos": sup,
    }


def campaigns(findings: list[dict], kb: dict) -> list[dict]:
    """Campañas por causa raíz: un patrón de la línea base (el "CÓMO") que cierra varios hallazgos a la vez."""
    sup = kb.get("impacto") or {"horas_remediacion": {}}
    grupos: dict[tuple, dict] = {}
    for f in findings:
        if f["kind"] == "secret":
            continue  # los secretos se rotan uno a uno: no son campaña
        patron = f.get("patron") or f'Sin patrón en la línea base ({f["cwe"]})'
        key = (patron, "IaC" if f["kind"] == "iac" else "Código y dependencias")
        g = grupos.setdefault(key, {"patron": patron, "frente": key[1], "cwe": set(), "apps": set(), "repos": set(),
                                    "hallazgos": [], "conteo": {p: 0 for p in PRIO}, "riesgo": 0, "horas": 0})
        g["cwe"].add(f["cwe"])
        g["apps"].add(f["app_id"] or "SIN-ONBOARDING")
        g["repos"].update(f["repos"])
        g["hallazgos"].append(f["id"])
        g["conteo"][f["prioridad"]] += 1
        g["riesgo"] += PESO[f["prioridad"]]
        g["horas"] += sup["horas_remediacion"].get(f["kind"], 8)
    out = []
    for g in grupos.values():
        out.append({**g, "cwe": sorted(g["cwe"]), "apps": sorted(g["apps"]), "repos": sorted(g["repos"]),
                    "n": len(g["hallazgos"]), "riesgo_por_hora": round(g["riesgo"] / g["horas"], 2) if g["horas"] else 0})
    return sorted(out, key=lambda g: (-g["riesgo"], -g["n"]))


def build_results(alerts: list[dict], findings: list[dict], kb: dict, data_dir: Path, modo: str) -> dict:
    pol = kb["policies"]
    before = {p: sum(1 for f in findings if f["prioridad_antes"] == p) for p in PRIO}
    after = {p: sum(1 for f in findings if f["prioridad"] == p) for p in PRIO}
    return {
        "meta": {"organizacion": "Contoso Bank (datos ficticios)", "fecha_corte": str(kb["today"]),
                 "politica": pol["version"], "modo": modo, "sla_dias": pol["sla_dias"], "tope_credito": pol["credito"]["tope_total_niveles"],
                 "alertas_recibidas": len(alerts), "hallazgos": len(findings),
                 "fuentes": sorted({a["source"] for a in alerts})},
        "kpis": {
            "antes": before, "despues": after,
            "suben": sum(1 for f in findings if f["cambio"] > 0),
            "bajan": sum(1 for f in findings if f["cambio"] < 0),
            "iguales": sum(1 for f in findings if f["cambio"] == 0),
            "por_piso": sum(1 for f in findings if f["piso"]),
            "con_credito": sum(1 for f in findings if any(c["elegible"] for c in f["creditos"])),
            "credito_denegado": sum(1 for f in findings if f["creditos"] and not any(c["elegible"] for c in f["creditos"])),
            "sin_onboarding": sum(1 for f in findings if not f["app_id"]),
            "debates": sum(1 for f in findings if f["debate"]),
        },
        "apps": app_summary(findings, kb),
        "palanca": leverage(findings, kb),
        "impacto": impact(findings, kb),
        "sombra": shadow_metrics(findings, data_dir / "shadow" / "analyst_labels.yaml"),
        "integraciones": integrations_summary(alerts, findings, kb),
        "ssvc": ssvc_summary(findings),
        "campanas": campaigns(findings, kb),
        "intel": kb.get("intel"),
        "hallazgos": findings,
    }


def write_outputs(results: dict, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    p = out_dir / "results.json"
    p.write_text(json.dumps(results, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    written.append(p)

    by_id = {f["id"]: f for f in results["hallazgos"]}
    with (out_dir / "audit.jsonl").open("w", encoding="utf-8") as fh:
        for f in results["hallazgos"]:
            fh.write(json.dumps({"hallazgo": f["id"], "refs": f["refs"], "politica": results["meta"]["politica"],
                                 "modo": results["meta"]["modo"], "prioridad": f["prioridad"], "piso": f["piso"],
                                 "creditos": [{k: c[k] for k in ("control", "elegible", "niveles")} for c in f["creditos"]],
                                 "sustento": f["sustento"], "aprobador": None}, ensure_ascii=False, default=str) + "\n")
    written.append(out_dir / "audit.jsonl")

    lines = [f'# Backlog priorizado por aplicación — {results["meta"]["organizacion"]}',
             f'Política {results["meta"]["politica"]} · corte {results["meta"]["fecha_corte"]} · modo {results["meta"]["modo"]}', ""]
    for app in results["apps"]:
        lines += [f'## {app["app_id"]} · {app["nombre"]} — índice de riesgo {app["indice_riesgo"]}', "",
                  "| ID | Hallazgo | CWE | Repos | GHAS | Agente | SLA | Sustento |", "|---|---|---|---|---|---|---|---|"]
        for fid in app["hallazgos"]:
            f = by_id[fid]
            lines.append(f'| {f["id"]} | {f["title"]} | {f["cwe"]} | {", ".join(f["repos"])} | {f["prioridad_antes"]} | '
                         f'**{f["prioridad"]}** | {(str(f["sla_dias"]) + " d") if f["sla_dias"] is not None else "gate PR"} | {f["sustento"]} |')
        lines.append("")
    if results["palanca"]:
        lines += ["## Acciones de mayor palanca", ""]
        for a in results["palanca"]:
            lines.append(f'- **{a["accion"]}** → ' + ", ".join(f'{h["id"]} {h["de"]}→{h["a"]}' for h in a["hallazgos"]))
        lines.append("")
    s = results["sombra"]
    lines += ["## Modo sombra", "",
              f'- Coincidencia exacta con analistas: {s["coincidencia_exacta"]:.0%}',
              f'- Coincidencia ±1 nivel: {s["coincidencia_1_nivel"]:.0%}',
              f'- Bajadas incorrectas en P1/P2 del analista: {s["bajadas_incorrectas_p1p2"]}', ""]
    for r in s["filas"]:
        if not r["coincide"]:
            lines.append(f'- {r["id"]}: agente {r["agente"]} vs analista {r["analista"]} ({r["direccion"]}). '
                         f'Revisión: {(r["revision"] or {}).get("clasificacion", "pendiente")} — {(r["revision"] or {}).get("detalle", "")}')
    p = out_dir / "reporte.md"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    written.append(p)
    return written
