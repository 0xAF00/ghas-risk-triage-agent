"""Lógica de procesamiento: normalizar → enriquecer → pisos → mapear → debatir → motor de reglas."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath

from . import azure_runtime, ssvc
from .debate import run_debate
from .integrations import apply_mdash, apply_perception

SEV_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
PRIO = ["P1", "P2", "P3", "P4"]


def _p(n: int) -> str:
    return PRIO[max(0, min(3, n - 1))]


def _n(p: str) -> int:
    return PRIO.index(p) + 1


# ---------------------------------------------------------------- 1. Normalizar
# Fuente principal de un hallazgo con varias alertas: la alerta del sistema de registro (GHAS) con más evidencia
# (flujo de datos > patrón). MDASH no es principal: su veredicto entra como validación adjunta. Orden configurable
# en reglas_externas.yaml (confianza_fuentes).
CONFIANZA_DEFECTO = ["CodeQL", "Secret scanning", "Dependabot", "Trivy", "Checkov", "Bandit", "MDASH"]


def _principal(f: dict, kb: dict) -> None:
    """El id, el título y la regla del hallazgo salen de la fuente de mayor confianza (no del orden alfabético
    de las referencias). Además fija el carril: producción si alguna alerta está en la rama principal; si todas
    viven solo en pull requests, carril "pr" (gate del merge)."""
    orden = (kb.get("reglas_externas") or {}).get("confianza_fuentes") or CONFIANZA_DEFECTO
    rango = {n.lower(): i for i, n in enumerate(orden)}
    locs = sorted(f["locations"], key=lambda l: (rango.get(str(l["source"]).lower(), len(rango)), l["ref"]))
    p = locs[0]
    if p["ref"] != f["id"]:
        f["normalizacion"].append(f'Evidencia principal: {p["ref"]} ({p["source"]}), la fuente de mayor confianza')
    f["locations"] = locs
    f["id"], f["title"], f["rule"] = p["ref"], p.get("title") or f["title"], p.get("rule") or f["rule"]
    f["sources"] = list(dict.fromkeys(l["source"] for l in locs))
    prs = sorted({l["pr"] for l in locs if l.get("pr")})
    f["carril"] = "produccion" if any(l.get("carril", "produccion") == "produccion" for l in locs) else "pr"
    f["prs"] = prs
def normalize(alerts: list[dict], kb: dict) -> list[dict]:
    """Elimina duplicados entre buscadores y agrupa la misma causa raíz en varios repos de una app."""
    alerts = sorted(alerts, key=lambda a: a["ref"])
    findings: list[dict] = []

    def merge(f: dict, a: dict, motivo: str) -> None:
        f["refs"].append(a["ref"])
        if a["source"] not in f["sources"]:
            f["sources"].append(a["source"])
        if a["repo"] not in f["repos"]:
            f["repos"].append(a["repo"])
        f["locations"].append({"repo": a["repo"], "file": a["file"], "line": a["line"], "source": a["source"], "ref": a["ref"],
                               "carril": a.get("carril") or "produccion", "rama": a.get("rama"), "pr": a.get("pr"),
                               "title": a["title"], "rule": a["rule"]})
        f["validaciones"].append(a.get("validacion"))
        if SEV_ORDER[a["severity"]] > SEV_ORDER[f["severity"]]:
            f["severity"] = a["severity"]
        f["normalizacion"].append(motivo)

    for a in alerts:
        target = None
        motivo = ""
        for f in findings:
            if f["kind"] != a["kind"] or f["cwe"] != a["cwe"]:
                continue
            if a["kind"] == "dependency" and a.get("cve") and a["cve"] == f.get("cve") and a["repo"] in f["repos"] \
                    and a["source"] not in f["sources"]:
                target, motivo = f, f'{a["ref"]} ({a["source"]}) reporta el mismo {a["cve"]} que {f["id"]}: duplicado eliminado'
                break
            if a["kind"] == "secret" and a["repo"] in f["repos"] and a["source"] not in f["sources"] \
                    and a.get("file") in [l["file"] for l in f["locations"]]:
                target, motivo = f, f'{a["ref"]} ({a["source"]}) es el mismo secreto que {f["id"]}: duplicado eliminado'
                break
            if a["kind"] in ("code", "iac"):
                same_place = any(
                    l["repo"] == a["repo"] and l["file"] == a["file"] and abs((l["line"] or 0) - (a["line"] or 0)) <= 5
                    for l in f["locations"])
                if same_place and a["source"] not in f["sources"]:
                    target, motivo = f, f'{a["ref"]} ({a["source"]}) es el mismo hallazgo que {f["id"]}: duplicado eliminado'
                    break
                app_a = kb["repo_index"].get(a["repo"], {}).get("app_id")
                app_f = kb["repo_index"].get(f["repos"][0], {}).get("app_id")
                if (app_a and app_a == app_f and a["rule"] == f["rule"] and a["repo"] not in f["repos"]
                        and PurePosixPath(a["file"]).name == PurePosixPath(f["locations"][0]["file"]).name):
                    target, motivo = f, f'{a["ref"]} en {a["repo"]} comparte causa raíz con {f["id"]} (misma app, regla y componente): agrupado'
                    break
        if target:
            merge(target, a, motivo)
            continue
        findings.append({
            "id": a["ref"], "refs": [a["ref"]], "sources": [a["source"]], "repos": [a["repo"]],
            "kind": a["kind"], "rule": a["rule"], "cwe": a["cwe"], "severity": a["severity"], "title": a["title"],
            "cve": a.get("cve"), "scope": a.get("scope"), "package": a.get("package"),
            "validity": a.get("validity"), "secret_type": a.get("secret_type"), "epss_payload": a.get("epss"),
            "locations": [{"repo": a["repo"], "file": a["file"], "line": a["line"], "source": a["source"], "ref": a["ref"],
                           "carril": a.get("carril") or "produccion", "rama": a.get("rama"), "pr": a.get("pr"),
                           "title": a["title"], "rule": a["rule"]}],
            "normalizacion": [],
            "validaciones": [a.get("validacion")],
            "steps": [],
        })
    for f in findings:
        _principal(f, kb)
        detalle = "; ".join(f["normalizacion"]) or "Hallazgo único, formato SARIF canónico"
        md = apply_mdash(f)
        if md:
            detalle += ". " + md
        f["steps"].append({"paso": "Normalizar", "resultado": f'{len(f["refs"])} alerta(s) → 1 hallazgo', "detalle": detalle})
    return findings


# ---------------------------------------------------------------- 2. Enriquecer
def enrich(f: dict, kb: dict) -> None:
    app = kb["repo_index"].get(f["repos"][0])
    pol = kb["policies"]
    if app:
        perfil = app["perfil_riesgo"]
        rutas = [r for r in app["rutas"] if r["repo"] in f["repos"]]
        if not rutas:  # librería compartida: hereda las rutas de la app que la consume
            rutas = list(app["rutas"])
            ruta_nota = "librería compartida: hereda las rutas de la app"
        else:
            ruta_nota = ""
        f.update({
            "app_id": app["app_id"], "app_nombre": app["nombre"], "tier": perfil["tier"],
            "exposicion": perfil["exposicion"], "dato": perfil["dato"], "regulacion": perfil["regulacion"],
            "rutas": rutas,
            "amenazas": [t for t in app["amenazas"] if f["cwe"] in t["cwe"]],
        })
    else:
        f.update({"app_id": None, "app_nombre": "Sin onboarding", "tier": "desconocido", "exposicion": "desconocida",
                  "dato": [], "regulacion": [], "rutas": [], "amenazas": []})
        ruta_nota = "repo sin app-id"
    perc = apply_perception(f, kb)
    az = azure_runtime.apply(f, kb)
    f["en_produccion"] = any(r in kb["runtime"]["en_produccion"] for r in f["repos"])
    f["kev"] = bool(f.get("cve") and f["cve"] in kb["kev"])
    f["epss"] = kb["epss"].get(f.get("cve")) if f.get("cve") else None
    if f["epss"] is None and f.get("epss_payload") is not None:
        f["epss"] = f["epss_payload"]
    f["intel_fuente"] = {
        "kev": ("CISA KEV en vivo" if f.get("cve") in kb.get("kev_vivo", set()) else "extracto estático") if f["kev"] else None,
        "epss": (None if f["epss"] is None else
                 "FIRST en vivo" if f.get("cve") in kb.get("epss_vivo", {}) else
                 "payload de GitHub" if f.get("epss_payload") is not None and f.get("cve") not in kb["epss"] else
                 "extracto estático"),
    }
    f["patron"] = ((kb.get("patterns_iac") or {}).get(f["cwe"]) if f["kind"] == "iac" else None) or kb["patterns"].get(f["cwe"])
    rutas_txt = ", ".join(f'{r["id"]} ({r["tipo"]}: {" → ".join(r["capas"])})' for r in f["rutas"]) or "—"
    detalle = (f'App: {f["app_id"] or "—"} · tier {f["tier"]} · exposición {f["exposicion"]} · '
               f'dato: {", ".join(f["dato"]) or "—"} · rutas: {rutas_txt}'
               + (f" · {ruta_nota}" if ruta_nota else "")
               + (f' · KEV: sí' if f["kev"] else "")
               + (f' · EPSS {f["epss"]:.2f}' if f["epss"] is not None else "")
               + (f" · {perc}" if perc else "")
               + (f" · {az}" if az else ""))
    res = f'{f["repos"][0]} → {f["app_id"] or "sin app-id"}' + (" · drift" if f["drift"] else "")
    f["steps"].append({"paso": "Enriquecer", "resultado": res, "detalle": detalle})
    _ = pol


# ---------------------------------------------------------------- 3. Pisos
def check_floor(f: dict, kb: dict) -> dict | None:
    pol = kb["policies"]
    piso = None
    if f["kev"] and f["exposicion"] == "internet":
        piso = next(p for p in pol["pisos"] if p["id"] == "PISO-KEV-INTERNET")
    elif f["kind"] == "secret" and f.get("validity") == "active":
        piso = next(p for p in pol["pisos"] if p["id"] == "PISO-SECRETO-VALIDO")
    if piso:
        f["steps"].append({"paso": "¿Piso?", "resultado": f'Sí → {piso["prioridad"]} directo',
                           "detalle": f'{piso["id"]}: {piso["descripcion"]}. No pasa por el LLM ni por el debate.'})
    else:
        f["steps"].append({"paso": "¿Piso?", "resultado": "No", "detalle": "Ningún piso aplica; continúa al mapeo."})
    return piso


# ---------------------------------------------------------------- 4. Mapear
def map_controls(f: dict, kb: dict) -> list[dict]:
    if not f["app_id"]:
        f["steps"].append({"paso": "Mapear", "resultado": "Sin candidatos",
                           "detalle": "REGLA-SIN-ONBOARDING: el repo no tiene app-id; no se buscan controles hasta registrar la app."})
        return []
    ruta_ids = {r["id"] for r in f["rutas"]}
    candidatos = [c for c in kb["controls"].values()
                  if f["cwe"] in (c.get("cwe") or []) and c.get("efecto") == "reduce"
                  and ruta_ids & set(c.get("aplica_a_rutas") or [])]
    no_aplican = [c for c in kb["controls"].values()
                  if f["cwe"] in (c.get("cwe") or []) and c.get("efecto") != "reduce"]
    amen = ", ".join(f'{t["id"]} {t["titulo"]}' for t in f["amenazas"]) or "sin amenaza modelada"
    if candidatos:
        res = "Candidatos: " + ", ".join(c["id"] for c in candidatos)
    else:
        res = "Sin control candidato"
    detalle = f'{f["cwe"]} → {amen}.'
    if no_aplican:
        detalle += " No dan crédito por su efecto: " + ", ".join(f'{c["id"]} ({c["efecto"]})' for c in no_aplican) + "."
    f["steps"].append({"paso": "Mapear", "resultado": res, "detalle": detalle})
    return candidatos


# ---------------------------------------------------------------- 6. Motor de reglas
def score(f: dict, kb: dict) -> tuple[int, list[str]]:
    pol = kb["policies"]
    mods = pol["modificadores"]
    pts = pol["puntaje_base"][f["severity"]]
    trace = [f'base {f["severity"]} = {pts}']
    e = mods["exposicion"][f["exposicion"]]
    pts += e
    trace.append(f'exposición {f["exposicion"]} {e:+d}')
    t = mods["tier"].get(f["tier"], 0)
    pts += t
    trace.append(f'tier {f["tier"]} {t:+d}')
    if f["epss"] is not None and f["epss"] >= mods["epss_alto"]["umbral"]:
        pts += mods["epss_alto"]["puntos"]
        trace.append(f'EPSS {f["epss"]:.2f} {mods["epss_alto"]["puntos"]:+d}')
    if f.get("scope") == "development":
        pts += mods["dependencia_dev"]
        trace.append(f'dependencia de desarrollo {mods["dependencia_dev"]:+d}')
    return pts, trace


def check_rebaja(f: dict, kb: dict) -> tuple[dict | None, str]:
    """Reglas de rebaja por evidencia. Devuelve (regla, explicación). Sin sustento completo no hay rebaja."""
    pol = kb["policies"]
    for r in pol.get("reglas_rebaja") or []:
        if f["kind"] not in r["aplica_a"]:
            continue
        if f["severity"] in (r.get("excluye_severidad") or []):
            return None, f'{r["id"]} no aplica: severidad {f["severity"]} excluida por la política'
        faltan = []
        az = kb.get("azure") or {}
        vigente = az.get("estado") == "ok"
        if vigente and az.get("visto") not in (None, "prueba"):
            try:
                visto = datetime.strptime(az["visto"], "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)
                vigente = datetime.now(timezone.utc) - visto <= timedelta(hours=r.get("vigencia_lectura_horas", 24))
            except ValueError:
                vigente = False
        if not vigente:
            faltan.append("lectura real de Azure vigente")
        elif (f.get("azure") or {}).get("observado"):
            faltan.append("ausencia de runtime (Azure ve recursos con el tag del repo)")
        if f.get("en_produccion"):
            faltan.append("que el repo no esté en producción según el KB")
        perc = f.get("perception") or {}
        nota = ""
        if perc.get("expuesto_internet"):
            if perc.get("simulado", True):
                nota = " (Perception es simulado: su señal no cuenta como evidencia, ni a favor ni en contra)"
            else:
                faltan.append("que Perception no vea el repo expuesto")
        if faltan:
            return None, f'{r["id"]} sin sustento completo, no se rebaja. Falta: {"; ".join(faltan)}{nota}'
        return r, (f'{r["id"]}: Azure Resource Graph ({az.get("visto")}) no tiene ningún recurso con tag '
                   f'repo={f["repos"][0]} y el repo no figura en producción{nota}')
    return None, ""


def points_to_priority(pts: int, kb: dict) -> str:
    for p in PRIO:
        if pts >= kb["policies"]["puntaje_a_prioridad"][p]:
            return p
    return "P4"


def process(findings: list[dict], kb: dict) -> list[dict]:
    pol = kb["policies"]
    for f in findings:
        enrich(f, kb)
        f["prioridad_antes"] = pol["prioridad_por_severidad_ghas"][f["severity"]]
        piso = check_floor(f, kb)
        f["piso"] = piso["id"] if piso else None
        f["debate"] = []
        f["creditos"] = []
        f["acciones_palanca"] = []
        f["regla_fija"] = None
        f["regla_rebaja"] = None
        f["regla_rebaja_detalle"] = None

        if piso:
            ruta_ids = {r["id"] for r in f["rutas"]}
            ignorados = [c["id"] for c in kb["controls"].values()
                         if f["cwe"] in (c.get("cwe") or []) and c.get("efecto") == "reduce"
                         and ruta_ids & set(c.get("aplica_a_rutas") or [])]
            f["steps"].append({"paso": "Mapear", "resultado": "Omitido", "detalle": "Resuelto por piso."
                               + (f' Existe {", ".join(ignorados)} en su ruta, pero el piso no admite crédito.' if ignorados else "")})
            f["steps"].append({"paso": "Debatir", "resultado": "Omitido", "detalle": "Resuelto por piso."})
            f["prioridad"] = piso["prioridad"]
            f["puntaje"], f["traza_puntaje"] = score(f, kb)
            f["steps"].append({"paso": "Motor de reglas", "resultado": f["prioridad"],
                               "detalle": f'Piso {piso["id"]} fija {piso["prioridad"]}; no admite crédito por controles.'})
        elif f["kind"] == "secret":
            regla = next(r for r in pol["reglas_fijas"] if r["id"] == "REGLA-SECRETO-INACTIVO")
            f["regla_fija"] = regla["id"]
            f["prioridad"] = regla["prioridad"]
            f["puntaje"], f["traza_puntaje"] = score(f, kb)
            f["steps"].append({"paso": "Mapear", "resultado": "Omitido", "detalle": "Secreto: los controles no compensan, solo rotar o retirar."})
            f["steps"].append({"paso": "Debatir", "resultado": "Omitido", "detalle": "Sin control candidato."})
            f["steps"].append({"paso": "Motor de reglas", "resultado": f["prioridad"], "detalle": f'{regla["id"]}: {regla["descripcion"]}.'})
        else:
            candidatos = map_controls(f, kb)
            pts, trace = score(f, kb)
            f["puntaje"], f["traza_puntaje"] = pts, trace
            base_p = points_to_priority(pts, kb)
            if candidatos:
                result = run_debate(f, candidatos, kb)
                f["debate"] = result["transcript"]
                f["creditos"] = result["creditos"]
                f["acciones_palanca"] = result["acciones"]
                elegibles = [c for c in result["creditos"] if c["elegible"]]
                f["steps"].append({"paso": "Debatir", "resultado": ("Crédito: " + ", ".join(c["control"] for c in elegibles)) if elegibles else "Sin crédito",
                                   "detalle": result["resumen"]})
            else:
                elegibles = []
                f["steps"].append({"paso": "Debatir", "resultado": "Omitido", "detalle": "No hay control candidato: no se debate."})
            credito = min(max((c["niveles"] for c in elegibles), default=0), pol["credito"]["tope_total_niveles"])
            if credito:
                credito = planificar(f, base_p, elegibles, kb, credito)
                elegibles = [c for c in elegibles if not c.get("suspendido")]
            regla, regla_txt = check_rebaja(f, kb)
            f["regla_rebaja"] = regla["id"] if regla else None
            f["regla_rebaja_detalle"] = regla_txt or None
            rebaja = min(max(credito, regla["niveles"] if regla else 0), pol["credito"]["tope_total_niveles"])
            f["prioridad"] = _p(_n(base_p) + rebaja)
            det = f'Puntaje {pts} ({"; ".join(trace)}) → {base_p}'
            if credito:
                det += f'; crédito −{credito} nivel por {elegibles[0]["control"]} (tope {pol["credito"]["tope_total_niveles"]}) → {f["prioridad"]}'
            if regla_txt:
                det += f'; {regla_txt}' + (f' → −{rebaja} nivel (tope compartido con el crédito) → {f["prioridad"]}' if regla and not credito else
                                           " (ya bajó por crédito; el tope no permite sumar)" if regla else "")
            if not f["app_id"]:
                det += "; marcado: requiere onboarding"
            f["steps"].append({"paso": "Motor de reglas", "resultado": f["prioridad"], "detalle": det})
            f["prioridad_sin_credito"] = base_p

        f["sla_dias"] = pol["sla_dias"][f["prioridad"]]
        if f.get("carril") == "pr":
            # Carril PR: el hallazgo solo existe en un pull request. Se corrige antes del merge (gate); no entra
            # al backlog ni corre SLA. Si llega a la rama principal, GitHub avisa y pasa a producción con SLA.
            gate = (pol.get("carril_pr") or {})
            f["sla_dias"] = None
            f["gate"] = {"accion": gate.get("accion", "Corregir en el PR antes del merge"),
                         "bloquea_merge": f["prioridad"] in gate.get("bloquea_desde", ["P1", "P2"]),
                         "prs": f.get("prs") or []}
            f["steps"].append({"paso": "Carril", "resultado": "Gate de PR",
                               "detalle": "Solo existe en " + (", ".join(f'PR #{n}' for n in f["gate"]["prs"]) or "una rama sin integrar")
                               + f'; {f["gate"]["accion"]}' + (" (bloquea el merge)" if f["gate"]["bloquea_merge"] else " (no bloquea)")
                               + "; sin SLA ni ticket de backlog."})
        f["cambio"] = _n(f["prioridad_antes"]) - _n(f["prioridad"])  # >0 sube, <0 baja
        f["sustento"] = build_rationale(f)
    ssvc.apply_all(findings, kb)
    return findings


def _validacion(f: dict, control: str, kb: dict) -> dict | None:
    """Prueba real y vigente de que el control frena ESTE hallazgo (no solo la familia de ataques)."""
    hoy = kb.get("today")
    archivos = {l["file"] for l in f["locations"]}
    for v in kb.get("validaciones") or []:
        if v.get("simulado") or v.get("control") != control or v.get("repo") not in f["repos"]:
            continue
        if v.get("regla") not in (f["rule"], f["cwe"]) or (v.get("archivo") and v["archivo"] not in archivos):
            continue
        if v.get("vence") and hoy and v["vence"] < hoy:
            continue
        return v
    return None


def planificar(f: dict, base_p: str, elegibles: list[dict], kb: dict, credito: int) -> int:
    """Planificador: el crédito de un control que bajaría a un candidato de prioridad alta se acepta solo con
    una validación específica del hallazgo (prueba purple o MDASH real). Sin ella, la prioridad no baja y se
    pide la validación al especialista: la evidencia que puede cambiar la decisión es la que se va a buscar."""
    plan = kb["policies"].get("planificador") or {}
    if base_p not in plan.get("validar_credito_desde", []):
        return credito
    c = elegibles[0]
    v = _validacion(f, c["control"], kb)
    if v and v.get("resultado") == "bloqueado":
        f["steps"].append({"paso": "Planificar", "resultado": "Crédito validado",
                           "detalle": f'{c["control"]} frena este hallazgo: {v.get("fuente")} {v.get("prueba", "")} ({v.get("fecha")}).'})
        c["validacion"] = {k: str(v.get(k)) for k in ("fuente", "prueba", "fecha", "vence")}
        return credito
    especialistas = (plan.get("especialistas") or {}).get(f["kind"]) or ["purple"]
    for x in elegibles:
        x["suspendido"] = True
    if v:  # hubo prueba y el control no lo frenó
        motivo = f'{c["control"]} no frenó este hallazgo en {v.get("fuente")} ({v.get("fecha")})'
        f["validacion_pendiente"] = None
    else:
        motivo = (f'{c["control"]} tiene evidencia para la familia {f["cwe"]}, pero no para esta variante '
                  f'({f["rule"]} en {f["locations"][0]["file"]})')
        f["validacion_pendiente"] = {"control": c["control"], "especialistas": especialistas,
                                     "pregunta": f'¿{c["control"]} frena este hallazgo en su ruta?',
                                     "efecto": f'si se valida, baja de {base_p} a {_p(_n(base_p) + credito)}'}
    f["steps"].append({"paso": "Planificar", "resultado": "Crédito en espera" if not v else "Crédito rechazado",
                       "detalle": motivo + f'; queda {base_p}'
                       + (f'; se pide validación a {" o ".join(especialistas)}' if not v else "") + "."})
    return 0


def build_rationale(f: dict) -> str:
    parts = []
    if f["piso"]:
        parts.append(f'Piso {f["piso"]} aplicado.')
    elif f["regla_fija"]:
        parts.append(f'Regla fija {f["regla_fija"]}.')
    else:
        parts.append(f'Contexto: {f["app_id"] or "repo sin onboarding"}, exposición {f["exposicion"]}, tier {f["tier"]}.')
        eleg = [c for c in f["creditos"] if c["elegible"] and not c.get("suspendido")]
        susp = [c for c in f["creditos"] if c.get("suspendido")]
        neg = [c for c in f["creditos"] if not c["elegible"]]
        if eleg:
            c = eleg[0]
            parts.append(f'Crédito por {c["control"]}: evidencia {c["evidencia"]}.')
        if susp:
            vp = f.get("validacion_pendiente")
            parts.append(f'Crédito por {susp[0]["control"]} en espera: falta validar que frena esta variante'
                         + (f' ({" o ".join(vp["especialistas"])})' if vp else "") + '; la prioridad no baja.'
                         if vp else f'Sin crédito por {susp[0]["control"]}: la validación específica mostró que no frena este hallazgo.')
        for c in neg:
            parts.append(f'Sin crédito por {c["control"]}: {c["motivo"].rstrip(".")}.')
        if not f["creditos"] and f["app_id"]:
            parts.append("Ningún control de la línea base mitiga este CWE en sus rutas.")
        if f.get("regla_rebaja_detalle"):
            parts.append(f["regla_rebaja_detalle"].rstrip(".") + ".")
    if f["amenazas"]:
        parts.append("Amenaza: " + ", ".join(t["id"] for t in f["amenazas"]) + ".")
    elif f["app_id"] and f["kind"] in ("code", "iac"):
        parts.append("Amenaza no modelada: retroalimentar el threat model de la app.")
    md = f.get("mdash") or {}
    if md.get("veredicto") == "confirmado":
        parts.append(f'MDASH confirmó la explotación (etapa {md["etapa"]}).')
    elif md.get("veredicto") == "no_alcanzable":
        parts.append("MDASH lo considera no alcanzable: revisión de AppSec antes de cerrarlo; la prioridad se mantiene.")
    if f.get("drift"):
        parts.append("Drift detectado por Perception: actualizar el onboarding de la app.")
    if f.get("carril") == "pr":
        prs = ", ".join(f"#{n}" for n in f.get("prs") or [])
        parts.append(f'Carril PR{(" " + prs) if prs else ""}: corregir antes del merge; sin SLA de backlog.')
    return " ".join(parts)
