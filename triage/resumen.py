"""Vista simple para el banco: de dónde sale cada decisión, en cinco pasos y en lenguaje llano.

1. Herramientas (qué encontraron) → 2. Contexto del banco (KB) → 3. Ponderación determinista (política)
→ 4. Capa de IA (no determinista: propone y redacta, no decide) → 5. Validación en runtime → Resultado.

Cada pieza declara su estado: "real" (corre con datos reales), "simulado" (datos ficticios, no es evidencia)
o "pendiente" (diseñado, sin activar). Así nadie confunde una demo con un control en producción.
"""
from __future__ import annotations

import os
from collections import Counter
from datetime import date, timedelta

PRIO = ["P1", "P2", "P3", "P4"]
HERRAMIENTAS = [  # (nombre en la alerta, qué revisa, estado)
    ("CodeQL", "código (SAST)", "real"),
    ("Bandit", "código Python (SAST)", "real"),
    ("Checkov", "infraestructura como código", "real"),
    ("Trivy", "dependencias, configuraciones y secretos", "real"),
    ("Dependabot", "dependencias con CVE", "real"),
    ("Secret scanning", "secretos en el repo", "real"),
    ("MDASH", "IA que intenta explotar el hallazgo", "simulado"),
]
VALIDOS = {"bloqueo", "aplicado"}


def _d(v) -> date | None:
    if isinstance(v, date):
        return v
    try:
        return date.fromisoformat(str(v))
    except (TypeError, ValueError):
        return None


def _origin(f: dict, refs: set) -> str:
    return "webhook" if any(r in refs for r in f["refs"]) else "base"


def _controles(kb: dict) -> dict:
    hoy = _d(kb.get("today")) or date.today()
    pol = kb["policies"]["credito"]
    out = {"total": 0, "vigentes": 0, "por_vencer": 0, "vencidos": 0, "sin_desplegar": 0, "detalle": []}
    for c in kb["controls"].values():
        out["total"] += 1
        dep = c.get("desplegado") or {}
        ef = c.get("efectivo") or {}
        vence = _d(ef.get("vence"))
        verificado = _d(dep.get("verificado"))
        desplegado_ok = dep.get("estado") in VALIDOS and verificado and (hoy - verificado).days <= pol["evidencia_desplegado_max_dias"]
        if not desplegado_ok:
            estado = "sin_desplegar"
        elif vence and vence < hoy:
            estado = "vencidos"
        elif vence and vence <= hoy + timedelta(days=30):
            estado = "por_vencer"
        else:
            estado = "vigentes"
        out[estado] += 1
        out["detalle"].append({"id": c["id"], "nombre": c.get("nombre"), "capa": c.get("capa"), "estado": estado,
                               "prueba": ef.get("prueba"), "resultado": ef.get("resultado"), "vence": ef.get("vence"),
                               "desplegado": dep.get("estado")})
    out["fecha"] = str(hoy)
    return out


def _plano(f: dict) -> list[dict]:
    """La traza técnica de un hallazgo, contada en pasos que entiende alguien de negocio."""
    pasos = [{"paso": "Lo encontró", "texto": " y ".join(f["sources"]) + f' en {", ".join(f["repos"])}'
              + (f' ({len(f["refs"])} alertas que eran el mismo problema)' if len(f["refs"]) > 1 else "")}]
    ctx = f'Pertenece a {f.get("app_id") or "un repo sin dueño registrado"}'
    if f.get("app_id"):
        ctx += f', tier {f["tier"]}, expuesta a {f["exposicion"]}, maneja datos {", ".join(f.get("dato") or []) or "—"}'
    if f.get("amenazas"):
        ctx += f'. Está en el threat model ({", ".join(t["id"] for t in f["amenazas"])})'
    pasos.append({"paso": "Contexto del banco", "texto": ctx})
    if f.get("piso"):
        reg = f'Regla que ningún control rebaja: {f["piso"]}'
    elif f.get("regla_fija"):
        reg = f'Regla fija {f["regla_fija"]}'
    else:
        reg = f'Puntaje {f.get("puntaje")} según la política'
        eleg = [c for c in f.get("creditos") or [] if c.get("elegible") and not c.get("suspendido")]
        susp = [c for c in f.get("creditos") or [] if c.get("suspendido")]
        if eleg:
            reg += (f'; baja un nivel porque {eleg[0]["control"]} tiene evidencia vigente'
                    + (" y una validación específica de este hallazgo" if eleg[0].get("validacion") else ""))
        elif susp:
            reg += f'; {susp[0]["control"]} tiene evidencia para la familia de ataque, pero no para esta variante: no baja'
        elif f.get("creditos"):
            c = f["creditos"][0]
            reg += f'; no baja por {c["control"]}: {str(c.get("motivo") or "sin evidencia vigente").rstrip(".")}'
        if f.get("regla_rebaja"):
            reg += f'; {f["regla_rebaja"]} (sin runtime en Azure)'
    if f.get("kev"):
        reg += ". Está en la lista de CISA de vulnerabilidades explotadas"
    if f.get("epss") is not None:
        reg += f'. Probabilidad de explotación (EPSS) {f["epss"]:.0%}'
    pasos.append({"paso": "Ponderación", "texto": reg})
    rt = []
    az = f.get("azure") or {}
    if az:
        rt.append("Azure ve recursos desplegados" if az.get("observado") else "Azure no ve nada desplegado de este repo")
    if f.get("perception"):
        rt.append("Perception (simulado) " + ("ve un cambio frente a la arquitectura" if f["perception"].get("drift") else "confirma la arquitectura"))
    pasos.append({"paso": "Validación en runtime", "texto": "; ".join(rt) or "Sin señal de runtime"})
    vp = f.get("validacion_pendiente")
    if vp:
        pasos.append({"paso": "Planificador", "texto": f'{vp["pregunta"]} Se pidió a {" o ".join(vp["especialistas"])}; {vp["efecto"]}.'})
    pasos.append({"paso": "Decisión", "texto": f'{f["prioridad"]} (GHAS solo habría dicho {f["prioridad_antes"]}): '
                  + (f'atender en {f["sla_dias"]} días' if f.get("sla_dias") is not None else "corregir en el PR antes del merge")
                  + (f' con {f["patron"].split(" · ")[0]}' if f.get("patron") else "")})
    return pasos


def _perception_real() -> dict:
    from .perception import resumen as perc
    return perc()


def build(results: dict, kb: dict, feed: list[dict], solo_webhook: bool, azure: dict | None, intel: dict | None) -> dict:
    refs = {x["alerta"]["ref"] for x in feed}
    fs = [f for f in results["hallazgos"] if not solo_webhook or _origin(f, refs) == "webhook"]
    alertas = sum(len(f["refs"]) for f in fs)
    canon = {n.lower(): n for n, _, _ in HERRAMIENTAS}
    por_fuente = Counter(canon.get(l["source"].lower(), l["source"]) for f in fs for l in f["locations"])

    herramientas = [{"nombre": n, "revisa": r, "estado": e, "alertas": por_fuente.get(n, 0)} for n, r, e in HERRAMIENTAS]
    otras = [s for s in por_fuente if s not in {h[0] for h in HERRAMIENTAS}]
    herramientas += [{"nombre": s, "revisa": "otro buscador (SARIF)", "estado": "real", "alertas": por_fuente[s]} for s in otras]

    apps_vis = {f["app_id"] for f in fs if f.get("app_id")}
    apps = list(kb["apps"].values()) if isinstance(kb["apps"], dict) else kb["apps"]
    con_amenaza = sum(1 for f in fs if f.get("amenazas"))
    sin_modelar = sum(1 for f in fs if f.get("app_id") and f["kind"] in ("code", "iac") and not f.get("amenazas"))
    contexto = {
        "apps": len(apps), "apps_con_hallazgos": len(apps_vis),
        "rutas": sum(len(a.get("rutas") or []) for a in apps),
        "amenazas": sum(len(a.get("amenazas") or []) for a in apps),
        "hallazgos_en_threat_model": con_amenaza, "hallazgos_sin_modelar": sin_modelar,
        "patrones": len(kb["patterns"]) + len(kb.get("patterns_iac") or {}),
        "controles": _controles(kb),
        "sin_onboarding": sum(1 for f in fs if not f.get("app_id")),
    }

    pol = kb["policies"]
    cambio = Counter("sube" if f["cambio"] > 0 else "baja" if f["cambio"] < 0 else "igual" for f in fs)
    determinista = {
        "politica": pol["version"],
        "pisos": sum(1 for f in fs if f.get("piso")),
        "con_credito": sum(1 for f in fs if any(c.get("elegible") for c in f.get("creditos") or [])),
        "rebaja_por_evidencia": sum(1 for f in fs if f.get("regla_rebaja")),
        "reglas_fijas": sum(1 for f in fs if f.get("regla_fija")),
        "kev": sum(1 for f in fs if f.get("kev")),
        "epss_alto": sum(1 for f in fs if (f.get("epss") or 0) >= pol["modificadores"]["epss_alto"]["umbral"]),
        "suben": cambio["sube"], "bajan": cambio["baja"], "igual": cambio["igual"],
        "intel": intel or {},
        "ssvc_coincide": sum(1 for f in fs if (f.get("ssvc") or {}).get("discrepancia") == 0),
    }

    from .llm import enabled as llm_enabled
    llm_activo = llm_enabled()
    ia = {
        "piezas": [
            {"nombre": "Redacción del sustento", "estado": "real" if llm_activo else "pendiente",
             "texto": ("Un modelo de Azure OpenAI redacta el sustento a partir de hechos del KB."
                       if llm_activo else
                       "Diseñado (Azure OpenAI con Managed Identity), sin activar: la suscripción aún no tiene cuota de modelos. "
                       "Hoy el sustento sale de plantillas deterministas.")},
            {"nombre": "Debate de controles", "estado": "real",
             "texto": "Hoy es un juez determinista con catálogo de argumentos; el modelo solo podrá proponer argumentos."},
            {"nombre": "Validación de explotabilidad (MDASH)", "estado": "simulado",
             "texto": "Datos ficticios hasta tener cuota de modelos en Defender. No cambia el puntaje."},
        ],
        "debates": sum(1 for f in fs if f.get("debate")),
        "regla": "La IA propone y redacta; la prioridad la fija la política. Nada de la IA puede bajar un piso.",
    }

    az = azure or {}
    recursos = [x for s in (az.get("senales") or {}).values() for x in s.get("recursos", [])]
    runtime = {
        "azure": {"estado": "real" if az.get("estado") == "ok" else "pendiente", "visto": az.get("visto"),
                  "recursos": len(recursos), "expuestos": sum(1 for x in recursos if x.get("expuesto_internet")),
                  "repos": sorted((az.get("senales") or {}).keys())},
        "perception": {"estado": "simulado" if kb["perception"].get("simulado", True) else "real",
                       "senales": len(kb["perception"].get("senales") or {}),
                       "drift": sum(1 for f in fs if f.get("drift")),
                       "real": _perception_real()},
    }

    antes = Counter(f["prioridad_antes"] for f in fs)
    despues = Counter(f["prioridad"] for f in fs)
    orden = sorted(fs, key=lambda f: (PRIO.index(f["prioridad"]), -(f.get("puntaje") or 0)))
    urgentes = [{"id": f["id"], "titulo": f["title"], "app": f.get("app_id") or "sin app", "prioridad": f["prioridad"],
                 "antes": f["prioridad_antes"], "dias": f["sla_dias"], "fuentes": f["sources"],
                 "por_que": f.get("sustento"), "como": f.get("patron")} for f in orden if f["prioridad"] in ("P1", "P2")][:6]
    ejemplo = next((f for f in orden if len(f["sources"]) > 1 and f["prioridad"] == "P1"), orden[0] if orden else None)

    return {
        "meta": {"solo_webhook": solo_webhook, "politica": pol["version"]},
        "flujo": {"herramientas": herramientas, "alertas": alertas, "hallazgos": len(fs),
                  "duplicados": alertas - len(fs)},
        "contexto": contexto, "determinista": determinista, "ia": ia, "runtime": runtime,
        "resultado": {"antes": {p: antes.get(p, 0) for p in PRIO}, "despues": {p: despues.get(p, 0) for p in PRIO},
                      "urgentes": urgentes},
        "ejemplo": {"id": ejemplo["id"], "titulo": ejemplo["title"], "prioridad": ejemplo["prioridad"],
                    "pasos": _plano(ejemplo)} if ejemplo else None,
    }
