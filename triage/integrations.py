"""Integraciones simuladas con MDASH (buscador agéntico) y Microsoft Perception (contexto runtime).

Ninguna llama a una API real: leen archivos de data/integraciones con el mismo contrato que tendría la
integración real (SARIF con propiedades de validación para MDASH; señales por repo para Perception).

Principios:
- MDASH aporta evidencia de explotabilidad. No cambia el puntaje: una validación "confirmado" se cita en el
  expediente y en el debate; "no alcanzable" marca el hallazgo para revisión de AppSec, sin bajarlo.
- Perception aporta exposición y datos sensibles observados. Si contradice el AS-IS del KB, gana el peor caso
  para la exposición (insumo que la política ya pondera) y se marca drift para actualizar el onboarding.
  Datos sensibles no registrados solo se marcan: el tier lo cambia el gobierno, no el agente.
"""
from __future__ import annotations

import json
from pathlib import Path


def load_perception(path: Path) -> dict:
    if not path.exists():
        return {"senales": {}}
    doc = json.loads(path.read_text(encoding="utf-8"))
    # Origen explícito: una señal simulada se muestra pero no sirve de evidencia para reglas de gobierno.
    simulado = doc.get("simulado", "simulado" in (doc.get("_fuente") or "").lower())
    return {"fuente": doc.get("_fuente"), "visto": doc.get("visto"), "senales": doc.get("senales", {}),
            "simulado": bool(simulado)}


def overlay_perception(kb: dict, path: Path) -> None:
    extra = load_perception(path)
    kb["perception"]["senales"] = {**kb["perception"]["senales"], **extra["senales"]}
    kb["perception"]["visto"] = extra.get("visto") or kb["perception"].get("visto")


def apply_mdash(f: dict) -> str:
    """Resume las validaciones MDASH del hallazgo. Devuelve el texto para el paso Normalizar."""
    vals = [v for v in f.get("validaciones", []) if v]
    if not vals:
        f["mdash"] = None
        return ""
    conf = [v for v in vals if v.get("veredicto") == "confirmado"]
    noalc = [v for v in vals if v.get("veredicto") == "no_alcanzable"]
    if conf:
        v = conf[0]
        f["mdash"] = {"veredicto": "confirmado", "etapa": v.get("etapa"), "ruta": v.get("ruta"), "evidencia": v.get("evidencia")}
        return f'MDASH confirmó la explotabilidad (etapa {v.get("etapa")}): {v.get("evidencia")}'
    v = noalc[0]
    f["mdash"] = {"veredicto": "no_alcanzable", "etapa": v.get("etapa"), "ruta": None, "evidencia": v.get("evidencia")}
    f["revision_fp"] = True
    return (f'MDASH lo considera no alcanzable ({v.get("evidencia")}). Se marca para revisión de AppSec; '
            'la prioridad no baja por una afirmación sin prueba del KB')


def apply_perception(f: dict, kb: dict) -> str:
    """Contrasta las señales de Perception con el AS-IS. Devuelve el texto para el paso Enriquecer."""
    senales = {r: s for r, s in kb.get("perception", {}).get("senales", {}).items() if r in f["repos"]}
    f["perception"] = None
    f["drift"] = []
    if not senales:
        return ""
    expuesto = any(s.get("expuesto_internet") for s in senales.values())
    datos = sorted({d for s in senales.values() for d in s.get("datos_sensibles", [])})
    rutas = [s["ruta_ataque"] for s in senales.values() if s.get("ruta_ataque")]
    if expuesto and f["exposicion"] == "interna":
        f["drift"].append("exposición: el AS-IS dice interna, Perception la ve expuesta a internet")
        f["exposicion"] = "internet"
    nuevos = [d for d in datos if d not in f["dato"]]
    if nuevos and f["app_id"]:
        f["drift"].append(f'datos: Perception ve {", ".join(nuevos)} y el perfil de riesgo dice {", ".join(f["dato"]) or "—"}')
    f["perception"] = {"expuesto_internet": expuesto, "datos_sensibles": datos, "rutas_ataque": rutas,
                       "simulado": kb["perception"].get("simulado", True),
                       "visto": kb["perception"].get("visto"), "drift": list(f["drift"])}
    if f["drift"]:
        return "Perception: DRIFT frente al AS-IS → " + "; ".join(f["drift"]) + ". Se usa el peor caso para la exposición y se pide actualizar el onboarding"
    return "Perception confirma el AS-IS" + (f' (ruta observada: {rutas[0]})' if rutas else "")


def summary(alerts: list[dict], findings: list[dict], kb: dict) -> dict:
    md_alerts = [a for a in alerts if a["source"] == "MDASH"]
    return {
        "mdash": {
            "alertas": len(md_alerts),
            "unicas": sum(1 for f in findings if f["sources"] == ["MDASH"]),
            "confirman_ghas": sum(1 for f in findings if "MDASH" in f["sources"] and len(f["sources"]) > 1
                                  and (f.get("mdash") or {}).get("veredicto") == "confirmado"),
            "no_alcanzables": sum(1 for f in findings if (f.get("mdash") or {}).get("veredicto") == "no_alcanzable"),
            "simulado": True,
        },
        "perception": {
            "repos_observados": len(kb.get("perception", {}).get("senales", {})),
            "hallazgos_con_drift": sum(1 for f in findings if f.get("drift")),
            "repos_con_drift": sorted({r for f in findings if f.get("drift") for r in f["repos"]}),
            "visto": kb.get("perception", {}).get("visto"),
            "simulado": True,
        },
    }
