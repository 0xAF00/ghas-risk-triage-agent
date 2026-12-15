"""SSVC (CISA Coordinator) determinista, como lente de comparación junto a la prioridad oficial.

Cada punto de decisión sale de datos ya presentes en el hallazgo (KEV, EPSS, MDASH, exposición, CWE, perfil de la
app) con las reglas de data/kb/ssvc.yaml. Devuelve la decisión, el vector, la traza y la discrepancia frente a la
prioridad oficial. No modifica la prioridad.
"""
from __future__ import annotations

PRIO = ["P1", "P2", "P3", "P4"]
NOMBRE = {"N": "ninguna", "P": "PoC", "A": "activa", "Y": "sí", "T": "total", "L": "bajo", "M": "medio", "H": "alto"}


def _explotacion(f: dict, cfg: dict) -> tuple[str, str]:
    if f.get("kev"):
        return "A", f'activa: {f.get("cve")} está en CISA KEV'
    if (f.get("mdash") or {}).get("veredicto") == "confirmado":
        return "P", "PoC: MDASH reprodujo la explotación"
    if f.get("kind") == "secret" and f.get("validity") == "active":
        return "P", "PoC: el secreto está expuesto y validado como activo"
    umbral = cfg["explotacion"]["umbral_poc"]
    if f.get("epss") is not None and f["epss"] >= umbral:
        return "P", f'PoC (proxy): EPSS {f["epss"]:.2f} >= {umbral}'
    return "N", "ninguna: no está en KEV, sin PoC conocido" + (f' (EPSS {f["epss"]:.2f})' if f.get("epss") is not None else "")


def _automatizable(f: dict, cfg: dict) -> tuple[str, str]:
    c = cfg["automatizable"]
    if f.get("exposicion") not in c["exposiciones"]:
        return "N", f'no: exposición {f.get("exposicion")}'
    if f.get("kind") == "iac" and not (f.get("azure") or {}).get("expuesto_internet"):
        return "N", "no: IaC sin recurso desplegado expuesto"
    if f.get("cwe") in c["cwe"]:
        return "Y", f'sí: {f["cwe"]} explotable sin interacción y la app está expuesta'
    return "N", f'no: {f.get("cwe")} requiere interacción o condiciones adicionales'


def _impacto(f: dict, cfg: dict) -> tuple[str, str]:
    c = cfg["impacto_tecnico_total"]
    if f.get("kind") == "dependency":
        if f.get("severity") in c["dependencia_severidades"]:
            return "T", "total: dependencia con vulnerabilidad crítica"
        return "P", f'parcial: dependencia {f.get("severity")}'
    if f.get("cwe") in c["cwe"]:
        return "T", f'total: {f["cwe"]} da control o divulgación total del componente'
    return "P", f'parcial: {f.get("cwe")} da control limitado'


def _mision(f: dict, cfg: dict) -> tuple[str, str]:
    c = cfg["mision_bienestar"]
    if not f.get("app_id"):
        lvl = {"alto": "H", "medio": "M", "bajo": "L"}[c["sin_app"]]
        return lvl, "sin onboarding: se asume medio (conservador)"
    tier, dato = f.get("tier"), set(f.get("dato") or [])
    if tier in c["alto"]["tier"] and dato & set(c["alto"]["dato"]):
        return "H", f'alto: tier {tier} con datos {", ".join(sorted(dato))}'
    if tier in c["medio"]["tier"]:
        return "M", f"medio: tier {tier}"
    return "L", f"bajo: tier {tier}"


def evaluate(f: dict, cfg: dict) -> dict | None:
    if not cfg:
        return None
    e, te = _explotacion(f, cfg)
    a, ta = _automatizable(f, cfg)
    t, tt = _impacto(f, cfg)
    m, tm = _mision(f, cfg)
    tabla = {tuple(r[:4]): r[4] for r in cfg["tabla"]}
    decision = tabla[(e, a, t, m)]
    equiv = cfg["equivalencia"][decision]
    oficial = f.get("prioridad")
    disc = (PRIO.index(oficial) - PRIO.index(equiv)) if oficial in PRIO else 0  # >0: SSVC es más urgente
    return {"decision": decision, "vector": f"E:{e}/A:{a}/TI:{t}/MWI:{m}",
            "puntos": {"explotacion": te, "automatizable": ta, "impacto_tecnico": tt, "mision_bienestar": tm},
            "equivalente": equiv, "discrepancia": disc,
            "lectura": ("coincide con la prioridad oficial" if disc == 0 else
                        f'SSVC es {"más" if disc > 0 else "menos"} urgente ({equiv} vs {oficial})')}


def apply_all(findings: list[dict], kb: dict) -> None:
    cfg = kb.get("ssvc")
    for f in findings:
        f["ssvc"] = evaluate(f, cfg)


def summary(findings: list[dict]) -> dict:
    con = [f for f in findings if f.get("ssvc")]
    orden = ["Act", "Attend", "Track*", "Track"]
    return {
        "decisiones": {d: sum(1 for f in con if f["ssvc"]["decision"] == d) for d in orden},
        "coinciden": sum(1 for f in con if f["ssvc"]["discrepancia"] == 0),
        "ssvc_mas_urgente": [f["id"] for f in con if f["ssvc"]["discrepancia"] > 0],
        "ssvc_menos_urgente": [f["id"] for f in con if f["ssvc"]["discrepancia"] < 0],
        "matriz": {p: {d: sum(1 for f in con if f["prioridad"] == p and f["ssvc"]["decision"] == d) for d in orden}
                   for p in PRIO},
    }
