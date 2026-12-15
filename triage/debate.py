"""Paso "Debatir": defensor vs. atacante, el juez decide si un control es elegible para crédito.

En el MVP los argumentos se construyen con reglas sobre el KB (modo determinista y reproducible).
El adaptador LLM (llm.py) puede redactar la narrativa, pero nunca cambia el veredicto.
Regla central: la carga de la prueba es del defensor; un bypass plausible sin refutar = sin crédito.
"""
from __future__ import annotations

from datetime import timedelta


def _attack(f: dict, c: dict, kb: dict) -> list[dict]:
    """Catálogo de bypass del agente atacante. Cada bypass: texto, refutado, refutación, acción."""
    pol = kb["policies"]["credito"]
    today = kb["today"]
    bypasses: list[dict] = []
    dep = c.get("desplegado", {})
    eff = c.get("efectivo", {})

    if dep.get("estado") not in pol["estados_desplegado_validos"]:
        bypasses.append({"id": "BYP-MODO", "texto": f'{c["id"]} está en modo "{dep.get("estado")}": detecta pero no bloquea.',
                         "refutado": False, "accion": f'Pasar {c["id"]} a modo bloqueo'})
    if dep.get("verificado") and (today - dep["verificado"]) > timedelta(days=pol["evidencia_desplegado_max_dias"]):
        bypasses.append({"id": "BYP-CONFIG-VIEJA", "texto": f'La verificación de despliegue es del {dep["verificado"]}: puede haber cambiado.',
                         "refutado": False, "accion": f'Volver a recolectar la configuración de {c["id"]}'})
    if eff and eff.get("resultado") != "bloqueado":
        bypasses.append({"id": "BYP-PRUEBA-FALLIDA", "texto": f'La prueba {eff["prueba"]} del {eff["fecha"]} no fue bloqueada ({eff["resultado"]}).',
                         "refutado": False, "accion": f'Corregir {c["id"]} y repetir {eff["prueba"]}'})
    if eff and eff.get("vence") and eff["vence"] < today:
        bypasses.append({"id": "BYP-EVIDENCIA-VENCIDA", "texto": f'La evidencia de {eff["prueba"]} venció el {eff["vence"]}.',
                         "refutado": False, "accion": f'Repetir la prueba purple {eff["prueba"]}'})

    cubiertas = set(c.get("aplica_a_rutas") or [])
    netpol = kb["controls"].get("CB-AKS-NETPOL-01", {}).get("aplica_a_apps", {}).get(f["app_id"], {})
    for r in f["rutas"]:
        if r["id"] in cubiertas:
            continue
        texto = f'La ruta {r["id"]} ({r["tipo"]}: {" → ".join(r["capas"])}) no pasa por {c["capa"]}: el atacante llega sin el control.'
        md = f.get("mdash") or {}
        if md.get("veredicto") == "confirmado" and md.get("ruta") == r["id"]:
            texto += f' MDASH lo reprodujo por esta ruta (etapa {md["etapa"]}).'
        if r["tipo"] == "east-west" and netpol.get("estado") == "aplicado":
            bypasses.append({"id": "BYP-RUTA-ALTERNA", "texto": texto, "refutado": True,
                             "refutacion": f'CB-AKS-NETPOL-01 aplicada en {f["app_id"]} (verificada {netpol["verificado"]}): la ruta no es alcanzable.',
                             "accion": None})
        else:
            accion = (f'Aplicar CB-AKS-NETPOL-01 en {f["app_id"]} y restringir {r.get("origen", "el origen")} → {r["repo"]}'
                      if r["tipo"] == "east-west" else f'Llevar la ruta {r["id"]} detrás de {c["capa"]}')
            estado = netpol.get("estado", "sin registro")
            bypasses.append({"id": "BYP-RUTA-ALTERNA", "texto": texto + f' CB-AKS-NETPOL-01 en {f["app_id"]}: {estado}.',
                             "refutado": False, "accion": accion})
    return bypasses


def run_debate(f: dict, candidatos: list[dict], kb: dict) -> dict:
    transcript: list[dict] = []
    creditos: list[dict] = []
    acciones: list[dict] = []
    for c in candidatos:
        dep, eff = c.get("desplegado", {}), c.get("efectivo", {})
        rutas_cub = [r["id"] for r in f["rutas"] if r["id"] in (c.get("aplica_a_rutas") or [])]
        transcript.append({"rol": "Defensor", "control": c["id"], "texto":
            f'{c["id"]} ({c["nombre"]}, capa {c["capa"]}) mitiga {f["cwe"]} con efecto "{c["efecto"]}". '
            f'Desplegado: {dep.get("estado")} (verificado {dep.get("verificado")}, {dep.get("fuente")}). '
            f'Efectivo: {eff.get("prueba")} → {eff.get("resultado")} el {eff.get("fecha")}, vence {eff.get("vence")}. '
            f'Cubre: {", ".join(rutas_cub)}.'})
        bypasses = _attack(f, c, kb)
        if bypasses:
            transcript.append({"rol": "Atacante", "control": c["id"], "texto": " ".join(f'[{b["id"]}] {b["texto"]}' for b in bypasses)})
        else:
            transcript.append({"rol": "Atacante", "control": c["id"], "texto": "Sin bypass plausible con la evidencia y las rutas del modelo de la app."})
        refutados = [b for b in bypasses if b["refutado"]]
        if refutados:
            transcript.append({"rol": "Defensor", "control": c["id"], "texto": " ".join(b["refutacion"] for b in refutados)})
        abiertos = [b for b in bypasses if not b["refutado"]]
        elegible = not abiertos
        if elegible:
            veredicto = f'ELEGIBLE: crédito de {c["max_credito"]} nivel. Citas: {c["id"]}.desplegado, {c["id"]}.efectivo.'
            motivo = ""
        else:
            motivo = "; ".join(b["texto"] for b in abiertos)
            veredicto = f'NO ELEGIBLE: {len(abiertos)} bypass sin refutar ({", ".join(b["id"] for b in abiertos)}). La carga de la prueba es del defensor.'
            pasos = [b["accion"] for b in abiertos if b["accion"]]
            if pasos and len(pasos) == len(abiertos):  # todos los bloqueos tienen acción concreta
                acciones.append({"accion": " + ".join(dict.fromkeys(pasos)), "control": c["id"], "hallazgo": f["id"],
                                 "niveles": c["max_credito"], "unico_bloqueo": True})
        transcript.append({"rol": "Juez", "control": c["id"], "texto": veredicto})
        creditos.append({"control": c["id"], "elegible": elegible, "niveles": c["max_credito"] if elegible else 0,
                         "evidencia": f'{dep.get("estado")} ({dep.get("verificado")}) + {eff.get("prueba")} {eff.get("resultado")} ({eff.get("fecha")}, vence {eff.get("vence")})',
                         "motivo": motivo, "bypasses": bypasses})
    eleg = [c["control"] for c in creditos if c["elegible"]]
    resumen = (f'{len(candidatos)} control(es) debatido(s). '
               + (f'Elegible(s): {", ".join(eleg)}.' if eleg else 'Ninguno elegible.'))
    return {"transcript": transcript, "creditos": creditos, "acciones": acciones, "resumen": resumen}
