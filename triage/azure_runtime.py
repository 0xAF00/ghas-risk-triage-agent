"""Exposición real observada en Azure: Resource Graph + Defender for Cloud, con Managed Identity y solo lectura.

Reemplaza la señal simulada de Perception cuando hay un recurso real para el repo. Contrato (por repo):
  {"recursos": [{"nombre", "tipo", "expuesto_internet", "restringido_ip", "detalle"}],
   "expuesto_internet": bool, "recomendaciones": [{"nombre", "severidad", "recurso"}]}

Cómo se asocia un repo a su runtime: tag `repo=<nombre del repo>` en el recurso de Azure (convención del
onboarding). Las recomendaciones de Defender for Cloud se toman de los recursos con ese tag y del repo de GitHub
conectado por el conector DevOps (id de recurso .../repos/<repo>).

Principios (los mismos de Perception):
- Si Azure ve expuesto lo que el AS-IS dice interno, gana el peor caso para la exposición y se marca drift.
- Las recomendaciones de Defender son contexto: no dan ni quitan crédito (el crédito sale del KB con evidencia).
- Si falla la consulta, el agente sigue con el AS-IS y lo dice; nunca bloquea una decisión.

Solo se activa con AZURE_RUNTIME_SIGNALS=1. Permisos: Reader + Security Reader en el grupo de recursos.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from datetime import datetime, timezone

ARG_URL = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01"
REFRESH_S = 600

Q_RECURSOS = """
resources
| where isnotempty(tags['repo'])
| where type in~ ('microsoft.app/containerapps', 'microsoft.web/sites', 'microsoft.containerservice/managedclusters',
                  'microsoft.network/applicationgateways', 'microsoft.apimanagement/service', 'microsoft.storage/storageaccounts',
                  'microsoft.sql/servers', 'microsoft.keyvault/vaults', 'microsoft.containerregistry/registries')
| project id, name, type, repo = tostring(tags['repo']),
          ingress = properties.configuration.ingress, pna = tostring(properties.publicNetworkAccess),
          siteRestr = properties.siteConfig.ipSecurityRestrictions
"""

Q_DEFENDER = """
securityresources
| where type == 'microsoft.security/assessments'
| where tostring(properties.status.code) == 'Unhealthy'
| project rid = tolower(tostring(properties.resourceDetails.Id)), nombre = tostring(properties.displayName),
          severidad = tostring(properties.metadata.severity)
| take 500
"""

_STATE: dict = {"estado": "deshabilitado", "visto": None, "senales": {}, "error": None}
_LOCK = threading.Lock()


def current() -> dict:
    with _LOCK:
        return json.loads(json.dumps(_STATE))


def enabled() -> bool:
    return os.environ.get("AZURE_RUNTIME_SIGNALS") == "1"


def _token() -> str:
    from azure.identity import ManagedIdentityCredential  # dependencia ya usada por la auditoría

    cred = ManagedIdentityCredential(client_id=os.environ.get("AZURE_CLIENT_ID"))
    return cred.get_token("https://management.azure.com/.default").token


def _query(token: str, kql: str) -> list[dict]:
    body = {"query": kql, "options": {"resultFormat": "objectArray", "$top": 1000}}
    sub = os.environ.get("AZURE_SUBSCRIPTION_ID")
    if sub:
        body["subscriptions"] = [sub]
    req = urllib.request.Request(ARG_URL, data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 (URL fija de Azure)
        return json.loads(resp.read()).get("data", [])


def _exposicion(r: dict) -> tuple[bool, bool, str]:
    """(expuesto a internet, restringido por IP, detalle legible) de un recurso."""
    t = r.get("type", "").lower()
    if t == "microsoft.app/containerapps":
        ing = r.get("ingress") or {}
        if not ing:
            return False, False, "sin ingress"
        rules = ing.get("ipSecurityRestrictions") or []
        if not ing.get("external"):
            return False, False, "ingress interno del entorno"
        allow = [x for x in rules if str(x.get("action", "")).lower() == "allow"]
        if allow:
            return True, True, f"ingress externo restringido a {len(allow)} rango(s) IP"
        return True, False, "ingress externo abierto a internet"
    if t == "microsoft.web/sites":
        restr = [x for x in (r.get("siteRestr") or []) if str(x.get("action", "")).lower() == "allow"
                 and x.get("ipAddress") not in (None, "Any")]
        if (r.get("pna") or "Enabled").lower() == "disabled":
            return False, False, "acceso público deshabilitado"
        return True, bool(restr), "App Service público" + (" con restricción de IP" if restr else "")
    pna = (r.get("pna") or "").lower()
    if pna == "disabled":
        return False, False, "acceso de red público deshabilitado"
    if pna == "enabled":
        return True, False, "acceso de red público habilitado"
    return False, False, "exposición no determinada por Resource Graph"


def build_signals(recursos: list[dict], assessments: list[dict]) -> dict:
    """Agrupa recursos y recomendaciones por repo. Función pura (se prueba sin Azure)."""
    senales: dict[str, dict] = {}
    for r in recursos:
        repo = r.get("repo")
        if not repo:
            continue
        exp, restr, det = _exposicion(r)
        s = senales.setdefault(repo, {"recursos": [], "expuesto_internet": False, "recomendaciones": []})
        s["recursos"].append({"id": r.get("id"), "nombre": r.get("name"), "tipo": r.get("type"),
                              "expuesto_internet": exp, "restringido_ip": restr, "detalle": det})
        # expuesto = alcanzable desde cualquier IP de internet; una allowlist de IP no cuenta como abierto
        s["expuesto_internet"] = s["expuesto_internet"] or (exp and not restr)
    ids = {(res["id"] or "").lower(): repo for repo, s in senales.items() for res in s["recursos"]}
    for a in assessments:
        rid = a.get("rid") or ""
        repo = next((ids[i] for i in ids if i and rid.startswith(i)), None)
        if repo is None and "/repos/" in rid:  # repo de GitHub conectado por el conector DevOps
            repo_name = rid.rsplit("/repos/", 1)[1].split("/")[0]
            repo = repo_name
            senales.setdefault(repo, {"recursos": [], "expuesto_internet": False, "recomendaciones": []})
        if repo is None:
            continue
        senales[repo]["recomendaciones"].append(
            {"nombre": a.get("nombre"), "severidad": a.get("severidad"), "recurso": rid.rsplit("/", 1)[-1]})
    for s in senales.values():
        orden = {"High": 0, "Medium": 1, "Low": 2}
        s["recomendaciones"].sort(key=lambda x: orden.get(x["severidad"], 3))
    return senales


def refresh() -> dict:
    if not enabled():
        return current()
    try:
        tok = _token()
        senales = build_signals(_query(tok, Q_RECURSOS), _query(tok, Q_DEFENDER))
        new = {"estado": "ok", "visto": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
               "senales": senales, "error": None}
    except Exception as exc:  # sin permisos, sin red o sin identidad: se sigue con el AS-IS
        new = {**current(), "estado": "error", "error": f"{type(exc).__name__}: {str(exc)[:200]}"}
    with _LOCK:
        _STATE.clear()
        _STATE.update(new)
    return current()


_LAST = {"t": 0.0}


def refresh_throttled(min_s: int = 60) -> dict:
    if time.monotonic() - _LAST["t"] < min_s:
        return current()
    _LAST["t"] = time.monotonic()
    return refresh()


def start_background() -> None:
    """Refresca al arrancar y cada 10 minutos. La señal es derivada y se puede volver a pedir: no es estado de negocio."""
    if not enabled():
        return

    def loop() -> None:
        while True:
            _LAST["t"] = time.monotonic()
            refresh()
            time.sleep(REFRESH_S)

    threading.Thread(target=loop, name="azure-runtime", daemon=True).start()


def set_for_tests(senales: dict, estado: str = "ok") -> None:
    with _LOCK:
        _STATE.clear()
        _STATE.update({"estado": estado, "visto": "prueba", "senales": senales, "error": None})


def apply(f: dict, kb: dict) -> str:
    """Contrasta la exposición real con el AS-IS. Devuelve el texto para el paso Enriquecer."""
    az = kb.get("azure") or {}
    f["azure"] = None
    if az.get("estado") != "ok":
        return ""
    senales = {r: s for r, s in az.get("senales", {}).items() if r in f["repos"]}
    if not senales:
        f["azure"] = {"observado": False, "recursos": [], "recomendaciones": [], "visto": az.get("visto")}
        return (f'Azure (real): ningún recurso con tag repo={f["repos"][0]} en la suscripción; '
                "no hay runtime observado, se mantiene el AS-IS")
    recursos = [x for s in senales.values() for x in s["recursos"]]
    recs = [x for s in senales.values() for x in s["recomendaciones"]]
    expuesto = any(s["expuesto_internet"] for s in senales.values())
    if not recursos:
        # Solo hay recomendaciones del conector DevOps (sobre el repo, no sobre runtime): no hay nada desplegado.
        f["azure"] = {"observado": False, "recursos": [], "recomendaciones": recs[:10], "devops_recomendaciones": len(recs),
                      "visto": az.get("visto")}
        return (f'Azure (real): ningún recurso de runtime con tag repo={f["repos"][0]}; '
                f'Defender for Cloud DevOps reporta {len(recs)} recomendación(es) sobre el repo, p. ej. "{recs[0]["nombre"]}"'
                if recs else f'Azure (real): ningún recurso de runtime con tag repo={f["repos"][0]}')
    f.setdefault("drift", [])
    if expuesto and f.get("exposicion") == "interna":
        f["drift"].append("exposición: el AS-IS dice interna, Azure la ve expuesta a internet")
        f["exposicion"] = "internet"
    f["azure"] = {"observado": True, "expuesto_internet": expuesto, "recursos": recursos,
                  "recomendaciones": recs[:10], "visto": az.get("visto")}
    partes = [f'{x["nombre"]}: {x["detalle"]}' for x in recursos] or ["sin recursos de runtime"]
    txt = "Azure (real): " + "; ".join(partes)
    if recs:
        txt += f' · Defender for Cloud: {len(recs)} recomendación(es) abierta(s), p. ej. "{recs[0]["nombre"]}"'
    return txt
