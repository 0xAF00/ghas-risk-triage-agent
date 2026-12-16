"""Microsoft Perception real (Graph beta, permisos delegados).

La API de Perception en Microsoft Graph solo admite acceso delegado (Perception.Read.All /
Perception.Manage.All) y no admite app-only, así que la Managed Identity del agente no puede llamarla.
El diseño respeta eso: la página /perception inicia sesión con el analista (MSAL, PKCE, sin secreto),
llama a Graph desde su navegador y envía al backend solo el resultado para que quede auditado.
El backend nunca recibe ni guarda el token.

Límite honesto del MVP: el backend no puede volver a consultar Graph para verificar lo que el navegador
reporta. Cada registro lo marca como "reportado por el navegador del analista". En producción se
verificaría con On-Behalf-Of desde el backend.

Los resultados de Perception se muestran como contexto; no cambian la prioridad oficial.
"""
from __future__ import annotations

import hashlib
import os
import re
from collections import deque

GRAPH_BASE = "https://graph.microsoft.com/beta/security/agenticSecurity"
_GUID = re.compile(r"^[0-9a-fA-F-]{36}$")
_ESTADOS = {"running", "succeeded", "failed", "unknownFutureValue", "notStarted", "cancelled", "canceled"}
SESIONES: deque = deque(maxlen=50)


class PerceptionError(ValueError):
    pass


def config() -> dict:
    """Datos públicos para el inicio de sesión (no hay secretos: SPA con PKCE)."""
    return {"activo": bool(os.environ.get("PERCEPTION_CLIENT_ID") and os.environ.get("PERCEPTION_TENANT_ID")),
            "clientId": os.environ.get("PERCEPTION_CLIENT_ID", ""), "tenantId": os.environ.get("PERCEPTION_TENANT_ID", ""),
            "scopes": ["https://graph.microsoft.com/Perception.Manage.All"], "graph": GRAPH_BASE}


def _txt(v, n: int) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(v or ""))[:n]


def validar(body: dict) -> dict:
    """Normaliza lo que envía el navegador: solo campos esperados, tamaños acotados."""
    if not isinstance(body, dict):
        raise PerceptionError("Cuerpo inválido")
    sid = _txt(body.get("session_id"), 40)
    if not _GUID.match(sid):
        raise PerceptionError("session_id debe ser un GUID")
    estado = _txt(body.get("status"), 30)
    if estado not in _ESTADOS:
        raise PerceptionError("status desconocido")
    entradas = [{"kind": _txt(i.get("kind"), 40), "value": _txt(i.get("value"), 80)}
                for i in (body.get("inputs") or [])[:5] if isinstance(i, dict)]
    salidas = []
    for o in (body.get("outputs") or [])[:10]:
        if not isinstance(o, dict):
            continue
        contenido = _txt(o.get("content"), 20000)
        salidas.append({"id": _txt(o.get("id"), 200), "nombre": _txt(o.get("name"), 120),
                        "sha256": hashlib.sha256(contenido.encode()).hexdigest() if contenido else None,
                        "extracto": contenido[:4000]})
    return {"session_id": sid, "status": estado, "status_detail": _txt(body.get("status_detail"), 40),
            "playbook": _txt(body.get("playbook"), 120), "playbook_id": _txt(body.get("playbook_id"), 40),
            "inputs": entradas, "outputs": salidas, "usuario": _txt(body.get("usuario"), 120),
            "origen": "reportado por el navegador del analista (token delegado; el backend no lo vuelve a verificar)"}


def registrar(body: dict, audit) -> dict:
    s = validar(body)
    rec = audit.write({"evento": "perception", **{k: v for k, v in s.items() if k != "outputs"},
                       "outputs": [{k: o[k] for k in ("id", "nombre", "sha256")} for o in s["outputs"]]})
    s["auditoria_hash"] = rec["hash"]
    s["registrado"] = rec["ts"]
    for viejo in [x for x in SESIONES if x["session_id"] == s["session_id"]]:
        SESIONES.remove(viejo)
    SESIONES.appendleft(s)
    return s


def rehidratar(records: list[dict]) -> int:
    """Al arrancar, recupera las sesiones desde la auditoría (sin el extracto, que no se audita completo)."""
    vistos = set()
    for r in reversed(records):
        if r.get("evento") != "perception" or r.get("session_id") in vistos:
            continue
        vistos.add(r["session_id"])
        SESIONES.append({**{k: r.get(k) for k in ("session_id", "status", "status_detail", "playbook", "playbook_id",
                                                   "inputs", "usuario", "origen")},
                         "outputs": r.get("outputs") or [], "auditoria_hash": r.get("hash"), "registrado": r.get("ts")})
    return len(SESIONES)


def resumen() -> dict:
    ses = list(SESIONES)
    return {"sesiones": len(ses), "completadas": sum(1 for s in ses if s["status"] == "succeeded"),
            "ultima": ses[0] if ses else None}
