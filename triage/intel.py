"""Inteligencia de amenazas real: catálogo CISA KEV y EPSS de FIRST.

- KEV: se descarga el catálogo completo una vez al día (https://www.cisa.gov/.../known_exploited_vulnerabilities.json).
- EPSS: se consulta solo por los CVE que el agente ve (API de FIRST, en lotes), y además se acepta el EPSS que
  GitHub ya trae en el payload de Dependabot (`security_advisory.epss`), que no requiere llamar a nadie.
- Si no hay red o la fuente falla, el agente sigue con los extractos estáticos de data/intel y lo dice.
- Solo se activa con INTEL_LIVE=1. La caché es derivada y se vuelve a pedir: no es estado de negocio.

KEV y EPSS ya los usa la política vigente (piso KEV + internet; +1 si EPSS >= umbral): esto no cambia la
política, solo le da datos reales.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from datetime import datetime, timezone

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
REFRESH_S = 24 * 3600
LOTE = 80

_LOCK = threading.Lock()
_STATE: dict = {"estado": "deshabilitado", "kev": set(), "kev_visto": None, "kev_version": None,
                "epss": {}, "epss_visto": None, "error": None}
_PENDIENTES: set[str] = set()


def enabled() -> bool:
    return os.environ.get("INTEL_LIVE") == "1"


def _get(url: str, timeout: int = 20) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "ghas-triage-agent/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (URLs fijas)
        return json.loads(r.read())


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def refresh_kev() -> None:
    doc = _get(KEV_URL, timeout=30)
    cves = {v["cveID"] for v in doc.get("vulnerabilities", []) if v.get("cveID")}
    with _LOCK:
        _STATE.update(kev=cves, kev_visto=_now(), kev_version=doc.get("catalogVersion"), estado="ok", error=None)


def refresh_epss(cves: list[str]) -> None:
    cves = sorted({c for c in cves if c and c.startswith("CVE-")})
    nuevos: dict[str, float] = {}
    for i in range(0, len(cves), LOTE):
        doc = _get(EPSS_URL + ",".join(cves[i:i + LOTE]))
        for row in doc.get("data", []):
            try:
                nuevos[row["cve"]] = float(row["epss"])
            except (KeyError, ValueError):
                continue
    with _LOCK:
        _STATE["epss"].update(nuevos)
        _STATE["epss_visto"] = _now()


def pedir_epss(cves: list[str]) -> None:
    """Pide EPSS de CVE nuevos sin bloquear (el webhook de GitHub corta a los 10 s)."""
    if not enabled():
        return
    with _LOCK:
        faltan = [c for c in cves if c and c.startswith("CVE-") and c not in _STATE["epss"] and c not in _PENDIENTES]
        _PENDIENTES.update(faltan)
    if not faltan:
        return

    def run() -> None:
        try:
            refresh_epss(faltan)
        except Exception as exc:  # noqa: BLE001 - sin red: se mantiene el valor estático o el del payload
            with _LOCK:
                _STATE["error"] = f"EPSS: {type(exc).__name__}"
        finally:
            with _LOCK:
                _PENDIENTES.difference_update(faltan)

    threading.Thread(target=run, name="epss", daemon=True).start()


def start_background(cves_conocidos) -> None:
    if not enabled():
        return

    def loop() -> None:
        while True:
            try:
                refresh_kev()
                refresh_epss(list(cves_conocidos()))
            except Exception as exc:  # noqa: BLE001
                with _LOCK:
                    _STATE.update(estado="error", error=f"{type(exc).__name__}: {str(exc)[:160]}")
            time.sleep(REFRESH_S)

    threading.Thread(target=loop, name="intel", daemon=True).start()


def current() -> dict:
    with _LOCK:
        return {"estado": _STATE["estado"], "kev_n": len(_STATE["kev"]), "kev_visto": _STATE["kev_visto"],
                "kev_version": _STATE["kev_version"], "epss_n": len(_STATE["epss"]),
                "epss_visto": _STATE["epss_visto"], "error": _STATE["error"]}


def overlay(kb: dict) -> None:
    """Suma la inteligencia real a la del KB (que queda como respaldo) y deja la procedencia en kb['intel']."""
    with _LOCK:
        kev = set(_STATE["kev"])
        epss = dict(_STATE["epss"])
    kb["kev_vivo"] = kev
    kb["epss_vivo"] = epss
    kb["kev"] = set(kb["kev"]) | kev
    kb["epss"] = {**kb["epss"], **epss}
    kb["intel"] = current()


def set_for_tests(kev: set[str] | None = None, epss: dict | None = None) -> None:
    with _LOCK:
        _STATE.update(kev=set(kev or ()), epss=dict(epss or {}), estado="ok" if (kev or epss) else "deshabilitado",
                      kev_visto="prueba" if kev else None, epss_visto="prueba" if epss else None, error=None)
