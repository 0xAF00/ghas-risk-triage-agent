"""Carga del KB (apps, controles, políticas, patrones) y de las fuentes de contexto."""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import yaml

from . import azure_runtime, intel
from .integrations import load_perception


def _yaml(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _json(path: Path) -> dict | list:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _as_date(value) -> date | None:
    if value is None or isinstance(value, date):
        return value
    return date.fromisoformat(str(value))


def _controls_dates(controls: list[dict]) -> None:
    for c in controls:
        for block in ("desplegado", "efectivo"):
            if block in c:
                for k in ("verificado", "fecha", "vence"):
                    if k in c[block]:
                        c[block][k] = _as_date(c[block][k])
        for app_state in (c.get("aplica_a_apps") or {}).values():
            app_state["verificado"] = _as_date(app_state.get("verificado"))


def _validaciones(path: Path) -> list[dict]:
    """Pruebas específicas por hallazgo (purple, MDASH real) que habilitan el crédito de un control."""
    if not path.exists():
        return []
    out = []
    for v in _yaml(path).get("validaciones") or []:
        out.append({**v, "fecha": _as_date(v.get("fecha")), "vence": _as_date(v.get("vence"))})
    return out


def load_kb_pack(pack_dir: str | Path) -> dict:
    """Paquete de casos (apps, controles, alertas e inteligencia) que se suma al KB solo en memoria."""
    d = Path(pack_dir)
    apps = _yaml(d / "apps.yaml")["apps"]
    cfg = _yaml(d / "controls.yaml")
    controls = cfg["controls"]
    _controls_dates(controls)
    netpol = {k: {**v, "verificado": _as_date(v.get("verificado"))} for k, v in (cfg.get("netpol") or {}).items()}
    return {"apps": apps, "controls": {c["id"]: c for c in controls}, "netpol": netpol,
            "repos": [r for a in apps for r in a["repos"]],
            "alerts": _json(d / "alerts.json"), "intel": _json(d / "intel.json")}


def load_kb(data_dir: str | Path) -> dict:
    d = Path(data_dir)
    apps = _yaml(d / "kb" / "apps.yaml")["apps"]
    controls = _yaml(d / "kb" / "controls.yaml")["controls"]
    policies = _yaml(d / "kb" / "policies.yaml")
    _pat = _yaml(d / "kb" / "patterns.yaml")
    patterns = _pat["patrones"]

    _controls_dates(controls)

    repo_index = {repo: app for app in apps for repo in app["repos"]}

    kb = {
        "apps": {a["app_id"]: a for a in apps},
        "controls": {c["id"]: c for c in controls},
        "policies": policies,
        "patterns": patterns,
        "patterns_iac": _pat.get("patrones_iac") or {},
        "repo_index": repo_index,
        "today": _as_date(policies["fecha_corte"]),
        "kev": set(_json(d / "intel" / "kev.json")["cves"]),
        "epss": _json(d / "intel" / "epss.json")["scores"],
        "runtime": _json(d / "context" / "runtime.json"),
        "perception": load_perception(d / "integraciones" / "perception.json"),
        "azure": azure_runtime.current(),
        "reglas_externas": _yaml(d / "kb" / "reglas_externas.yaml") if (d / "kb" / "reglas_externas.yaml").exists() else {},
        "ssvc": _yaml(d / "kb" / "ssvc.yaml") if (d / "kb" / "ssvc.yaml").exists() else None,
        "impacto": _yaml(d / "kb" / "impacto.yaml")["supuestos"] if (d / "kb" / "impacto.yaml").exists() else None,
        "validaciones": _validaciones(d / "kb" / "validaciones.yaml"),
    }
    intel.overlay(kb)
    return kb
