"""Carga del KB (apps, controles, políticas, patrones) y de las fuentes de contexto."""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import yaml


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


def load_kb(data_dir: str | Path) -> dict:
    d = Path(data_dir)
    apps = _yaml(d / "kb" / "apps.yaml")["apps"]
    controls = _yaml(d / "kb" / "controls.yaml")["controls"]
    policies = _yaml(d / "kb" / "policies.yaml")
    patterns = _yaml(d / "kb" / "patterns.yaml")["patrones"]

    for c in controls:
        for block in ("desplegado", "efectivo"):
            if block in c:
                for k in ("verificado", "fecha", "vence"):
                    if k in c[block]:
                        c[block][k] = _as_date(c[block][k])
        for app_state in (c.get("aplica_a_apps") or {}).values():
            app_state["verificado"] = _as_date(app_state.get("verificado"))

    repo_index = {repo: app for app in apps for repo in app["repos"]}

    return {
        "apps": {a["app_id"]: a for a in apps},
        "controls": {c["id"]: c for c in controls},
        "policies": policies,
        "patterns": patterns,
        "repo_index": repo_index,
        "today": _as_date(policies["fecha_corte"]),
        "kev": set(_json(d / "intel" / "kev.json")["cves"]),
        "epss": _json(d / "intel" / "epss.json")["scores"],
        "runtime": _json(d / "context" / "runtime.json"),
    }
