"""Ingesta: SARIF (CodeQL, MDASH u otro buscador), Dependabot y secret scanning → alertas crudas."""
from __future__ import annotations

import json
import re
from pathlib import Path

CWE_TAG = re.compile(r"external/cwe/cwe-0*(\d+)", re.I)


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _from_sarif(path: Path) -> list[dict]:
    return parse_sarif_doc(json.loads(path.read_text(encoding="utf-8")))


def parse_sarif_doc(doc: dict, ref_prefix: str = "UP") -> list[dict]:
    """Convierte un documento SARIF 2.1.0 en alertas crudas. Asigna ref si el resultado no trae una."""
    alerts = []
    n = 0
    for run in doc.get("runs", []):
        tool = run["tool"]["driver"]["name"]
        repo = (run.get("properties", {}).get("repository") or "repo-desconocido").split("/")[-1]
        for r in run.get("results", []):
            props = r.get("properties", {})
            cwe = next((f"CWE-{m.group(1)}" for t in props.get("tags", []) if (m := CWE_TAG.search(t))), None)
            loc = r["locations"][0]["physicalLocation"]
            n += 1
            alerts.append({
                "ref": props.get("ref") or f"{ref_prefix}-{n:03d}",
                "source": tool,
                "kind": "code",
                "repo": repo,
                "rule": r["ruleId"],
                "cwe": cwe,
                "severity": _severity_from_score(float(props.get("security-severity", 0))),
                "title": r["message"]["text"],
                "file": loc["artifactLocation"]["uri"],
                "line": loc.get("region", {}).get("startLine"),
                "validacion": props.get("mdash"),
            })
    return alerts


def _from_dependabot(path: Path) -> list[dict]:
    return [{
        "ref": a["ref"], "source": "Dependabot", "kind": "dependency", "repo": a["repo"],
        "rule": a["cve"], "cwe": "CWE-1395", "severity": a["severity"],
        "title": f'{a["package"]}: {a["summary"]}', "file": a["manifest"], "line": None,
        "cve": a["cve"], "scope": a["scope"], "package": a["package"],
    } for a in json.loads(path.read_text(encoding="utf-8"))]


def _from_secrets(path: Path) -> list[dict]:
    return [{
        "ref": a["ref"], "source": "Secret scanning", "kind": "secret", "repo": a["repo"],
        "rule": a["secret_type"], "cwe": "CWE-798", "severity": "high",
        "title": f'Secreto expuesto: {a["secret_type"]} ({a["validity"]})', "file": a["path"], "line": None,
        "validity": a["validity"], "secret_type": a["secret_type"],
    } for a in json.loads(path.read_text(encoding="utf-8"))]


def load_alerts(findings_dir: str | Path) -> list[dict]:
    d = Path(findings_dir)
    alerts: list[dict] = []
    for sarif in sorted(d.glob("*.sarif")):
        alerts += _from_sarif(sarif)
    if (d / "dependabot.json").exists():
        alerts += _from_dependabot(d / "dependabot.json")
    if (d / "secret_scanning.json").exists():
        alerts += _from_secrets(d / "secret_scanning.json")
    return alerts
