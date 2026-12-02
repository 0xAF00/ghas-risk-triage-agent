"""Punto de entrada único del flujo, con escenarios what-if para la demo en vivo."""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from .ingest import load_alerts
from .kb import load_kb
from .outputs import build_results
from .pipeline import normalize, process

# Escenarios del simulador: cada uno modifica una copia del KB en memoria (nunca los archivos).
SCENARIOS = {
    "netpol_pagos": "Aplicar NetworkPolicy deny east-west en APP-PAGOS",
    "waf_xss_bloqueo": "Pasar el WAF anti-XSS a modo bloqueo y repetir su prueba purple",
    "apim_schema_reprueba": "Repetir la prueba purple de validación de esquema en APIM",
    "mas_90_dias": "Adelantar la fecha de corte 90 días sin volver a verificar controles",
    "log4j_reportes": "Llega una alerta nueva: Log4Shell en reportes-batch (app interna)",
}

EXTRA_ALERTS = {
    "log4j_reportes": {
        "ref": "DB-399", "source": "Dependabot", "kind": "dependency", "repo": "reportes-batch",
        "rule": "CVE-2021-44228", "cwe": "CWE-1395", "severity": "critical",
        "title": "org.apache.logging.log4j:log4j-core: Log4Shell: RCE vía JNDI lookup", "file": "pom.xml", "line": None,
        "cve": "CVE-2021-44228", "scope": "runtime", "package": "org.apache.logging.log4j:log4j-core",
    }
}


def apply_scenarios(kb: dict, active: list[str]) -> None:
    c = kb["controls"]
    today = kb["today"]
    if "netpol_pagos" in active:
        c["CB-AKS-NETPOL-01"]["aplica_a_apps"]["APP-PAGOS"].update(estado="aplicado", verificado=today)
    if "waf_xss_bloqueo" in active:
        c["CB-WAF-XSS-01"]["desplegado"].update(estado="bloqueo", verificado=today)
        c["CB-WAF-XSS-01"]["efectivo"].update(resultado="bloqueado", fecha=today, vence=today + timedelta(days=90))
    if "apim_schema_reprueba" in active:
        c["CB-APIM-SCHEMA-01"]["efectivo"].update(resultado="bloqueado", fecha=today, vence=today + timedelta(days=90))
    if "mas_90_dias" in active:
        kb["today"] = today + timedelta(days=90)


def run(data_dir: str | Path, scenarios: list[str] | None = None, extra_alerts: list[dict] | None = None,
        modo: str = "determinista") -> dict:
    data_dir = Path(data_dir)
    scenarios = [s for s in (scenarios or []) if s in SCENARIOS]
    kb = load_kb(data_dir)
    apply_scenarios(kb, scenarios)
    alerts = load_alerts(data_dir / "findings")
    alerts += [dict(EXTRA_ALERTS[s]) for s in scenarios if s in EXTRA_ALERTS]
    alerts += list(extra_alerts or [])
    findings = process(normalize(alerts, kb), kb)
    results = build_results(alerts, findings, kb, data_dir, modo)
    results["meta"]["escenarios"] = [{"id": s, "texto": SCENARIOS[s]} for s in scenarios]
    return results


def diff(base: dict, new: dict) -> list[dict]:
    before = {f["id"]: f["prioridad"] for f in base["hallazgos"]}
    out = []
    for f in new["hallazgos"]:
        if f["id"] not in before:
            out.append({"id": f["id"], "de": None, "a": f["prioridad"], "nuevo": True})
        elif before[f["id"]] != f["prioridad"]:
            out.append({"id": f["id"], "de": before[f["id"]], "a": f["prioridad"], "nuevo": False})
    return out
