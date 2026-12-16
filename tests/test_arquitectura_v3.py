"""Arquitectura v3: carril PR, fuente principal del hallazgo y planificador (validar el crédito que baja un P1).

Reproduce el PR #1 del laboratorio (inyección SQL en app/repositorio.py): Bandit llega primero, CodeQL después.
"""
import copy
import hashlib
import hmac
import importlib
import json
from datetime import date

import pytest
from fastapi.testclient import TestClient

from triage import pipeline
from triage.kb import load_kb

SECRET = "secreto-de-prueba"
REPO = {"name": "ghas-triage-lab", "full_name": "0xAF00/ghas-triage-lab", "default_branch": "main"}


def _alerta(numero, tool, regla, cwe, sev, linea, ref="refs/pull/1/merge", accion="created"):
    return {"action": accion, "repository": REPO, "alert": {
        "number": numero, "html_url": f"https://github.com/0xAF00/ghas-triage-lab/security/code-scanning/{numero}",
        "tool": {"name": tool},
        "rule": {"id": regla, "tags": ["security", f"external/cwe/cwe-{cwe:03d}"], "security_severity_level": sev},
        "most_recent_instance": {"ref": ref, "location": {"path": "app/repositorio.py", "start_line": linea},
                                 "message": {"text": f"{tool}: SQL armado con texto del usuario"}}}}


BANDIT = _alerta(96, "Bandit", "B608", 89, "medium", 14)
CODEQL = _alerta(98, "CodeQL", "py/sql-injection", 89, "high", 18)


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("AUDIT_LOCAL_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("AUDIT_STORAGE_ACCOUNT", raising=False)
    import app.main as main
    importlib.reload(main)
    return TestClient(main.app)


def _post(client, payload, n):
    body = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    r = client.post("/api/webhook/github", content=body, headers={
        "X-GitHub-Event": "code_scanning_alert", "X-GitHub-Delivery": f"v3-{n}", "X-Hub-Signature-256": sig,
        "Content-Type": "application/json"})
    assert r.status_code == 202, r.text
    return r.json()


def test_pr1_carril_pr_principal_codeql_y_credito_en_espera(client):
    _post(client, BANDIT, 1)
    r = _post(client, CODEQL, 2)
    assert r["hallazgo"] == "GH-CS-ghas-triage-lab-98"          # principal: CodeQL (flujo de datos), no Bandit
    assert r["prioridad"] == "P1" and r["sla_dias"] is None      # crédito del WAF en espera; carril PR sin SLA

    feed = client.get("/api/webhook/feed").json()["alertas"]
    bandit = next(x for x in feed if x["alerta"]["ref"] == "GH-CS-ghas-triage-lab-96")
    assert bandit["hallazgo"] == r["hallazgo"] and bandit["prioridad"] == "P1"   # el feed no queda con P3 viejo

    b = client.get("/api/bandeja").json()
    assert not any(i["id"] == r["hallazgo"] for i in b["items"])                   # no entra al backlog
    g = next(i for i in b["gate"] if i["id"] == r["hallazgo"])
    assert g["plazo"]["estado"] == "gate" and g["gate"]["bloquea_merge"] and g["gate"]["prs"] == [1]
    assert g["validacion_pendiente"]["control"] == "CB-WAF-SQLI-01"
    assert set(g["validacion_pendiente"]["especialistas"]) == {"purple", "MDASH"}

    d = client.get(f'/api/item/{r["hallazgo"]}').json()
    assert d["carril"] == "pr" and "Carril PR #1" in d["por_que"]["sustento"]
    assert "en espera" in d["por_que"]["sustento"]


def test_al_llegar_a_main_pasa_a_produccion_con_sla(client):
    _post(client, CODEQL, 1)
    r = _post(client, _alerta(98, "CodeQL", "py/sql-injection", 89, "high", 18, ref="refs/heads/main",
                              accion="appeared_in_branch"), 2)
    assert r["prioridad"] == "P1" and r["sla_dias"] == 7
    b = client.get("/api/bandeja").json()
    assert any(i["id"] == r["hallazgo"] for i in b["items"]) and not b["gate"]


def test_validacion_especifica_habilita_el_credito():
    kb = load_kb("data")
    alerta = {"ref": "GH-CS-ghas-triage-lab-98", "repo": "ghas-triage-lab", "source": "CodeQL", "kind": "code",
              "rule": "py/sql-injection", "cwe": "CWE-89", "severity": "high", "title": "SQLi",
              "file": "app/repositorio.py", "line": 18, "carril": "produccion"}

    def prioridad(kb_):
        fs = pipeline.process(pipeline.normalize([copy.deepcopy(alerta)], kb_), kb_)
        return fs[0]

    sin = prioridad(kb)
    assert sin["prioridad"] == "P1" and sin["validacion_pendiente"]

    kb2 = {**kb, "validaciones": kb["validaciones"] + [{
        "control": "CB-WAF-SQLI-01", "repo": "ghas-triage-lab", "regla": "py/sql-injection",
        "archivo": "app/repositorio.py", "resultado": "bloqueado", "fuente": "purple",
        "prueba": "purple-sqli-orderby-v1", "fecha": date(2026, 11, 30), "vence": date(2027, 3, 1)}]}
    con = prioridad(kb2)
    assert con["prioridad"] == "P2" and not con.get("validacion_pendiente")

    kb3 = {**kb, "validaciones": [{**kb2["validaciones"][-1], "resultado": "no_bloqueado"}]}
    rechazo = prioridad(kb3)
    assert rechazo["prioridad"] == "P1" and not rechazo.get("validacion_pendiente")   # probado y no frena

    kb4 = {**kb, "validaciones": [{**kb2["validaciones"][-1], "simulado": True}]}
    assert prioridad(kb4)["prioridad"] == "P1"                                        # lo simulado no valida
