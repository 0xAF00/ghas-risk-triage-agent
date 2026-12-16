"""Perception real: el backend solo audita lo que reporta el navegador del analista (nunca recibe el token)."""
import importlib
import json

import pytest
from fastapi.testclient import TestClient

from triage import perception

SID = "6c27d97a-8003-4993-a6e3-e3a8b5a52d50"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_LOCAL_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("PERCEPTION_CLIENT_ID", "4b63cdce-cdc4-4143-81c9-7b437c4f72a6")
    monkeypatch.setenv("PERCEPTION_TENANT_ID", "51989be9-7f1f-45ab-9294-03efd42de940")
    monkeypatch.delenv("AUDIT_STORAGE_ACCOUNT", raising=False)
    perception.SESIONES.clear()
    import app.main as main
    importlib.reload(main)
    yield TestClient(main.app), tmp_path / "audit.jsonl"
    perception.SESIONES.clear()


def test_config_publica_sin_secretos(client):
    c, _ = client
    cfg = c.get("/api/perception/config").json()
    assert cfg["activo"] and cfg["scopes"] == ["https://graph.microsoft.com/Perception.Manage.All"]
    assert not any("secret" in k.lower() for k in cfg)
    r = c.get("/perception")
    assert r.status_code == 200 and "connect-src 'self' https://graph.microsoft.com" in r.headers["content-security-policy"]
    assert c.get("/vendor/msal-browser.min.js").text.startswith("/*! @azure/msal-browser v4.30.0")


def test_registra_y_audita_la_sesion(client):
    c, audit = client
    body = {"session_id": SID, "status": "succeeded", "status_detail": "completed", "playbook": "Triage alert",
            "inputs": [{"kind": "defenderAlertId", "value": "fa123"}], "usuario": "admin@contoso",
            "outputs": [{"id": "c2hh", "name": "shared/outputs/report.md", "content": "Veredicto: falso positivo"}],
            "access_token": "NO-DEBE-GUARDARSE"}
    r = c.post("/api/perception/sesiones", content=json.dumps(body))
    assert r.status_code == 201
    rec = json.loads(audit.read_text().splitlines()[-1])
    assert rec["evento"] == "perception" and rec["session_id"] == SID and rec["outputs"][0]["sha256"]
    assert "NO-DEBE-GUARDARSE" not in audit.read_text() and "Veredicto" not in audit.read_text()
    assert "navegador del analista" in rec["origen"]
    assert c.get("/api/perception/sesiones").json()["sesiones"][0]["session_id"] == SID
    assert c.get("/api/resumen?alcance=todo").json()["runtime"]["perception"]["real"]["completadas"] == 1


def test_rechaza_entradas_invalidas(client):
    c, _ = client
    assert c.post("/api/perception/sesiones", content=json.dumps({"session_id": "x", "status": "succeeded"})).status_code == 400
    assert c.post("/api/perception/sesiones", content=json.dumps({"session_id": SID, "status": "hackeado"})).status_code == 400
    assert c.post("/api/perception/sesiones", content=b"x" * 300_000).status_code == 413


def test_rehidrata_desde_la_auditoria(client):
    c, _ = client
    c.post("/api/perception/sesiones", content=json.dumps({"session_id": SID, "status": "running"}))
    c.post("/api/perception/sesiones", content=json.dumps({"session_id": SID, "status": "succeeded"}))
    perception.SESIONES.clear()
    import app.main as main
    importlib.reload(main)
    s = list(perception.SESIONES)
    assert len(s) == 1 and s[0]["status"] == "succeeded"
