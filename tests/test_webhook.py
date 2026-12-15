import hashlib
import hmac
import importlib
import json

import pytest
from fastapi.testclient import TestClient

from triage.audit import verify_chain

SECRET = "secreto-de-prueba"

CODE_SCANNING = {
    "action": "created",
    "repository": {"name": "pagos-api", "full_name": "contoso-lab/pagos-api"},
    "alert": {
        "number": 7, "html_url": "https://github.com/contoso-lab/pagos-api/security/code-scanning/7",
        "rule": {"id": "java/ssrf", "severity": "error", "security_severity_level": "critical",
                 "description": "Server-side request forgery", "tags": ["security", "external/cwe/cwe-918"]},
        "tool": {"name": "CodeQL"},
        "most_recent_instance": {"location": {"path": "src/main/java/pe/contoso/pagos/WebhookClient.java", "start_line": 41},
                                 "message": {"text": "La URL depende de un valor controlado por el usuario."}},
    },
}

SECRET_ALERT = {
    "action": "created",
    "repository": {"name": "lab-nuevo", "custom_properties": {"app-id": "APP-PAGOS"}},
    "alert": {"number": 3, "secret_type": "azure_storage_account_key",
              "secret_type_display_name": "Azure Storage Account Access Key", "validity": "active"},
}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("AUDIT_LOCAL_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("AUDIT_STORAGE_ACCOUNT", raising=False)
    import app.main as main
    importlib.reload(main)
    return TestClient(main.app), tmp_path / "audit.jsonl"


def _post(c, event, payload, delivery, secret=SECRET):
    body = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return c.post("/api/webhook/github", content=body, headers={
        "X-GitHub-Event": event, "X-GitHub-Delivery": delivery, "X-Hub-Signature-256": sig,
        "Content-Type": "application/json"})


def test_firma_invalida_o_ausente_se_rechaza(client):
    c, _ = client
    assert _post(c, "code_scanning_alert", CODE_SCANNING, "d1", secret="otro").status_code == 401
    r = c.post("/api/webhook/github", content=b"{}", headers={"X-GitHub-Event": "ping"})
    assert r.status_code == 401


def test_sin_secreto_falla_cerrado(client, monkeypatch):
    c, _ = client
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET")
    assert _post(c, "ping", {}, "d0").status_code == 503


def test_alerta_priorizada_auditada_y_con_work_item(client):
    c, audit = client
    r = _post(c, "code_scanning_alert", CODE_SCANNING, "d2")
    assert r.status_code == 202
    j = r.json()
    assert j["prioridad"] == "P1"                                  # SSRF en app tier 1 sin control que lo cubra
    assert j["work_item_ado"][2]["value"] == 1
    lines = audit.read_text().splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["hallazgo"] == j["hallazgo"]


def test_replay_y_acciones_que_no_abren_alerta(client):
    c, audit = client
    assert _post(c, "code_scanning_alert", CODE_SCANNING, "d3").status_code == 202
    assert _post(c, "code_scanning_alert", CODE_SCANNING, "d3").json()["ignorado"] == "entrega repetida"
    otra = {**CODE_SCANNING, "action": "edited"}
    assert "ignorado" in _post(c, "code_scanning_alert", otra, "d4").json()
    assert len(audit.read_text().splitlines()) == 1


def test_ciclo_de_vida_corregida_descartada_y_reabierta(client):
    c, audit = client
    import app.main as main
    assert _post(c, "code_scanning_alert", CODE_SCANNING, "v1").status_code == 202
    ref = main.FEED[0]["alerta"]["ref"]
    fixed = {**CODE_SCANNING, "action": "fixed"}
    j = _post(c, "code_scanning_alert", fixed, "v2").json()
    assert j["estado"] == "corregida" and j["en_cola"]
    assert main.FEED[0]["estado"] == "corregida" and ref not in [a["ref"] for a in main._abiertas()]
    # reapertura: vuelve a la cola
    assert _post(c, "code_scanning_alert", {**CODE_SCANNING, "action": "reopened"}, "v3").status_code == 202
    assert main.FEED[0]["estado"] == "abierta" and len([x for x in main.FEED if x["alerta"]["ref"] == ref]) == 1
    # descarte con motivo y responsable (aceptación de riesgo, queda para Auditoría)
    alert = {**CODE_SCANNING["alert"], "dismissed_by": {"login": "jrivero"}, "dismissed_reason": "false positive",
             "dismissed_comment": "entrada validada en APIM"}
    j = _post(c, "code_scanning_alert", {**CODE_SCANNING, "action": "closed_by_user", "alert": alert}, "v4").json()
    assert j["estado"] == "descartada" and main.FEED[0]["cierre"]["por"] == "jrivero"
    eventos = [json.loads(x)["evento"] for x in audit.read_text().splitlines()]
    assert eventos == ["priorizacion", "cierre", "priorizacion", "cierre"]
    # tras un reinicio, el estado sale de la auditoría
    importlib.reload(main)
    assert main.FEED[0]["estado"] == "descartada" and "false positive" in main.FEED[0]["cierre"]["motivo"]


def test_custom_property_app_id_y_piso_secreto(client):
    c, audit = client
    j = _post(c, "secret_scanning_alert", SECRET_ALERT, "d5").json()
    assert j["prioridad"] == "P1"
    assert json.loads(audit.read_text().splitlines()[0])["app_id"] == "APP-PAGOS"


def test_cadena_de_auditoria_detecta_alteracion(client):
    c, audit = client
    _post(c, "code_scanning_alert", CODE_SCANNING, "d6")
    _post(c, "secret_scanning_alert", SECRET_ALERT, "d7")
    lines = audit.read_text().splitlines()
    assert verify_chain(lines)
    rec = json.loads(lines[0])
    rec["prioridad"] = "P4"
    assert not verify_chain([json.dumps(rec), lines[1]])
    feed = c.get("/api/webhook/results").json()
    assert feed["meta"]["alertas_recibidas"] == 20
