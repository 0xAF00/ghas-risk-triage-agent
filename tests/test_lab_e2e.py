"""La prueba end-to-end del sandbox, en local: eventos firmados del repo de laboratorio → decisiones esperadas."""
import hashlib
import hmac
import importlib
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import e2e_verify  # noqa: E402

SECRET = "secreto-lab"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("AUDIT_LOCAL_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("AUDIT_STORAGE_ACCOUNT", raising=False)
    import app.main as main
    importlib.reload(main)
    return TestClient(main.app)


def test_alertas_del_laboratorio_se_priorizan_como_se_espera(client):
    for i, (event, payload) in enumerate(e2e_verify.eventos_sinteticos()):
        body = json.dumps(payload).encode()
        sig = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        r = client.post("/api/webhook/github", content=body, headers={
            "X-GitHub-Event": event, "X-GitHub-Delivery": f"lab-{i}", "X-Hub-Signature-256": sig,
            "Content-Type": "application/json"})
        assert r.status_code == 202, r.text
    filas, fallas = e2e_verify.verificar(client.get("/api/webhook/feed").json()["alertas"])
    assert len(filas) == 5 and fallas == 0
