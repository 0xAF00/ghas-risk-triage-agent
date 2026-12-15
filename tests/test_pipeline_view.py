"""Vista /pipeline y reconstrucción del feed desde la auditoría tras un reinicio."""
import hashlib
import hmac
import importlib
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import e2e_verify  # noqa: E402

SECRET = "secreto-pipeline"


def _client(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("AUDIT_LOCAL_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("AUDIT_STORAGE_ACCOUNT", raising=False)
    import app.main as main
    importlib.reload(main)
    return TestClient(main.app)


def _send(client):
    for i, (event, payload) in enumerate(e2e_verify.eventos_sinteticos()):
        body = json.dumps(payload).encode()
        sig = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        assert client.post("/api/webhook/github", content=body, headers={
            "X-GitHub-Event": event, "X-GitHub-Delivery": f"p-{i}", "X-Hub-Signature-256": sig,
            "Content-Type": "application/json"}).status_code == 202


def test_pipeline_cuenta_cada_etapa(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    assert c.get("/pipeline").status_code == 200
    _send(c)
    d = c.get("/api/pipeline").json()
    assert d["meta"]["solo_webhook"] and d["meta"]["visibles"] == 5
    st = {s["id"]: s for s in d["etapas"]}
    assert st["ingreso"]["cifra"] == 5 and st["salidas"]["cifra"] == 5
    assert st["debatir"]["cifra"] == 1 and st["perception"]["cifra"] == 5 and not st["perception"]["real"]
    sqli = next(t for t in d["trazas"] if t["cwe"] == "CWE-89")
    assert sqli["credito"] == "CB-WAF-SQLI-01" and sqli["auditoria_hash"] and "debatir" in sqli["notas"]
    assert c.get("/api/pipeline?alcance=todo").json()["meta"]["visibles"] > 5


def test_feed_se_reconstruye_desde_la_auditoria(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch)
    _send(c)
    c2 = _client(tmp_path, monkeypatch)          # simula un reinicio o redespliegue
    feed = c2.get("/api/webhook/feed").json()["alertas"]
    assert len(feed) == 5 and all(x.get("restaurado") for x in feed)
    assert c2.get("/api/pipeline").json()["etapas"][3]["cifra"] == 5
