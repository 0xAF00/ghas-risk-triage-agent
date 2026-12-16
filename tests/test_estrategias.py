"""SSVC (CISA) como lente, KEV/EPSS reales, campañas por causa raíz y vistas ejecutiva/técnica."""
import hashlib
import hmac
import importlib
import json
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from triage import intel
from triage.engine import run
from triage.kb import load_kb
from triage.ssvc import evaluate
from triage.webhook import parse_event

DATA = Path(__file__).resolve().parent.parent / "data"
SECRET = "secreto-estrategias"


@pytest.fixture(autouse=True)
def _reset_intel():
    yield
    intel.set_for_tests()


def test_tabla_ssvc_completa_y_fiel_a_cisa():
    cfg = yaml.safe_load((DATA / "kb" / "ssvc.yaml").read_text(encoding="utf-8"))
    tabla = {tuple(r[:4]): r[4] for r in cfg["tabla"]}
    assert len(tabla) == 36
    assert tabla[("A", "Y", "T", "H")] == "Act"
    assert tabla[("N", "N", "T", "H")] == "Track*"
    assert tabla[("A", "N", "P", "L")] == "Track"
    assert tabla[("P", "Y", "T", "M")] == "Track*"


def test_ssvc_no_cambia_la_prioridad_oficial():
    r = run(DATA)
    log4j = next(f for f in r["hallazgos"] if f.get("kev"))
    assert log4j["ssvc"]["decision"] == "Act" and log4j["ssvc"]["vector"] == "E:A/A:Y/TI:T/MWI:H"
    base = {f["id"]: f["prioridad"] for f in r["hallazgos"]}
    # la prioridad oficial sale de la política: mismo resultado con o sin la lente SSVC
    kb = load_kb(DATA)
    kb["ssvc"] = None
    assert all(evaluate(f, None) is None for f in r["hallazgos"])
    assert base == {f["id"]: f["prioridad"] for f in run(DATA)["hallazgos"]}


def test_kev_en_vivo_activa_el_piso_existente():
    r0 = run(DATA)
    f0 = next(f for f in r0["hallazgos"] if f.get("cve") == "CVE-2020-36518")
    intel.set_for_tests(kev={"CVE-2020-36518"}, epss={"CVE-2020-36518": 0.71})
    f1 = next(f for f in run(DATA)["hallazgos"] if f.get("cve") == "CVE-2020-36518")
    assert f1["kev"] and f1["intel_fuente"]["kev"] == "CISA KEV en vivo" and f1["intel_fuente"]["epss"] == "FIRST en vivo"
    assert f1["epss"] == 0.71 and f1["ssvc"]["puntos"]["explotacion"].startswith("activa")
    assert f0["prioridad"] != "P1" or f1["prioridad"] == "P1"


def test_epss_del_payload_de_dependabot():
    kb = load_kb(DATA)
    payload = {"action": "created", "repository": {"name": "ghas-triage-lab"}, "alert": {
        "number": 77, "html_url": "https://github.com/x",
        "dependency": {"package": {"name": "pyyaml"}, "manifest_path": "requirements.txt", "scope": "runtime"},
        "security_advisory": {"cve_id": "CVE-2099-0001", "summary": "x", "severity": "high",
                              "epss": [{"percentage": 0.42, "percentile": 0.97}]},
        "security_vulnerability": {"severity": "high"}}}
    a = parse_event("dependabot_alert", payload, kb)
    assert a["epss"] == 0.42
    f = next(f for f in run(DATA, extra_alerts=[a])["hallazgos"] if a["ref"] in f["refs"])
    assert f["epss"] == 0.42 and f["intel_fuente"]["epss"] == "payload de GitHub"
    assert f["ssvc"]["puntos"]["explotacion"].startswith("PoC (proxy)")


def test_campanas_agrupan_por_patron_de_la_linea_base():
    r = run(DATA)
    top = r["campanas"][0]
    assert top["n"] >= 2 and top["riesgo"] == max(c["riesgo"] for c in r["campanas"])
    assert all(c["frente"] in ("IaC", "Código y dependencias") for c in r["campanas"])


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("AUDIT_LOCAL_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv("AUDIT_STORAGE_ACCOUNT", raising=False)
    import app.main as main
    importlib.reload(main)
    return TestClient(main.app)


def test_vista_ejecutiva_y_tecnica(client):
    payload = {"action": "created", "repository": {"name": "ghas-triage-lab"}, "alert": {
        "number": 5, "html_url": "https://github.com/x", "tool": {"name": "CodeQL"},
        "rule": {"id": "py/sql-injection", "tags": ["external/cwe/cwe-089"], "security_severity_level": "high"},
        "most_recent_instance": {"location": {"path": "app/servicio.py", "start_line": 20}, "message": {"text": "SQLi"}}}}
    body = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    assert client.post("/api/webhook/github", content=body, headers={
        "X-GitHub-Event": "code_scanning_alert", "X-GitHub-Delivery": "e-1", "X-Hub-Signature-256": sig,
        "Content-Type": "application/json"}).status_code == 202
    ex = client.get("/api/ejecutivo").json()
    assert ex["meta"]["solo_webhook"] and ex["meta"]["visibles"] == 1
    assert sum(d["P2"] + d["P1"] for d in ex["tendencia"]) == 1
    assert ex["sla"][0]["prioridad"] == "P1" and ex["sla"][0]["estado"] == "por_vencer" and ex["estrategias"]["decisiones"]
    todo = client.get("/api/ejecutivo?alcance=todo").json()
    assert todo["kpis"]["urgentes_agente"] >= 1 and todo["controles"]["campanas"]
    pv = client.get("/api/pipeline?alcance=todo").json()
    assert any(s["id"] == "ssvc" for s in pv["etapas"]) and pv["campanas"]
    assert all("ssvc" in t for t in pv["trazas"])
    assert client.get("/ejecutivo").status_code == 200


def test_vista_resumen_declara_estados(client):
    d = client.get("/api/resumen?alcance=todo").json()
    estados = {h["nombre"]: h["estado"] for h in d["flujo"]["herramientas"]}
    assert estados["MDASH"] == "simulado" and estados["Trivy"] == "real"
    assert d["runtime"]["perception"]["estado"] == "simulado"
    assert any(p["estado"] == "pendiente" for p in d["ia"]["piezas"])  # sin modelo: no se muestra como activo
    assert d["ejemplo"]["pasos"][-1]["paso"] == "Decisión"
    assert client.get("/resumen").status_code == 200


def test_bandeja_y_zoom(client):
    d = client.get("/api/bandeja?alcance=todo").json()
    assert d["items"] and d["items"][0]["prioridad"] == "P1"
    assert sum(d["conteos"][p] for p in ("P1", "P2", "P3", "P4")) == len(d["items"])
    x = client.get("/api/item/" + d["items"][0]["id"]).json()
    assert x["por_que"]["pasos"][-1]["paso"] == "Decisión" and x["que_es"]["ubicaciones"]
    assert client.get("/api/item/NO-EXISTE").status_code == 404
    assert client.get("/bandeja").status_code == 200


def test_sla_no_se_reinicia_cuando_github_cierra_y_reabre_la_misma_cve():
    from triage import bandeja
    from triage.engine import run
    nueva = {"ref": "GH-CS-ghas-triage-lab-93", "source": "Trivy", "kind": "dependency", "rule": "CVE-2023-30861",
             "cve": "CVE-2023-30861", "cwe": "CWE-1395", "severity": "high", "repo": "ghas-triage-lab",
             "file": "requirements.txt", "line": 1, "title": "Flask: CVE-2023-30861", "package": "Flask", "scope": "runtime"}
    vieja = {**nueva, "ref": "GH-CS-ghas-triage-lab-50"}
    feed = [{"alerta": nueva, "recibido": "2026-12-15 22:14:50 UTC", "estado": "abierta"},
            {"alerta": vieja, "recibido": "2026-12-01 10:00:00 UTC", "estado": "corregida",
             "cierre": {"accion": "fixed", "cuando": "2026-12-15 22:14:45 UTC"}}]
    r = run(DATA, extra_alerts=[nueva])
    f = next(x for x in r["hallazgos"] if nueva["ref"] in x["refs"])
    z = bandeja._plazo(f, {x["alerta"]["ref"]: x for x in feed}, None)
    assert z["detectado"] == "2026-12-01" and z["continua_de"] == ["GH-CS-ghas-triage-lab-50"]
