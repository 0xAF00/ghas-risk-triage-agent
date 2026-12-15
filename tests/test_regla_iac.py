"""REGLA-IAC-SIN-DESPLIEGUE: solo rebaja con sustento completo y nunca más que el tope compartido."""
from pathlib import Path

import pytest

from triage import azure_runtime
from triage.engine import run
from triage.kb import load_kb
from triage.webhook import parse_event

DATA = Path(__file__).resolve().parent.parent / "data"


@pytest.fixture(autouse=True)
def _reset_azure():
    yield
    azure_runtime.set_for_tests({}, estado="deshabilitado")


def _checkov(number=40, rule="CKV_AZURE_59", desc="Ensure that Storage accounts disallow public access", sev=None):
    payload = {"action": "created", "repository": {"name": "ghas-triage-lab"}, "alert": {
        "number": number, "html_url": "https://github.com/x", "tool": {"name": "Checkov"},
        "rule": {"id": rule, "tags": [], "severity": "error", "description": desc,
                 **({"security_severity_level": sev} if sev else {})},
        "most_recent_instance": {"location": {"path": "infra/main.tf", "start_line": 3}, "message": {"text": desc}}}}
    return parse_event("code_scanning_alert", payload, load_kb(DATA))


def _hallazgo(alerta):
    return next(f for f in run(DATA, extra_alerts=[alerta])["hallazgos"] if alerta["ref"] in f["refs"])


def test_con_sustento_baja_un_nivel_y_lo_explica():
    azure_runtime.set_for_tests({}, estado="ok")  # lectura real sin recursos con tag del repo
    f = _hallazgo(_checkov())
    assert f["prioridad_sin_credito"] == "P2" and f["prioridad"] == "P3"
    assert f["regla_rebaja"] == "REGLA-IAC-SIN-DESPLIEGUE"
    assert "repo=ghas-triage-lab" in f["sustento"]
    assert f["patron"].startswith("CB-PAT-IAC-07")  # CWE-284 en IaC = red, no BOLA


def test_sin_lectura_de_azure_no_hay_rebaja():
    f = _hallazgo(_checkov())
    assert f["prioridad"] == "P2" and f["regla_rebaja"] is None
    assert "sin sustento completo" in f["regla_rebaja_detalle"] and "Azure" in f["regla_rebaja_detalle"]


def test_si_el_repo_esta_desplegado_no_hay_rebaja():
    azure_runtime.set_for_tests({"ghas-triage-lab": {"recursos": [{"nombre": "ca-lab", "tipo": "containerapp",
                                 "expuesto_internet": False, "restringido_ip": True, "detalle": "ingress interno"}],
                                 "expuesto_internet": False, "recomendaciones": []}}, estado="ok")
    f = _hallazgo(_checkov())
    assert f["prioridad"] == "P2" and f["regla_rebaja"] is None


def test_severidad_critica_queda_excluida():
    azure_runtime.set_for_tests({}, estado="ok")
    f = _hallazgo(_checkov(41, sev="critical"))
    assert f["regla_rebaja"] is None and f["prioridad"] == "P1"


def test_codigo_no_se_ve_afectado():
    azure_runtime.set_for_tests({}, estado="ok")
    base = {f["id"]: f["prioridad"] for f in run(DATA)["hallazgos"] if f["kind"] != "iac"}
    azure_runtime.set_for_tests({}, estado="deshabilitado")
    assert base == {f["id"]: f["prioridad"] for f in run(DATA)["hallazgos"] if f["kind"] != "iac"}


def test_perception_real_que_ve_exposicion_bloquea(monkeypatch):
    azure_runtime.set_for_tests({}, estado="ok")
    import triage.kb as kbmod
    original = kbmod.load_perception

    def real(path):
        d = original(path)
        d["simulado"] = False
        d["senales"]["ghas-triage-lab"] = {"expuesto_internet": True, "datos_sensibles": [], "ruta_ataque": "x"}
        return d
    monkeypatch.setattr(kbmod, "load_perception", real)
    f = _hallazgo(_checkov())
    assert f["regla_rebaja"] is None and "Perception" in f["regla_rebaja_detalle"]


def test_recomendaciones_devops_no_cuentan_como_runtime():
    # El conector de GitHub de Defender for Cloud aporta recomendaciones del repo, no recursos desplegados.
    azure_runtime.set_for_tests({"ghas-triage-lab": {"recursos": [], "expuesto_internet": False, "recomendaciones": [
        {"nombre": "Access to host network", "severidad": "High", "recurso": "ghas-triage-lab"}]}}, estado="ok")
    f = _hallazgo(_checkov())
    assert f["regla_rebaja"] == "REGLA-IAC-SIN-DESPLIEGUE" and f["prioridad"] == "P3"
    assert f["azure"]["devops_recomendaciones"] == 1
