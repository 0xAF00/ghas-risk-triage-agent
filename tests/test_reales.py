"""Herramientas reales: exposición en Azure (Resource Graph + Defender for Cloud) y buscadores nuevos (Bandit, IaC)."""
from pathlib import Path

import pytest

from triage import azure_runtime
from triage.engine import run
from triage.kb import load_kb
from triage.pipeline_view import build
from triage.webhook import parse_event

DATA = Path(__file__).resolve().parent.parent / "data"


@pytest.fixture(autouse=True)
def _reset_azure():
    yield
    azure_runtime.set_for_tests({}, estado="deshabilitado")


def _ca(name, repo, external=True, allow=0):
    return {"id": f"/subscriptions/s/resourceGroups/rg/providers/Microsoft.App/containerApps/{name}", "name": name,
            "type": "microsoft.app/containerapps", "repo": repo,
            "ingress": {"external": external,
                        "ipSecurityRestrictions": [{"action": "Allow", "ipAddressRange": "1.2.3.4/32"}] * allow}}


def test_container_app_abierto_es_expuesto_y_restringido_no():
    s = azure_runtime.build_signals([_ca("a", "r1"), _ca("b", "r2", allow=1), _ca("c", "r3", external=False)], [])
    assert s["r1"]["expuesto_internet"] is True
    assert s["r2"]["expuesto_internet"] is False and s["r2"]["recursos"][0]["restringido_ip"] is True
    assert s["r3"]["expuesto_internet"] is False


def test_recomendaciones_de_defender_por_recurso_y_por_repo_de_github():
    rid_ca = "/subscriptions/s/resourcegroups/rg/providers/microsoft.app/containerapps/a"
    rid_gh = ("/subscriptions/s/resourcegroups/rg/providers/microsoft.security/securityconnectors/gh/devops/default/"
              "githubowners/0xaf00/repos/ghas-triage-lab")
    s = azure_runtime.build_signals([_ca("a", "r1")], [
        {"rid": rid_ca, "nombre": "Container apps should only be accessible over HTTPS", "severidad": "Medium"},
        {"rid": rid_gh, "nombre": "GitHub repositories should have secret scanning findings resolved", "severidad": "High"},
    ])
    assert s["r1"]["recomendaciones"][0]["severidad"] == "Medium"
    assert s["ghas-triage-lab"]["recomendaciones"][0]["severidad"] == "High"
    assert s["ghas-triage-lab"]["recursos"] == []


def test_azure_ve_expuesta_una_app_interna_gana_el_peor_caso():
    azure_runtime.set_for_tests(azure_runtime.build_signals([_ca("rep", "reportes-batch")], []))
    r = run(DATA)
    f = next(f for f in r["hallazgos"] if "reportes-batch" in f["repos"])
    assert f["exposicion"] == "internet"
    assert any("Azure la ve expuesta" in d for d in f["drift"])
    assert any("Azure (real)" in s["detalle"] for s in f["steps"] if s["paso"] == "Enriquecer")


def test_sin_recurso_en_azure_se_mantiene_el_as_is():
    azure_runtime.set_for_tests({})
    r = run(DATA)
    f = next(f for f in r["hallazgos"] if "reportes-batch" in f["repos"])
    assert f["azure"]["observado"] is False
    vista = build(r, [], "local", False, azure_runtime.current())
    st = next(s for s in vista["etapas"] if s["id"] == "azure")
    assert st["real"] is True and st["cifra"] == 0


def _cs(number, tool, rule, path="app/servicio.py", line=20, tags=None, desc=""):
    return {"action": "created", "repository": {"name": "ghas-triage-lab"}, "alert": {
        "number": number, "html_url": "https://github.com/x", "tool": {"name": tool},
        "rule": {"id": rule, "tags": tags or [], "severity": "error", "description": desc},
        "most_recent_instance": {"location": {"path": path, "start_line": line}, "message": {"text": desc or rule}}}}


def test_iac_y_bandit_reciben_cwe_desde_el_mapeo_de_gobierno():
    kb = load_kb(DATA)
    iac = parse_event("code_scanning_alert", _cs(10, "Checkov", "CKV_AZURE_59", "infra/main.tf", 3,
                                                 desc="Ensure that Storage accounts disallow public access"), kb)
    assert iac["kind"] == "iac" and iac["cwe"] == "CWE-284"
    tls = parse_event("code_scanning_alert", _cs(11, "Checkov", "CKV_AZURE_44", "infra/main.tf", 3,
                                                 desc="Ensure Storage Account is using the latest version of TLS encryption"), kb)
    assert tls["cwe"] == "CWE-319"
    bandit = parse_event("code_scanning_alert", _cs(12, "Bandit", "B608"), kb)
    assert bandit["kind"] == "code" and bandit["cwe"] == "CWE-89"


def test_bandit_y_codeql_en_la_misma_linea_son_un_solo_hallazgo():
    kb = load_kb(DATA)
    codeql = parse_event("code_scanning_alert", _cs(1, "CodeQL", "py/sql-injection", tags=["external/cwe/cwe-089"]), kb)
    bandit = parse_event("code_scanning_alert", _cs(2, "Bandit", "B608", line=21), kb)
    r = run(DATA, extra_alerts=[codeql, bandit])
    f = next(f for f in r["hallazgos"] if codeql["ref"] in f["refs"])
    assert bandit["ref"] in f["refs"] and set(f["sources"]) == {"CodeQL", "Bandit"}


def test_hallazgo_iac_del_lab_mapea_a_la_amenaza_de_infraestructura():
    kb = load_kb(DATA)
    iac = parse_event("code_scanning_alert", _cs(10, "Checkov", "CKV_K8S_16", "k8s/deploy.yaml", 20,
                                                 desc="Container should not be privileged"), kb)
    r = run(DATA, extra_alerts=[iac])
    f = next(f for f in r["hallazgos"] if iac["ref"] in f["refs"])
    assert f["cwe"] == "CWE-250" and any(t["id"] == "TM-LAB-05" for t in f["amenazas"])
