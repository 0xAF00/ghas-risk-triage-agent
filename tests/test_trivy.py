"""Trivy: vulnerabilidades se fusionan con Dependabot, configuraciones son IaC, secretos van a la regla de secretos."""
from pathlib import Path

from triage.engine import run
from triage.kb import load_kb
from triage.webhook import parse_event

DATA = Path(__file__).resolve().parent.parent / "data"


def _trivy(number, rid, tags, path, msg="", desc="", sev="high"):
    return {"action": "created", "repository": {"name": "ghas-triage-lab"}, "alert": {
        "number": number, "html_url": "https://github.com/x", "tool": {"name": "Trivy"},
        "rule": {"id": rid, "tags": tags, "severity": "error", "security_severity_level": sev, "description": desc},
        "most_recent_instance": {"location": {"path": path, "start_line": 1}, "message": {"text": msg}}}}


def test_cve_de_trivy_se_fusiona_con_dependabot():
    kb = load_kb(DATA)
    t = parse_event("code_scanning_alert", _trivy(60, "CVE-2020-14343", ["vulnerability", "security", "HIGH"],
                    "requirements.txt", msg="Package: pyyaml\nInstalled Version: 5.3"), kb)
    assert t["kind"] == "dependency" and t["cve"] == "CVE-2020-14343" and t["package"] == "pyyaml"
    d = parse_event("dependabot_alert", {"action": "created", "repository": {"name": "ghas-triage-lab"}, "alert": {
        "number": 9, "html_url": "https://github.com/x",
        "dependency": {"package": {"name": "pyyaml"}, "manifest_path": "requirements.txt", "scope": "runtime"},
        "security_advisory": {"cve_id": "CVE-2020-14343", "summary": "x", "severity": "critical"},
        "security_vulnerability": {"severity": "critical"}}}, kb)
    hs = [f for f in run(DATA, extra_alerts=[t, d])["hallazgos"] if f.get("cve") == "CVE-2020-14343"]
    assert len(hs) == 1 and set(hs[0]["sources"]) == {"Trivy", "Dependabot"}


def test_configuracion_de_trivy_es_iac_y_secreto_es_secreto():
    kb = load_kb(DATA)
    m = parse_event("code_scanning_alert", _trivy(61, "KSV001", ["misconfiguration", "security"], "k8s/deploy.yaml",
                    desc="Process can elevate its own privileges", sev="medium"), kb)
    assert m["kind"] == "iac" and m["cwe"] == "CWE-250"
    s = parse_event("code_scanning_alert", _trivy(62, "aws-access-key-id", ["secret", "security"], "app/config.py",
                    desc="AWS Access Key ID"), kb)
    assert s["kind"] == "secret" and s["validity"] == "unknown"


def test_reclasificar_alerta_trivy_guardada_con_el_parser_anterior():
    from triage.webhook import reclasificar
    vieja = {"ref": "GH-CS-ghas-triage-lab-70", "source": "Trivy", "kind": "iac", "rule": "CVE-2020-14343",
             "cwe": "CWE-16", "severity": "critical", "repo": "ghas-triage-lab", "file": "requirements.txt", "line": 1,
             "title": "Package: PyYAML\nInstalled Version: 5.3.1\nVulnerability CVE-2020-14343"}
    a = reclasificar(vieja)
    assert a["kind"] == "dependency" and a["cve"] == "CVE-2020-14343" and a["package"] == "PyYAML"
    iac = {**vieja, "rule": "KSV-0014"}
    assert reclasificar(iac) is iac


def test_titulo_de_trivy_iac_es_legible():
    from triage.webhook import reclasificar
    a = {"source": "Trivy", "kind": "iac", "rule": "AZU-0010",
         "title": "Artifact: infra/main.tf\nType: terraform\nVulnerability AZU-0010\nSeverity: HIGH\nMessage: Storage account allows public access"}
    assert reclasificar(a)["title"] == "AZU-0010: Storage account allows public access"
