"""Verificador de la prueba end-to-end en sandbox (solo librería estándar).

  python tools/e2e_verify.py https://<fqdn>                 # verifica lo que llegó por webhook desde GitHub
  python tools/e2e_verify.py https://<fqdn> --esperar 600   # reintenta hasta 10 min mientras corre CodeQL
  python tools/e2e_verify.py https://<fqdn> --simular       # envía eventos firmados sintéticos (sin GitHub)

--simular lee el secreto HMAC de GITHUB_WEBHOOK_SECRET o de deploy/.webhook-secret. Sale con código 1 si algo
no cumple lo esperado. No usa credenciales de Azure ni de GitHub.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

REPO = "ghas-triage-lab"

# Lo que el agente debe decidir para APP-LAB (tier 1, internet, WAF anti-SQLi probado en su ruta).
ESPERADO_CODIGO = {
    "CWE-89": ("P1", "en espera"),                       # high → P1; el crédito del WAF espera validación específica (pol v3)
    "CWE-78": ("P1", None),                              # sin control que lo mitigue
    "CWE-918": ("P1", None),
    "CWE-22": ("P1", None),
}
ESPERADO_DEP = {"critical": "P1", "high": "P1", "medium": "P2", "low": "P3"}


def _get(base: str, path: str) -> dict:
    with urllib.request.urlopen(base.rstrip("/") + path, timeout=30) as r:
        return json.loads(r.read())


def _post_hook(base: str, secret: str, event: str, payload: dict) -> int:
    body = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(base.rstrip("/") + "/api/webhook/github", data=body, method="POST", headers={
        "Content-Type": "application/json", "X-GitHub-Event": event,
        "X-GitHub-Delivery": str(uuid.uuid4()), "X-Hub-Signature-256": sig})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def eventos_sinteticos() -> list[tuple[str, dict]]:
    repo = {"name": REPO, "full_name": f"0xAF00/{REPO}"}
    reglas = [("py/sql-injection", "high", "CWE-89", 22), ("py/command-line-injection", "critical", "CWE-78", 31),
              ("py/full-ssrf", "critical", "CWE-918", 39), ("py/path-injection", "high", "CWE-22", 47)]
    out = []
    for n, (rid, sev, cwe, line) in enumerate(reglas, 1):
        out.append(("code_scanning_alert", {"action": "created", "repository": repo, "alert": {
            "number": 900 + n, "html_url": f"https://github.com/0xAF00/{REPO}/security/code-scanning/{900 + n}",
            "rule": {"id": rid, "severity": "error", "security_severity_level": sev,
                     "tags": ["security", f"external/cwe/cwe-{int(cwe[4:]):03d}"]},
            "tool": {"name": "CodeQL"},
            "most_recent_instance": {"location": {"path": "app/servicio.py", "start_line": line},
                                     "message": {"text": f"Alerta sintética {rid}"}}}}))
    out.append(("dependabot_alert", {"action": "created", "repository": repo, "alert": {
        "number": 950, "html_url": f"https://github.com/0xAF00/{REPO}/security/dependabot/950",
        "dependency": {"package": {"name": "pyyaml"}, "manifest_path": "requirements.txt", "scope": "runtime"},
        "security_advisory": {"cve_id": "CVE-2020-14343", "summary": "Ejecución de código con full_load", "severity": "critical"},
        "security_vulnerability": {"severity": "critical"}}}))
    return out


def verificar(feed: list[dict]) -> tuple[list[list[str]], int]:
    filas, fallas = [], 0
    for x in feed:
        a = x["alerta"]
        if a.get("repo_github") != REPO:
            continue
        if a["kind"] == "code":
            esperado, debe = ESPERADO_CODIGO.get(a["cwe"], (None, None))
        elif a["kind"] == "dependency":
            esperado, debe = ESPERADO_DEP.get(a["severity"]), None
        else:
            esperado, debe = None, None
        ok = esperado is None or x["prioridad"] == esperado
        ok = ok and "APP-LAB" in x["sustento"] and bool(x.get("auditoria_hash"))
        if debe:
            ok = ok and debe in x["sustento"]
        fallas += not ok
        filas.append([a["ref"], a["kind"], a.get("cwe") or "", a["severity"], x["prioridad_ghas"], x["prioridad"],
                      esperado or "—", "OK" if ok else "FALLA"])
    return filas, fallas


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--esperar", type=int, default=0, help="segundos máximos esperando alertas del repo de laboratorio")
    ap.add_argument("--simular", action="store_true", help="enviar eventos firmados sintéticos")
    ap.add_argument("--minimo", type=int, default=4, help="alertas del laboratorio que deben llegar")
    args = ap.parse_args()

    salud = _get(args.url, "/healthz")
    print(f"healthz: {salud}")
    if not salud.get("webhook"):
        print("FALLA: el webhook no está habilitado (falta GITHUB_WEBHOOK_SECRET en la app)")
        return 1

    if args.simular:
        secret = os.environ.get("GITHUB_WEBHOOK_SECRET") or Path("deploy/.webhook-secret").read_text().strip()
        for ev, p in eventos_sinteticos():
            print(f"enviado {ev} → HTTP {_post_hook(args.url, secret, ev, p)}")
        malo = _post_hook(args.url, "secreto-incorrecto", *eventos_sinteticos()[0])
        print(f"firma inválida → HTTP {malo} (debe ser 401)")
        if malo != 401:
            print("FALLA: una firma inválida no fue rechazada")
            return 1

    limite = time.time() + args.esperar
    while True:
        filas, fallas = verificar(_get(args.url, "/api/webhook/feed")["alertas"])
        if len(filas) >= args.minimo or time.time() >= limite:
            break
        print(f"… {len(filas)} alerta(s) del laboratorio recibidas, esperando 20 s")
        time.sleep(20)

    print(f'\n{"ref":<28}{"tipo":<11}{"CWE":<9}{"sev":<9}{"GHAS":<6}{"agente":<8}{"esperado":<10}resultado')
    for f in filas:
        print(f"{f[0]:<28}{f[1]:<11}{f[2]:<9}{f[3]:<9}{f[4]:<6}{f[5]:<8}{f[6]:<10}{f[7]}")
    if len(filas) < args.minimo:
        print(f"\nFALLA: llegaron {len(filas)} alertas del laboratorio; se esperaban al menos {args.minimo}")
        return 1
    print(f"\n{'TODO OK' if not fallas else f'{fallas} FALLA(S)'}: {len(filas)} alertas del laboratorio priorizadas y auditadas")
    return 1 if fallas else 0


if __name__ == "__main__":
    sys.exit(main())
