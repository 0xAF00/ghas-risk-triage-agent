"""Recepción de webhooks de GitHub Advanced Security.

Convierte los eventos `code_scanning_alert`, `dependabot_alert` y `secret_scanning_alert` en alertas
crudas con el mismo formato que `ingest.py`, para que pasen por el mismo flujo (normalizar → pisos →
mapear → debate → motor de reglas). No llama a la API de GitHub: todo sale del payload firmado.

Controles:
- Firma HMAC-SHA256 (`X-Hub-Signature-256`) obligatoria, comparada en tiempo constante.
- Sin secreto configurado, el endpoint rechaza todo (falla cerrado).
- Replay: se descartan `X-GitHub-Delivery` ya vistos (ventana en memoria; en producción, Service Bus
  con detección de duplicados, como en el LLD).
- Solo se aceptan acciones que abren o reabren una alerta; el resto se registra como ignorado.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from collections import OrderedDict

from .ingest import CWE_TAG, _severity_from_score

EVENTS = {"code_scanning_alert", "dependabot_alert", "secret_scanning_alert"}
OPEN_ACTIONS = {"created", "reopened", "reopened_by_user", "appeared_in_branch", "validated", "reintroduced",
                "auto_reopened"}
# Cierre: "corregida" = el código ya no tiene el problema; "descartada" = una persona aceptó el riesgo o lo
# marcó como falso positivo (queda quién y por qué, para Auditoría).
CLOSE_ACTIONS = {"fixed": "corregida", "closed_by_user": "descartada", "dismissed": "descartada",
                 "auto_dismissed": "descartada", "resolved": "descartada"}
_PREFIJO = {"code_scanning_alert": "GH-CS", "dependabot_alert": "GH-DB", "secret_scanning_alert": "GH-SS"}
SEVERITY = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium",
            "low": "low", "warning": "medium", "error": "high", "note": "low"}
_SAFE = re.compile(r"[^A-Za-z0-9._/@:+-]")


class WebhookError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def verify_signature(secret: str | None, body: bytes, header: str | None) -> None:
    if not secret:
        raise WebhookError(503, "Webhook deshabilitado: falta GITHUB_WEBHOOK_SECRET")
    if not header or not header.startswith("sha256="):
        raise WebhookError(401, "Falta la firma X-Hub-Signature-256")
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, header):
        raise WebhookError(401, "Firma inválida")


class DeliveryCache:
    """Recuerda los últimos N `X-GitHub-Delivery` para descartar reenvíos."""

    def __init__(self, size: int = 1000) -> None:
        self.size = size
        self._seen: OrderedDict[str, None] = OrderedDict()

    def seen(self, delivery: str | None) -> bool:
        if not delivery:
            return False
        if delivery in self._seen:
            return True
        self._seen[delivery] = None
        if len(self._seen) > self.size:
            self._seen.popitem(last=False)
        return False


def _clean(value, limit: int = 300) -> str:
    """Texto del payload → cadena acotada. Es dato no confiable: nunca se usa como instrucción."""
    return str(value or "")[:limit]


def _repo(payload: dict, kb: dict) -> tuple[str, str]:
    """Devuelve (repo para el KB, nombre real en GitHub).

    Si el repo no está en el KB pero trae la custom property `app-id` de una app conocida, se asocia a esa
    app (modelo app 1→N repos del onboarding) usando el primer repo de la app como referencia de rutas.
    """
    repo = payload.get("repository") or {}
    name = _SAFE.sub("", _clean(repo.get("name"), 100)) or "repo-desconocido"
    if name in kb["repo_index"]:
        return name, name
    props = repo.get("custom_properties") or {}
    app_id = props.get("app-id") or props.get("app_id")
    app = kb["apps"].get(app_id) if isinstance(app_id, str) else None
    if app:
        return app["repos"][0], name
    return name, name


def _cwe_externo(tool: str, rule: dict, kb: dict) -> tuple[str, str | None]:
    """(kind, CWE) para buscadores sin CWE en su SARIF, según data/kb/reglas_externas.yaml (gobierno)."""
    reglas = kb.get("reglas_externas") or {}
    iac = {t.lower() for t in reglas.get("herramientas_iac", [])}
    rid = str(rule.get("id") or "")
    if tool.lower() in iac:
        texto = f'{rid} {rule.get("description") or ""} {rule.get("name") or ""}'.lower()
        for entrada in reglas.get("iac_palabras", []):
            if any(p.lower() in texto for p in entrada["palabras"]):
                return "iac", entrada["cwe"]
        return "iac", reglas.get("iac_por_defecto", "CWE-16")
    if tool.lower() == "bandit":
        test_id = next((t for t in (rid, *rid.split(":"), *rid.split("/")) if t[:1] == "B" and t[1:].isdigit()), "")
        return "code", (reglas.get("bandit") or {}).get(test_id)
    return "code", None


TRIVY_CVE = re.compile(r"^(CVE-\d{4}-\d+|GHSA-[\w-]+)$", re.I)
TRIVY_PKG = re.compile(r"Package:\s*(\S+)")
TRIVY_MSG = re.compile(r"Message:\s*(.+)")


def _trivy_titulo(rid: str, msg: str, desc: str = "") -> str:
    """Trivy pone un bloque 'Artifact/Type/Vulnerability/Message' en el mensaje: se deja solo la frase útil."""
    m = TRIVY_MSG.search(msg or "")
    return _clean(f'{rid}: {(m.group(1) if m else desc or msg).strip()}', 200)


PR_REF = re.compile(r"^refs/pull/(\d+)/(merge|head)$")


def _carril(ref, payload: dict) -> dict:
    """En qué carril vive una alerta de code scanning, según la rama de su instancia más reciente.

    - "pr": solo existe en un pull request (refs/pull/N/...) o en una rama que no es la principal. Va al gate:
      se corrige en el PR antes del merge; no entra al backlog ni corre SLA.
    - "produccion": está en la rama principal (o no sabemos la rama: conservador). Entra al backlog con SLA.
    Cuando la alerta llega a la rama principal, GitHub envía appeared_in_branch y la alerta cambia de carril.
    """
    ref = str(ref or "")
    default = str((payload.get("repository") or {}).get("default_branch") or "main")
    m = PR_REF.match(ref)
    if m:
        return {"rama": _clean(ref, 120), "carril": "pr", "pr": int(m.group(1))}
    if ref.startswith("refs/heads/") and ref != f"refs/heads/{default}":
        return {"rama": _clean(ref, 120), "carril": "pr", "pr": None}
    return {"rama": _clean(ref, 120) or None, "carril": "produccion", "pr": None}


def _trivy(rule: dict, inst: dict, alert: dict, sev: str, base: dict, repo_gh: str, number, loc: dict) -> dict | None:
    """Trivy mezcla tres tipos en un mismo SARIF. Vulnerabilidades → dependencia (se fusiona con Dependabot por CVE),
    secretos → secreto (validez desconocida); las configuraciones siguen el mapeo de IaC (devuelve None)."""
    rid = str(rule.get("id") or "")
    tags = {str(t).lower() for t in rule.get("tags") or []}
    msg = (inst.get("message") or {}).get("text") or ""
    common = {**base, "ref": f"GH-CS-{repo_gh}-{number}", "source": "Trivy",
              "severity": SEVERITY.get(sev, "medium"), "file": _clean(loc.get("path"), 200) or "desconocido",
              "line": loc.get("start_line")}
    if TRIVY_CVE.match(rid) or "vulnerability" in tags:
        pkg = (TRIVY_PKG.search(msg) or [None, None])[1]
        return {**common, "kind": "dependency", "rule": _clean(rid, 40), "cwe": "CWE-1395",
                "title": f'{_clean(pkg, 120) or "paquete"}: {_clean(rule.get("description") or rid)}',
                "cve": _clean(rid, 40), "epss": None, "scope": "runtime", "package": _clean(pkg, 120)}
    if "secret" in tags:
        return {**common, "kind": "secret", "rule": _clean(rid, 80), "cwe": "CWE-798",
                "title": f'Secreto en el código (Trivy): {_clean(rule.get("description") or rid, 80)} (unknown)',
                "validity": "unknown", "secret_type": _clean(rid, 80)}
    return None


def reclasificar(a: dict) -> dict:
    """Aplica el parser vigente a una alerta guardada en la auditoría (se usa al reconstruir el feed).
    Hoy cubre Trivy: antes de su parser propio, sus CVE entraban como IaC. Usa solo datos que ya estaban en la
    alerta (regla y mensaje original); no consulta GitHub. La auditoría original no se toca."""
    if a.get("source") != "Trivy" or a.get("kind") != "iac":
        return a
    if not TRIVY_CVE.match(str(a.get("rule") or "")):
        if "Message:" in (a.get("title") or ""):
            return {**a, "title": _trivy_titulo(a.get("rule") or "", a["title"])}
        return a
    msg = a.get("title") or ""
    pkg = (TRIVY_PKG.search(msg) or [None, None])[1]
    return {**a, "kind": "dependency", "cwe": "CWE-1395", "cve": a["rule"], "package": pkg, "scope": "runtime",
            "epss": None, "title": f'{pkg or "paquete"}: {a["rule"]} (Trivy)', "line": None,
            "reclasificado": "parser Trivy 2026-12-15"}


def parse_close(event: str, payload: dict, kb: dict) -> dict | None:
    """Evento de cierre de GitHub → {ref, estado, accion, motivo, por}, o None si no es un cierre."""
    accion = payload.get("action")
    if event not in EVENTS or accion not in CLOSE_ACTIONS:
        return None
    alert = payload.get("alert") or {}
    _, repo_gh = _repo(payload, kb)
    estado = CLOSE_ACTIONS[accion]
    if event == "secret_scanning_alert" and alert.get("resolution") == "revoked":
        estado = "corregida"  # secreto revocado: el riesgo desapareció, no es una aceptación
    por = (alert.get("dismissed_by") or alert.get("resolved_by") or payload.get("sender") or {}).get("login")
    motivo = (alert.get("dismissed_reason") or alert.get("resolution") or "")
    comentario = alert.get("dismissed_comment") or alert.get("resolution_comment") or ""
    return {"ref": f'{_PREFIJO[event]}-{repo_gh}-{alert.get("number")}', "estado": estado, "accion": accion,
            "motivo": _clean(f'{motivo}{": " + comentario if comentario else ""}', 300) or None,
            "por": _clean(por, 60) or None}


def parse_event(event: str, payload: dict, kb: dict) -> dict | None:
    """Evento de GitHub → alerta cruda, o None si la acción no abre una alerta."""
    if event not in EVENTS:
        raise WebhookError(400, f"Evento no soportado: {_clean(event, 50)}")
    if payload.get("action") not in OPEN_ACTIONS:
        return None
    alert = payload.get("alert") or {}
    number = alert.get("number")
    repo_kb, repo_gh = _repo(payload, kb)
    base = {"repo": repo_kb, "repo_github": repo_gh, "html_url": _clean(alert.get("html_url"), 300),
            "origen": "webhook"}

    if event == "code_scanning_alert":
        rule = alert.get("rule") or {}
        cwe = next((f"CWE-{m.group(1)}" for t in rule.get("tags") or [] if (m := CWE_TAG.search(str(t)))), None)
        sev = rule.get("security_severity_level") or SEVERITY.get(rule.get("severity"), "medium")
        inst = alert.get("most_recent_instance") or {}
        loc = inst.get("location") or {}
        base = {**base, **_carril(inst.get("ref"), payload)}
        tool = _clean((alert.get("tool") or {}).get("name"), 60) or "CodeQL"
        if tool.lower() == "trivy":
            t = _trivy(rule, inst, alert, sev, base, repo_gh, number, loc)
            if t:
                return t
        kind, cwe_ext = _cwe_externo(tool, rule, kb)
        if tool.lower() == "trivy":
            rule = {**rule, "description": _trivy_titulo(str(rule.get("id") or ""), (inst.get("message") or {}).get("text") or "",
                                                         rule.get("description") or "")}
            inst = {**inst, "message": {"text": rule["description"]}}
        if kind == "iac" and not rule.get("security_severity_level"):
            sev = (kb.get("reglas_externas") or {}).get("iac_severidad_sin_dato", "medium")
        return {**base, "ref": f"GH-CS-{repo_gh}-{number}", "source": tool,
                "kind": kind, "rule": _clean(rule.get("id"), 120), "cwe": cwe or cwe_ext,
                "severity": SEVERITY.get(sev, "medium"),
                "title": _clean((inst.get("message") or {}).get("text") or rule.get("description")),
                "file": _clean(loc.get("path"), 200) or "desconocido", "line": loc.get("start_line")}

    if event == "dependabot_alert":
        adv = alert.get("security_advisory") or {}
        dep = alert.get("dependency") or {}
        pkg = (dep.get("package") or {}).get("name")
        cve = adv.get("cve_id") or adv.get("ghsa_id")
        sev = (alert.get("security_vulnerability") or {}).get("severity") or adv.get("severity")
        epss = None
        e = adv.get("epss")
        e = e[0] if isinstance(e, list) and e else e
        if isinstance(e, dict):
            try:
                epss = float(e.get("percentage"))
            except (TypeError, ValueError):
                epss = None
        return {**base, "ref": f"GH-DB-{repo_gh}-{number}", "source": "Dependabot", "kind": "dependency",
                "rule": _clean(cve, 40), "cwe": "CWE-1395", "severity": SEVERITY.get(sev, "medium"),
                "title": f'{_clean(pkg, 120)}: {_clean(adv.get("summary"))}',
                "file": _clean(dep.get("manifest_path"), 200), "line": None,
                "cve": _clean(cve, 40), "epss": epss,
                "scope": dep.get("scope") if dep.get("scope") in ("runtime", "development") else "runtime",
                "package": _clean(pkg, 120)}

    # secret_scanning_alert
    validity = alert.get("validity") if alert.get("validity") in ("active", "inactive") else "unknown"
    stype = _clean(alert.get("secret_type"), 80)
    return {**base, "ref": f"GH-SS-{repo_gh}-{number}", "source": "Secret scanning", "kind": "secret",
            "rule": stype, "cwe": "CWE-798", "severity": "high",
            "title": f'Secreto expuesto: {_clean(alert.get("secret_type_display_name") or stype, 80)} ({validity})',
            "file": "ver alerta en GitHub", "line": None, "validity": validity, "secret_type": stype}
