"""Vista previa del work item de Azure DevOps (JSON Patch) para un hallazgo priorizado.

En el MVP no se llama a Azure DevOps: se devuelve el documento que el `publisher` enviaría a
`POST {org}/{proyecto}/_apis/wit/workitems/$Bug?api-version=7.1` autenticado con la Managed Identity
(service principal agregado a la organización de ADO), sin PATs.
"""
from __future__ import annotations

from html import escape

ADO_PRIORITY = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}


def ado_patch(f: dict, html_url: str | None = None) -> list[dict]:
    pasos = "".join(f"<li><b>{escape(s['paso'])}</b>: {escape(str(s['resultado']))}</li>" for s in f["steps"])
    desc = (f"<p>{escape(f['sustento'])}</p><p>Prioridad GHAS {f['prioridad_antes']} → agente <b>{f['prioridad']}</b>, "
            + (f"SLA {f['sla_dias']} días." if f.get("sla_dias") is not None else "Gate de PR: corregir antes del merge.")
            + f"</p><ol>{pasos}</ol>"
            + (f'<p><a href="{escape(html_url)}">Alerta en GitHub</a></p>' if html_url else ""))
    tags = ["ghas-triage", f["prioridad"], f["cwe"] or "sin-cwe", f.get("app_id") or "sin-onboarding"]
    return [
        {"op": "add", "path": "/fields/System.Title", "value": f"[{f['prioridad']}] {f['title']}"[:255]},
        {"op": "add", "path": "/fields/System.Description", "value": desc},
        {"op": "add", "path": "/fields/Microsoft.VSTS.Common.Priority", "value": ADO_PRIORITY[f["prioridad"]]},
        {"op": "add", "path": "/fields/System.Tags", "value": "; ".join(tags)},
    ]
