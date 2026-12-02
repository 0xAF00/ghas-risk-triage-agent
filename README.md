# Agente de priorización contextual de GHAS — MVP

Demo del agente que prioriza alertas de GitHub Advanced Security con el contexto del banco:
perfil de riesgo de cada app, controles con evidencia vigente y pisos que nada rebaja.
**Todos los datos son ficticios (Contoso Bank).**

## Correr

```bash
pip install -r requirements.txt
uvicorn app.main:app --port 8000   # app en vivo con simulador: http://localhost:8000
python -m triage run               # procesa data/ → out/results.json, out/reporte.md, out/audit.jsonl
python -m triage demo              # genera out/demo.html estático con los resultados embebidos
python -m pytest -q tests          # 6 pruebas del flujo
```

Desplegar en Azure Container Apps: `./deploy/deploy.sh <tu-ip>` (ver `CLAUDE.md`). Guion de la reunión: `DEMO.md`.

## Flujo implementado

| Paso | Módulo | Qué hace en el MVP |
|---|---|---|
| Ingesta | `triage/ingest.py` | SARIF (CodeQL, MDASH u otro), Dependabot y secret scanning |
| Normalizar | `triage/pipeline.py` | Elimina duplicados entre buscadores y agrupa la misma causa raíz en varios repos de una app |
| Enriquecer | `triage/pipeline.py` | repo → app (`app-id`) → perfil de riesgo, rutas de exposición, KEV, EPSS |
| ¿Piso? | `triage/pipeline.py` | KEV + internet, secreto válido → P1 directo, sin LLM ni debate |
| Mapear | `triage/pipeline.py` | CWE → amenaza del threat model → controles candidatos en las rutas del hallazgo |
| Debatir | `triage/debate.py` | Defensor (evidencia del KB) vs. atacante (catálogo de bypass) → juez decide elegibilidad |
| Motor de reglas | `triage/pipeline.py` | Puntaje por política versionada, crédito con tope, P1–P4 + SLA |
| Salidas | `triage/outputs.py` | Backlog por app, índice de riesgo, acciones de mayor palanca, auditoría, modo sombra |

## Datos (`data/`)

- `kb/apps.yaml` — modelo de cada app: repos, rutas (capas por las que pasa), perfil de riesgo, amenazas.
- `kb/controls.yaml` — controles con niveles **declarado / desplegado / efectivo** y vencimiento.
- `kb/policies.yaml` — puntajes, pisos, tope de crédito, SLA. **No la aprende el agente.**
- `kb/patterns.yaml` — patrón de remediación de Contoso Bank por CWE.
- `findings/` — alertas de ejemplo; `intel/` — KEV y EPSS ilustrativos; `context/` — contexto runtime simulado.
- `shadow/analyst_labels.yaml` — prioridades de analistas sin ver al agente, con la revisión de cada desacuerdo.

Para probar con alertas reales en el banco: exportar SARIF de code scanning y las alertas de Dependabot y
secret scanning por la API de GitHub (GitHub App de solo lectura) al mismo formato de `data/findings/`, y
cargar el KB real en el repo privado. Nada sale de `out/`: el MVP no escribe en GHAS ni en Azure DevOps.

## Modo LLM (opcional, no probado)

`python -m triage run --llm foundry` usa `triage/llm.py` para que Azure AI Foundry redacte el sustento.
Recibe solo hechos estructurados (nunca código del repo) y no puede cambiar la prioridad.
Requiere `pip install openai azure-identity` y `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_DEPLOYMENT`;
autentica con Managed Identity. Antes de usarlo con código real del banco, validar con Riesgos la
residencia de datos.

## Límites del MVP

- El mapeo y el debate usan reglas sobre el KB: reproducibles y auditables, pero no generalizan a CWE sin mapeo.
- La evidencia de controles está cargada a mano; los colectores automáticos quedan para la siguiente fase.
- Sin webhooks, colas ni re-priorización por eventos: corre por lotes.
