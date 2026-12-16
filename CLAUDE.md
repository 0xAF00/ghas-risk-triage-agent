# CLAUDE.md — Agente de priorización contextual de GHAS (MVP)

## Qué es
MVP del agente que prioriza alertas de GitHub Advanced Security con el contexto del banco:
perfil de riesgo por app, controles con evidencia vigente (declarado / desplegado / efectivo) y pisos
que ningún control rebaja. **Todos los datos son ficticios (Contoso Bank). No cargar datos reales del banco.**

## Estructura
- `triage/` motor: `ingest` → `pipeline` (normalizar, enriquecer, pisos, mapear, motor de reglas) → `debate` → `outputs`; `engine.py` = punto de entrada y escenarios what-if.
- `app/main.py` app web en vivo (FastAPI): `/`, `/healthz`, `/api/results`, `/api/simulate`, `/api/upload-sarif`, `/api/webhook/github`, `/api/webhook/feed`, `/api/webhook/results`, `/pipeline` y `/api/pipeline` (vista técnica de punta a punta), `/ejecutivo` y `/api/ejecutivo` (vista ejecutiva), `/resumen` y `/api/resumen` (vista simple para el banco: 5 pasos con estado real/simulado/pendiente),
  `/bandeja`, `/api/bandeja` y `/api/item/{id}` (bandeja de trabajo con zoom por hallazgo), `/api/intel`, `/api/azure-runtime`, `/api/docs`.
- `triage/integrations.py` MDASH y Microsoft Perception **simulados** (datos en `data/integraciones/`): MDASH aporta
  validación de explotabilidad (no cambia el puntaje; "no alcanzable" solo marca revisión), Perception aporta
  exposición observada (peor caso frente al AS-IS) y drift. Integración real: `docs/integraciones.md`.
- `triage/azure_runtime.py` exposición **real** en Azure (Resource Graph + Defender for Cloud) con la Managed Identity,
  solo lectura, activa con `AZURE_RUNTIME_SIGNALS=1`. Detalle y estado de cada herramienta: `docs/herramientas-reales.md`.
- `triage/ssvc.py` + `data/kb/ssvc.yaml` SSVC de CISA (Coordinator 2.0.3) como **lente de comparación**: no cambia la
  prioridad oficial. `triage/intel.py` KEV (CISA) y EPSS (FIRST) en vivo con `INTEL_LIVE=1` (respaldo: `data/intel`).
  `triage/executive.py` modelo de la vista ejecutiva; campañas por causa raíz en `triage/outputs.py`.
- Trivy (lab, fijado por SHA por CVE-2026-33634): CVE → dependencia (se fusiona con Dependabot), secretos → secreto,
  configuraciones → IaC. Parser en `triage/webhook.py` (`_trivy`).
- `triage/llm.py` capa no determinista **real**: Azure OpenAI `triage-gpt-5-4-mini` (Data Zone, 50K TPM) en
  `triage-paygo-ai-0x` (suscripción de pago por uso, vía `OPENAI_ENDPOINT`; respaldo: `mdash-sandbox-resource`), solo Managed Identity (claves deshabilitadas). Redacta el sustento de P1/P2 y propone
  hipótesis; no decide. Caché por hallazgo, tope `LLM_MAX_LLAMADAS_DIA`, auditoría por redacción. Endpoints
  `POST /api/item/{id}/ia` y `/api/ia`. Presupuesto de la suscripción: US$ 100/mes con avisos (50/80/100 %).
- `triage/perception.py` + `web/perception.html` Microsoft Perception **real** (Graph beta, delegado): la API no admite
  app-only, así que el analista inicia sesión (MSAL 4.30.0 propio en `web/vendor/`, SPA con PKCE, sin secreto; app de Entra
  `ghas-triage-agent-perception`, solo usuarios asignados) y su navegador llama a Graph. El backend solo audita el resultado
  (`POST /api/perception/sesiones`), nunca ve el token. Facturación: suscripción de pago por uso 5c2c7850-… con presupuesto
  de US$ 100. Las señales de exposición por repo de Perception siguen simuladas.
- `data/kb/reglas_externas.yaml` mapeo de Bandit e IaC (Checkov, Trivy) a CWE: es gobierno, igual que `policies.yaml`.
- `triage/webhook.py` (eventos GHAS firmados → alertas; `parse_close`: corregida/descartada/reabierta, auditadas y
  respetadas al reconstruir el feed; la cola solo prioriza alertas abiertas), `triage/audit.py` (auditoría encadenada, local o Blob WORM), `triage/workitem.py` (vista previa ADO).
- `infra/main.bicep` infraestructura de Azure; `docs/mvp-azure.md` alcance y despliegue.
- `web/template.html` página de la demo (los datos se inyectan en `/*__RESULTS__*/null`).
- `lab/ghas-triage-lab/` repo de laboratorio vulnerable a propósito (APP-LAB en el KB) y `tools/e2e_verify.py`:
  prueba end-to-end real en sandbox, ver `docs/prueba-e2e-sandbox.md`. Nunca en el tenant del banco.
- `data/` KB y alertas de ejemplo; `samples/` SARIF para subir en vivo; `deploy/` scripts de Azure.

## Comandos
```bash
pip install -r requirements.txt
pip install -r requirements-dev.txt
python -m pytest -q tests                         # deben pasar 63
uvicorn app.main:app --reload --port 8000         # local: http://localhost:8000
python -m triage run && python -m triage demo     # salidas estáticas en out/
```

## Desplegar en Azure (Bicep + Container Apps)
Detalle, costo y brechas: `docs/mvp-azure.md`. IaC en `infra/main.bicep`.
Requisitos: Azure CLI con sesión (`az login`) y permiso para crear un grupo de recursos y asignar roles.
1. Confirmar con el usuario la suscripción activa (`az account show`) antes de crear nada.
2. Obtener su IP pública para restringir el acceso: `curl -s https://api.ipify.org`.
3. `SUBSCRIPTION=<id> LOCATION=eastus2 ./deploy/deploy.sh <IP>` (o `.\deploy\deploy.ps1 -MyIp <IP>`).
   Crea `rg-appsec-ghas-triage-mvp` con UAMI, ACR (sin admin), Key Vault, Storage WORM (sin shared key),
   Log Analytics, entorno y Container App. Build remoto en ACR. El secreto HMAC queda en `deploy/.webhook-secret`.
4. Verificar `https://<fqdn>/healthz` y configurar el webhook en el repo de laboratorio.
5. Después de la reunión: `./deploy/teardown.sh` (quita la política WORM sin bloquear, borra el grupo y purga el Key Vault).

Sin PC: `.github/workflows/deploy.yml` despliega por OIDC (entorno `azure-demo`, con aprobación) tras correr una
vez `deploy/bootstrap-oidc.sh` en Cloud Shell. No agregar secretos de Azure al repo.

Si la suscripción tiene políticas que bloquean ingress público, ACR Tasks o la asignación de roles, no forzar:
reportar la política que bloquea y proponer alternativas (otra suscripción de sandbox, o ingress interno + VPN).

## Reglas para Claude Code en este repo
- No cambiar `data/kb/policies.yaml` (pisos, tope de crédito, reglas de rebaja) sin pedirlo el usuario: es gobierno, no se aprende.
  Cada cambio aprobado deja su registro con sustento en `docs/decision-*.md` (ej. `docs/decision-regla-iac.md`).
- Una señal simulada (MDASH, Perception) nunca sirve de evidencia para una regla de gobierno, ni a favor ni en contra.
- No commitear secretos, `.env` ni salidas de `out/`.
- MDASH y las señales de exposición por repo de Perception siguen simuladas (ver `docs/herramientas-reales.md`); las
  sesiones de Perception son reales. No lanzar sesiones de Perception (tienen costo) sin pedirlo el usuario.
  Mantener sus contratos (SARIF con propiedad `mdash`; señales por repo) para que la integración real los reemplace.
- Lectura real de Azure: solo Resource Graph y Defender for Cloud, solo lectura y solo el grupo del sandbox.
  No activar planes pagos de Defender (CSPM, trials) sin pedirlo el usuario.
- No llamar a la API de GitHub: el MVP solo **recibe** webhooks firmados de un repo de laboratorio (sin código del banco).
- En Azure, solo Managed Identity: nada de PATs, access keys, usuario admin de ACR ni connection strings.
- No bloquear (lock) la política WORM en la demo: impediría borrar el grupo de recursos.
- Mantener la app sin estado: los escenarios se calculan en memoria por solicitud. Única excepción: el feed
  acotado de alertas del webhook, que al arrancar se reconstruye desde la auditoría (últimos 7 días); la fuente
  de verdad es la auditoría. La señal de Azure y la caché de KEV/EPSS son derivadas y se vuelven a pedir.
- La IA propone y redacta; nunca decide. Si su texto menciona otra prioridad, se descarta. No subir capacidad del
  deployment, cambiar de modelo ni subir el tope diario sin pedirlo el usuario (presupuesto acordado: US$ 100).
- Política v3 (`docs/decision-planificador.md`): el crédito que baja un candidato P1 exige validación específica en
  `data/kb/validaciones.yaml` (purple o MDASH real; lo simulado no valida); las alertas que solo existen en un PR van
  al carril PR (gate, sin SLA); la fuente principal del hallazgo es la alerta de GHAS con más evidencia.
- SSVC y las campañas son lentes: no cambian la prioridad oficial. Para que una estrategia mande hay que cambiar
  `policies.yaml`, y eso lo decide el usuario.
