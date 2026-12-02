# CLAUDE.md — Agente de priorización contextual de GHAS (MVP)

## Qué es
MVP del agente que prioriza alertas de GitHub Advanced Security con el contexto del banco:
perfil de riesgo por app, controles con evidencia vigente (declarado / desplegado / efectivo) y pisos
que ningún control rebaja. **Todos los datos son ficticios (Contoso Bank). No cargar datos reales del banco.**

## Estructura
- `triage/` motor: `ingest` → `pipeline` (normalizar, enriquecer, pisos, mapear, motor de reglas) → `debate` → `outputs`; `engine.py` = punto de entrada y escenarios what-if.
- `app/main.py` app web en vivo (FastAPI): `/`, `/healthz`, `/api/results`, `/api/simulate`, `/api/upload-sarif`, `/api/docs`.
- `web/template.html` página de la demo (los datos se inyectan en `/*__RESULTS__*/null`).
- `data/` KB y alertas de ejemplo; `samples/` SARIF para subir en vivo; `deploy/` scripts de Azure.

## Comandos
```bash
pip install -r requirements.txt
python -m pytest -q tests                         # deben pasar 6
uvicorn app.main:app --reload --port 8000         # local: http://localhost:8000
python -m triage run && python -m triage demo     # salidas estáticas en out/
```

## Desplegar en Azure (Container Apps)
Requisitos: Azure CLI con sesión iniciada (`az login`) y permiso para crear un grupo de recursos.
1. Confirmar con el usuario la suscripción activa (`az account show`) antes de crear nada.
2. Obtener su IP pública para restringir el acceso: `curl -s https://api.ipify.org`.
3. Ejecutar `./deploy/deploy.sh <IP>` (bash) o `.\deploy\deploy.ps1 -MyIp <IP>` (PowerShell).
   Crea `rg-appsec-ghas-triage-mvp` en `eastus2` con ACR, entorno de Container Apps, Log Analytics y la app
   (build remoto en ACR; no necesita Docker local). Variables `RG`, `LOCATION`, `APP` para cambiar nombres.
4. Verificar `https://<fqdn>/healthz` y abrir la demo.
5. Después de la reunión: `./deploy/teardown.sh` (borra el grupo completo).

Si la suscripción tiene políticas que bloquean ingress público o la creación de ACR, no forzar: reportar
la política que bloquea y proponer alternativas (otra suscripción de sandbox, o ingress interno + VPN).

## Reglas para Claude Code en este repo
- No cambiar `data/kb/policies.yaml` (pisos, tope de crédito) sin pedirlo el usuario: es gobierno, no se aprende.
- No commitear secretos, `.env` ni salidas de `out/`.
- No agregar acceso a APIs reales (GitHub, Azure) en esta fase: el MVP corre solo con datos de `data/`.
- Mantener la app sin estado: los escenarios se calculan en memoria por solicitud.
