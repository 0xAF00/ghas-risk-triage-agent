# MVP en Azure — alcance, arquitectura y despliegue

Objetivo: mostrar al equipo el flujo extremo a extremo del agente corriendo en una suscripción propia,
con los controles de identidad del LLD (sin PATs ni access keys) y a costo de demo.

## Alcance

| Bloque del HLD | En el MVP | Queda para después |
|---|---|---|
| 1 · Inputs | Webhook GHAS firmado (code scanning, Dependabot, secret scanning) + SARIF de MDASH/CodeQL de ejemplo; KEV/EPSS ilustrativos | Defender for Cloud, eventos de contexto, KEV/EPSS en vivo |
| 2 · Lógica | Normalizar → enriquecer (custom property `app-id`) → pisos → mapear CWE→amenaza→control → debate → motor de reglas P1–P4 + SLA | Mapeo con LLM (adaptador listo, apagado) |
| 3 · Outputs | Backlog por app, expediente, work item de ADO (vista previa JSON Patch), auditoría WORM encadenada por hash | Publicación real en ADO, Sentinel |
| 4 · RL con humano | Modo sombra con etiquetas de analistas | Recompensa asimétrica, gate de evals |
| 5 · Verificación de controles | Simulador what-if | Colectores, pruebas purple, vencimiento automático |

## Arquitectura desplegada (`infra/main.bicep`)

```
GitHub (repo/org de laboratorio)
   │  webhook HTTPS + HMAC-SHA256           IP del equipo ──┐
   ▼                                                        ▼
Container App  ca-ghastri-agent  (ingreso restringido a rangos "hooks" de GitHub + IP del equipo)
   │  UAMI id-ghastri-app (única identidad, sin secretos en código)
   ├── AcrPull ───────────────► ACR Basic (admin deshabilitado, build remoto)
   ├── Key Vault Secrets User ► Key Vault RBAC (secreto HMAC, referenciado por la Container App)
   └── Blob Data Contributor ─► Storage (shared key deshabilitada) / contenedor audit con WORM + append protegido
Entorno de Container Apps ── diagnostic settings ──► Log Analytics (tope 1 GB/día)
```

Correspondencia con el LLD: APIM + Service Bus se reemplazan por ingreso directo con HMAC y descarte de
entregas repetidas en memoria; `triage-agent`, `scoring-engine` y `publisher` corren en un solo contenedor.

## Controles de seguridad aplicados

- **Identidad:** una User-Assigned Managed Identity con tres roles de mínimo privilegio, cada uno con alcance
  al recurso (o al contenedor `audit`), no a la suscripción.
- **Sin claves:** ACR `adminUserEnabled=false`, Storage `allowSharedKeyAccess=false`, Log Analytics vía
  diagnostic settings (sin shared key del workspace), secreto HMAC en Key Vault.
- **Webhook:** firma HMAC-SHA256 obligatoria y comparada en tiempo constante; sin secreto la app rechaza
  todo (falla cerrado); replay por `X-GitHub-Delivery` descartado; payload ≤ 1 MB; el texto del payload se
  trata como dato y se acota.
- **Auditoría:** cada decisión queda en un append blob diario con `hash_previo`/`hash`; `verify_chain`
  detecta alteraciones. La política WORM queda **sin bloquear** (1 día) para poder borrar la demo; en
  producción se bloquea con la retención que exija la SBS.
- **Red:** restricción de IP en el ingreso (IP del equipo + rangos de webhooks de GitHub). Desplegando sin IP el
  ingreso queda abierto (útil para probar desde el móvil con datos ficticios); el webhook sigue exigiendo HMAC.
  Para abrir una demo ya desplegada: `az containerapp ingress access-restriction remove -n ca-ghastri-agent
  -g rg-appsec-ghas-triage-mvp --rule-name <regla>` por cada regla. Sin Private Endpoints por costo.

## Costo estimado (eastus2, precios de lista)

| Recurso | USD/mes aprox. |
|---|---|
| Container App 0,25 vCPU / 0,5 GiB, 1 réplica | 5–12 (casi todo en tarifa idle) |
| ACR Basic | 5 |
| Log Analytics (pocos MB/día) | < 2 |
| Key Vault, Storage, identidad | < 1 |
| **Total** | **≈ 10–20** |

Con `MIN_REPLICAS=0` baja a ≈ 6–8, pero el primer webhook tras un rato inactivo puede superar los 10 s
que GitHub espera. Después de la reunión: `./deploy/teardown.sh` (o `.\deploy\teardown.ps1`).

## Datos que necesita el despliegue

1. Suscripción (`SUBSCRIPTION`) con permiso para crear un grupo de recursos y asignar roles
   (Owner, o Contributor + User Access Administrator).
2. Región (`LOCATION`, por defecto `eastus2`).
3. IP pública del equipo para la demo (`curl -s https://api.ipify.org`).
4. Un repo u org de laboratorio en GitHub con GHAS (o un repo público, donde code scanning es gratuito)
   **sin código del banco**. Opcional: custom property `app-id` con un valor de `data/kb/apps.yaml`.

## Desplegar

```bash
az login
SUBSCRIPTION=<id> LOCATION=eastus2 ./deploy/deploy.sh <tu-ip>
```

El script pide confirmación, genera el secreto HMAC en `deploy/.webhook-secret` (no se versiona), despliega
la base, construye la imagen en ACR y crea la Container App. Al final imprime la URL y cómo configurar el
webhook. PowerShell: `.\deploy\deploy.ps1 -MyIp <tu-ip> -Subscription <id>`.

Si el tenant exige MFA para crear recursos (`AADSTS50076`), iniciar sesión por navegador:
`az config set core.enable_broker_on_windows=false` y `az login --tenant <tenant-id>` (en Windows, el selector de
cuentas WAM puede no satisfacer el desafío de MFA).

Si la suscripción tiene ACR Tasks deshabilitado (`TasksOperationsNotAllowed`), construir localmente y subir
con identidad de Entra ID: `az acr login -n <acr>; docker build -t <acr>.azurecr.io/ghas-triage:v1 .;
docker push ...` y repetir la fase 3 con esa imagen.

## Desplegar desde GitHub Actions (sin PC y sin secretos)

`.github/workflows/deploy.yml` despliega al hacer merge a `main` (si cambian app, datos, infra o Dockerfile) o a mano
con *Run workflow*. Se autentica en Azure por federación OIDC con la identidad `id-ghastri-deployer`, que solo tiene:

- `Contributor` sobre el grupo del MVP.
- `Role Based Access Control Administrator` sobre el grupo, con condición ABAC: solo asigna AcrPull, Key Vault
  Secrets User y Storage Blob Data Contributor, y solo a la identidad de la app.
- Una credencial federada que confía únicamente en el entorno `azure-demo` del repo, que exige tu aprobación y
  solo acepta la rama `main`.

Si `azure/login` falla con `AADSTS700213` ("No matching federated identity record"), GitHub está emitiendo el
subject con IDs inmutables. Copia el subject del log (`repo:0xAF00@<id>/ghas-risk-triage-agent@<id>:environment:azure-demo`)
y agrégalo como segunda credencial federada de `id-ghastri-deployer` (o corre el bootstrap con `OIDC_SUBJECT_IDS=<subject>`).

El pipeline no conoce el secreto HMAC: si el Key Vault ya existe, el Bicep no lo toca. Sin `my_ip`, la demo queda
abierta a internet (datos ficticios); con `my_ip`, restringida a esa IP y a los webhooks de GitHub.

Arranque único (una vez, desde Azure Cloud Shell en bash, sirve desde el móvil):

```bash
curl -fsSL https://raw.githubusercontent.com/0xAF00/ghas-risk-triage-agent/main/deploy/bootstrap-oidc.sh -o b.sh && bash b.sh
```

El script crea la identidad, la federación y los roles, abre la demo, y con `gh` (inicio de sesión por código en
el navegador) guarda `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` y `AZURE_SUBSCRIPTION_ID` como variables del repo y crea
el entorno `azure-demo`. Ninguno de los tres valores es un secreto.

## Probar el webhook sin esperar a GHAS

```bash
SECRET=$(cat deploy/.webhook-secret); BODY=$(cat samples/webhook-code-scanning.json)
SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | cut -d' ' -f2)"
curl -s https://<fqdn>/api/webhook/github -H "X-GitHub-Event: code_scanning_alert" \
  -H "X-GitHub-Delivery: $(uuidgen)" -H "X-Hub-Signature-256: $SIG" -H "Content-Type: application/json" -d "$BODY"
```

Desde una IP autorizada. En la demo, el botón **Alertas recibidas por webhook** recalcula el backlog con
todo lo recibido; `/api/webhook/feed` lista lo último y dónde está la auditoría.

## Brechas conocidas frente al LLD (para la siguiente fase)

- Sin APIM, Service Bus ni Private Endpoints; Storage, Key Vault y ACR con acceso público (autenticado con Entra ID).
- La lista de entregas vistas y el feed viven en memoria (se pierden al reiniciar); la auditoría sí persiste.
- Sin Sentinel ni Firewall de egreso.
- Work item de ADO solo como vista previa; LLM apagado hasta tener aprobación de Riesgos.
