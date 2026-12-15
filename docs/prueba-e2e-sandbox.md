# Prueba end-to-end en sandbox

Objetivo: demostrar el circuito real **GitHub (CodeQL + Dependabot) → webhook firmado → agente en Azure →
prioridad con sustento → auditoría**, sin código ni datos del banco.

- Suscripción: la personal o una de sandbox. **No usar el tenant del banco.**
- Código: `lab/ghas-triage-lab/`, vulnerable a propósito (4 CWE + dependencias viejas). No se despliega en ningún lado.
- En el KB, el repo `ghas-triage-lab` pertenece a `APP-LAB` (tier 1, internet por Cloudflare → NGINXaaS → APIM → AKS).

## Resultado esperado

| Alerta real | CWE | Severidad GHAS | Agente | Por qué |
|---|---|---|---|---|
| `py/sql-injection` | CWE-89 | high (P2) | **P2** | P1 por contexto, baja un nivel por CB-WAF-SQLI-01 en bloqueo y probado en su ruta |
| `py/command-line-injection` | CWE-78 | critical (P1) | **P1** | Ningún control lo mitiga |
| `py/full-ssrf` | CWE-918 | critical (P1) | **P1** | Ningún control lo mitiga |
| `py/path-injection` | CWE-22 | high (P2) | **P1** | Sube: app tier 1 expuesta a internet, sin control |
| Dependabot (PyYAML, Flask, requests) | CWE-1395 | según aviso | critical/high → **P1**, moderate → **P2** | Componentes vulnerables en app tier 1 |

Cada decisión debe aparecer en `/api/webhook/feed` con `auditoria_hash` y su registro en el append blob WORM.

## Pasos

1. **Código en `main`.** Hacer merge del PR de `feat/e2e-sandbox` (incluye MDASH y Perception).
2. **Desplegar** en la suscripción de sandbox, como en `docs/mvp-azure.md`:
   `SUBSCRIPTION=<id> LOCATION=eastus2 ./deploy/deploy.sh` (sin IP: el webhook de GitHub tiene que poder entrar;
   la protección es la firma HMAC) o el workflow `deploy.yml`.
3. **Probar el agente desplegado sin GitHub** (eventos firmados sintéticos):
   ```bash
   python tools/e2e_verify.py https://<fqdn> --simular --minimo 5
   ```
   Si se desplegó por Actions, el secreto está en Key Vault (`github-webhook-secret`):
   `export GITHUB_WEBHOOK_SECRET=$(az keyvault secret show --vault-name <kv> -n github-webhook-secret --query value -o tsv)`
   (requiere un rol de lectura de secretos sobre ese Key Vault para tu usuario).
   Luego vaciar el feed efímero para que solo queden las alertas reales:
   `az containerapp revision restart -g rg-appsec-ghas-triage-mvp -n <app> --revision $(az containerapp revision list -g rg-appsec-ghas-triage-mvp -n <app> --query "[0].name" -o tsv)`
4. **Crear el repo de laboratorio** `0xAF00/ghas-triage-lab`, **público** (code scanning sin costo), y subir
   el contenido de `lab/ghas-triage-lab/`:
   ```bash
   cp -r lab/ghas-triage-lab /tmp/ghas-triage-lab && cd /tmp/ghas-triage-lab
   git init -b main && git add -A && git commit -m "Laboratorio vulnerable a propósito"
   git remote add origin https://github.com/0xAF00/ghas-triage-lab.git
   ```
   No hacer push todavía.
5. **Configurar el repo de laboratorio** (Settings):
   - *Code security*: activar Dependency graph y **Dependabot alerts**.
   - *Webhooks → Add webhook*: Payload URL `https://<fqdn>/api/webhook/github`, content type `application/json`,
     secret = el HMAC del paso 3, eventos **Code scanning alerts**, **Dependabot alerts** y **Secret scanning alerts**.
     El *ping* debe responder 200.
6. **Disparar la prueba real:** `git push -u origin main`. El workflow CodeQL tarda unos minutos; Dependabot
   puede tardar más.
7. **Verificar:**
   ```bash
   python tools/e2e_verify.py https://<fqdn> --esperar 900 --minimo 4
   ```
   Debe terminar en `TODO OK`. En la página, *Alertas recibidas por webhook* muestra las mismas decisiones.
   En GitHub, *Settings → Webhooks → Recent deliveries* muestra cada entrega con su respuesta 202.
8. **Evidencia para la reunión:** salida del verificador, captura de *Recent deliveries*, `/api/webhook/feed`
   y el blob de auditoría con su cadena de hashes.
9. **Limpieza:** `./deploy/teardown.sh`, archivar o borrar `ghas-triage-lab`.

## Si algo falla

| Síntoma | Causa probable |
|---|---|
| Ping 401 | El secreto del webhook no coincide con `github-webhook-secret` |
| Ping 503 | La app no tiene `GITHUB_WEBHOOK_SECRET` (falla cerrado) |
| Entregas con timeout | Réplicas en 0: el primer webhook despierta la app; usar `MIN_REPLICAS=1` |
| Ingreso bloqueado | Restricción por IP activa sin los rangos de webhooks de GitHub |
| Alerta en `Sin onboarding` | El repo no se llama `ghas-triage-lab` (el KB lo asocia por nombre) |
| Sin alertas de Dependabot | Dependabot alerts no activado, o aún no corrió |
