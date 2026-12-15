# Herramientas reales en el sandbox

Qué corre de verdad, qué sigue simulado y qué falta para encender MDASH y Perception reales.
Todo en el sandbox personal (tenant "Directorio predeterminado", grupo `rg-appsec-ghas-triage-mvp`).
**Nunca en el tenant del banco.**

## Estado

| Pieza | Estado | Cómo llega al agente |
|---|---|---|
| CodeQL (security-extended) | Real | webhook `code_scanning_alert` |
| Bandit | Real | SARIF → code scanning (categoría `bandit`) → webhook |
| Checkov (Terraform, Dockerfile, Kubernetes) | Real | SARIF → code scanning (categoría `checkov`) → webhook |
| Dependabot | Real | webhook `dependabot_alert` |
| Secret scanning + push protection | Real (repo público) | webhook `secret_scanning_alert` |
| Exposición en Azure (Resource Graph) | Real | Managed Identity, solo lectura, cada 10 min |
| Defender for Cloud (CSPM gratuito + conector GitHub) | Real | recomendaciones vía Resource Graph |
| MDASH | Simulado; workflow real listo y apagado | SARIF → code scanning (categoría `mdash`) |
| Perception | Simulado | señales por repo (`data/integraciones/perception.json`) |

## Cómo decide el agente con las fuentes nuevas

- **Bandit** trae el CWE en su SARIF. Si coincide archivo, línea (±5) y CWE con CodeQL, se deduplica.
- **IaC (Checkov)** no trae CWE ni severidad. El CWE sale de `data/kb/reglas_externas.yaml` (gobierno) y la
  severidad entra como `medium`, porque el nivel SARIF `error` no es riesgo. Mapea a TM-LAB-05.
- **Exposición en Azure**: el recurso se asocia al repo con el tag `repo=<nombre>`. Si Azure ve expuesto lo que el
  AS-IS dice interno, gana el peor caso y se marca drift. Sin recurso, se mantiene el AS-IS y se dice.
  Las recomendaciones de Defender son contexto: no dan ni quitan crédito.

## Permisos de la identidad de la app (`id-ghastri-app`)

Reader y Security Reader **solo sobre el grupo de recursos**. En este sandbox se asignaron a mano una vez, porque la
condición ABAC del desplegador solo permitía AcrPull, Key Vault Secrets User y Storage Blob Data Contributor.
`deploy/bootstrap-oidc.sh` ya incluye los dos roles nuevos: en un entorno nuevo, desplegar con `grantRuntimeRead=true`.

## Conector de GitHub en Defender for Cloud

Defender for Cloud → Configuración del entorno → Agregar entorno → GitHub. Recurso del conector en
`rg-appsec-ghas-triage-mvp` (se borra con el teardown). La GitHub App "Microsoft Security DevOps" se instala
**solo en `ghas-triage-lab`**. Solo el plan gratuito (CSPM básico); Defender CSPM (attack paths, código a runtime)
tiene trial de 30 días y después cobra por recurso: no se activa sin pedirlo.

## Para encender MDASH y Perception reales

1. Tenant nuevo con Microsoft Defender XDR: trial de Microsoft 365 E5 (o Defender for Office 365 P2). Una cuenta
   hotmail no entra al portal de Defender.
2. Aceptar los términos de la preview de MDASH en el portal de Defender (Exposure Management → Agentic code
   security) y conectar Microsoft Foundry con GPT-5.4 y GPT-5.4-Mini (cobro por token).
3. Registrar una app para el Defender CLI y guardar en `ghas-triage-lab` los secretos `DEFENDER_ASPM_TENANT_ID`,
   `DEFENDER_ASPM_CLIENT_ID` y `DEFENDER_ASPM_CLIENT_SECRET`; luego la variable `MDASH_ENABLED=true`.
4. Ejecutar el workflow `MDASH (Defender CLI)`. El SARIF sube a code scanning y el agente lo recibe por el webhook.
   Falta validar con un SARIF real qué propiedades trae MDASH para llenar `veredicto` y `etapa`.
5. Perception: en ese mismo tenant, se cobra en SCU. Falta confirmar si expone las señales de exposición por API
   (se anunció soporte de API y MCP). Mientras tanto, la exposición real sale de Azure Resource Graph.

Fuentes: Microsoft Learn, "Codename MDASH" (overview, FAQ, Defender CLI, CI/CD) y el blog de Perception en Ignite 2026.
