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

Creado el 2026-12-15: conector `gh-ghas-triage-lab` (East US) en `rg-appsec-ghas-triage-mvp`, así que se borra con
el teardown. Funcionó con la cuenta personal `0xAF00` aunque la guía habla de organizaciones. La app de GitHub de
DevOps security quedó autorizada e instalada por el usuario; descubrimiento limitado a las organizaciones existentes.
La capacidad "Defender CSPM" (escaneo sin agente, "gratis durante la preview") quedó **apagada**: al salir de la
preview cobraría por recurso. Las recomendaciones de DevOps tardan horas en aparecer; el agente las toma solas en
el siguiente refresco (id de recurso `.../repos/ghas-triage-lab`).

## Resultado de la primera corrida real (2026-12-15)

- 56 alertas reales (CodeQL 4, Bandit 3, Dependabot 7, Checkov 42) → 54 hallazgos: Bandit se deduplicó con
  CodeQL en la inyección SQL y en la de comandos.
- Azure: el agente se ve a sí mismo (`ca-ghastri-agent`) con ingress externo abierto a internet. El lab no tiene
  recurso en Azure, así que sus hallazgos se quedan con el AS-IS y la vista lo dice.
- Brecha de gobierno: las 42 alertas de IaC quedan en P2 porque la política no distingue IaC que no está
  desplegado. Propuesta para decidir (cambia `policies.yaml`, no se aplica sin aprobación): bajar un nivel a IaC
  cuando Azure confirma que no hay recurso desplegado para ese repo, y agrupar por archivo + CWE.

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


## Capa de IA (no determinista) — activa desde 2026-12-15

- **Modelo:** `gpt-5.4-mini` versión 2026-03-17, deployment `triage-gpt-5-4-mini`, SKU Data Zone Standard (EE. UU.),
  50K TPM.
- **Dónde (desde 2026-12-16):** recurso `triage-paygo-ai-0x` (AIServices, East US 2), grupo `rg-appsec-ai-paygo`, en la
  suscripción de **pago por uso** 5c2c7850-…. Motivo: ambas suscripciones están en el nivel de cuota **Free Tier**
  (consultado con `GET /subscriptions/{id}/providers/Microsoft.CognitiveServices/quotaTiers`), y en ese nivel Microsoft
  rechaza en automático todo pedido de aumento (6 pedidos rechazados el 16/12 con el texto genérico de "región sin
  capacidad"). La subida de nivel es automática según uso e historial de pagos; la suscripción patrocinada 303b5f3b-…
  no construye ese historial. El recurso anterior (`mdash-sandbox-resource`) queda como respaldo: para volver, vaciar
  `OPENAI_ENDPOINT` en `.github/workflows/deploy.yml`.
- **MDASH sigue bloqueado:** exige gpt-5.4, gpt-5.3-codex y gpt-5.4-mini con **mínimo 1.000.000 TPM cada uno** (cualquier
  tipo salvo Batch/Developer) y aprobación del preview ampliado. Vía realista: el contacto de cuenta de Microsoft.
- **Acceso:** solo la Managed Identity del agente, con el rol Cognitive Services OpenAI User sobre ese recurso. Como el
  recurso está en otra suscripción, el rol se asignó con la cuenta Owner de esa suscripción (no lo hace el pipeline,
  que solo ve la suscripción del agente). Las claves locales del recurso están deshabilitadas (`disableLocalAuth=true`).
- **Qué hace:** redacta el sustento de P1 y P2 y propone hasta 3 hipótesis para el purple team, con hechos del motor
  (sin código del repo). Si el texto menciona otra prioridad, se descarta. Cada redacción queda en la auditoría
  (hash de entrada y de salida).
- **Gasto:** caché por hallazgo y estado, tope diario de 300 llamadas y presupuesto de la suscripción de US$ 100/mes
  con avisos por correo al 50 % y 80 % del gasto real y al 100 % del gasto proyectado. El presupuesto avisa; no corta.


## Microsoft Perception — activo desde 2026-12-16

- **Facturación:** Perception exige una cuenta de facturación que admita pago por uso y que el usuario sea **Propietario**
  de la suscripción. Se creó la suscripción de pago por uso `5c2c7850-d415-4d0f-b361-305b8cd6f7d6` (dueño: Admin) con
  presupuesto de US$ 100/mes y avisos al 50 %, 80 % y 100 %. Configuración "perceptionpayasyougo", East US, grupo `azure-signup-rg`.
- **Agentes:** solo Triage y Threat Intelligence (los demás quedaron sin configurar para no generar costos).
  RBAC unificado activo en Endpoint, Defender for Cloud, Exposure Management y Email & collaboration.
- **Alerta de prueba:** se desactivó la regla integrada "Auto-Resolve - Email reported by user as malware or phish"
  (el agente de Triage no recibe alertas autorresueltas). La alerta sale de un correo externo reportado como phishing.
- **Integración:** la API de Perception en Graph (beta) solo admite permisos delegados (`Perception.Read.All`,
  `Perception.Manage.All`); app-only no está soportado. Por eso `/perception` inicia sesión con el analista (MSAL, PKCE,
  sin secreto) y su navegador llama a Graph; el agente audita el resultado sin recibir el token. Límite del MVP: el
  backend no verifica lo que reporta el navegador (en producción: On-Behalf-Of desde el backend).
- **Costos de referencia (estimador del portal):** alerta triada US$ 0,33–0,44; investigación US$ 2,69–18,82; reporte de
  inteligencia US$ 3,89–6,80; reportes de postura, detección o reconocimiento desde US$ 55.
