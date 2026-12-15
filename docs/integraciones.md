# MDASH y Microsoft Perception en el agente

En la demo ambas integraciones están **simuladas** con datos ficticios en `data/integraciones/`. Usan el mismo
contrato que tendría la integración real, para que reemplazarlas no toque el motor.

## Qué aporta cada una

| Fuente | Rol | Contrato en el MVP | Efecto en la decisión |
|---|---|---|---|
| GHAS | Encuentra | SARIF, Dependabot, secret scanning, webhook | Entrada principal |
| MDASH | Prueba explotabilidad | SARIF con propiedad `mdash` (`veredicto`, `etapa`, `ruta`, `evidencia`) | Deduplica con GHAS; "confirmado" se cita en el expediente y en el debate; "no alcanzable" marca revisión de AppSec **sin bajar la prioridad**; los hallazgos propios entran como cualquier alerta |
| Perception | Observa exposición en runtime | Señales por repo (`expuesto_internet`, `datos_sensibles`, `ruta_ataque`) | Si contradice el AS-IS, gana el peor caso para la exposición y se marca drift; datos sensibles nuevos solo se marcan (el tier lo decide el gobierno) |

Ninguna fuente cambia `policies.yaml` ni da crédito por controles: eso sigue saliendo del KB con evidencia.

## Escenarios del simulador

- `mdash_scan`: MDASH escanea pagos-api, onboarding-api y reportes-batch. MD-202 (CWE-362) y MD-203 (CWE-284)
  son nuevos y P1; MD-204 se deduplica con CQ-107 como "no alcanzable".
- `perception_drift`: reportes-batch aparece expuesto por una regla nueva del Application Gateway y con datos
  personales. DB-302 pasa de P4 a P3 y coincide con el analista del modo sombra.

## Camino a la integración real (a validar con Microsoft y con Riesgos)

- **MDASH**: hasta donde se ha publicado, está en preview dentro del portal de Microsoft Defender / Security
  Exposure Management, requiere licenciamiento de Defender elegible y entrega SARIF. El agente consumiría ese SARIF
  igual que hoy consume `mdash-scan.sarif`. Antes de enviarle código del banco: residencia de datos, términos de la
  preview y aprobación de Riesgos (SBS 504-2021).
- **Perception**: disponible de forma general dentro de Microsoft Defender, con cobro por consumo. Falta confirmar
  si expone las señales de exposición por API para un consumidor externo; si no, la alternativa es Defender for Cloud
  (contexto de producción) con el mismo contrato de señales.
- En ambos casos, identidad por Managed Identity y solo lectura, como el resto del agente.
