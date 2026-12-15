# Decisión de gobierno: REGLA-IAC-SIN-DESPLIEGUE (política pol-2026.12-v2)

- **Fecha:** 2026-12-15
- **Aprobada por:** Jordan Rivero (Arquitectura de Seguridad de Software), con la condición de que haya sustento.
- **Archivo:** `data/kb/policies.yaml` → `reglas_rebaja`.

## Problema observado

Primera corrida real con el laboratorio: 56 alertas de GHAS, 42 de ellas de Checkov. Las 42 quedaron en P2.
El agente marcó como urgentes 52 hallazgos, contra 6 si se usara solo la severidad de GHAS.

La causa: una alerta de IaC hereda la exposición del perfil de la app (APP-LAB: internet, tier 1).
Esa exposición describe la aplicación en producción, no una plantilla de Terraform o Kubernetes que no está desplegada.

## Sustento

1. **Evidencia real de que no hay runtime.** Azure Resource Graph, consultado con la Managed Identity en modo solo
   lectura, no encuentra ningún recurso con tag `repo=ghas-triage-lab`. Los archivos `infra/main.tf`,
   `k8s/deploy.yaml` y `Dockerfile` del laboratorio no se despliegan por diseño.
2. **Contraste independiente con SSVC de CISA.** En 42 de esos P2, SSVC decide Track o Track\*: la política era
   más urgente que el marco de CISA. SSVC no decide la prioridad; sirve como contraste.
3. **Mismo límite que el crédito por controles.** La rebaja es de 1 nivel y comparte el tope de
   `credito.tope_total_niveles`. Un hallazgo nunca baja más de 1 nivel, sumando controles y reglas.

## Condiciones: todas deben cumplirse o no hay rebaja

| Condición | Fuente | Si falta |
|---|---|---|
| Hay una lectura real de Azure de menos de 24 h | `azure_runtime` (estado `ok`) | Sin rebaja: "falta lectura real de Azure vigente" |
| Ningún recurso tiene el tag `repo=<repo>` | Resource Graph | Sin rebaja: Azure ve el runtime |
| El repo no figura en `runtime.en_produccion` | KB | Sin rebaja |
| Perception **real** no ve el repo expuesto | Perception | Sin rebaja. Una señal simulada no cuenta como evidencia, ni a favor ni en contra |
| La severidad no es `critical` | GHAS | Sin rebaja |

Los pisos (KEV con internet, secreto válido) no se tocan. El código y las dependencias no se ven afectados.

## Cuándo se revierte sola

Si el repo se despliega y aparece un recurso con su tag, la regla deja de aplicar en la siguiente lectura
(cada 10 minutos). El hallazgo vuelve a su prioridad sin rebaja. Si la lectura de Azure falla o vence, tampoco
hay rebaja: ante la duda se mantiene la prioridad.

## Trazabilidad

Cada hallazgo guarda `regla_rebaja` y `regla_rebaja_detalle`, y el sustento aparece en la vista técnica y en la
auditoría. Las pruebas están en `tests/test_regla_iac.py` y cubren: con sustento baja; sin Azure, con runtime,
con severidad crítica o con Perception real que ve exposición no baja; el código no cambia.

## Cambio menor asociado (2026-12-15): mapeo de IaC para Trivy

En `data/kb/reglas_externas.yaml`, la palabra clave `privileged` pasa a ser `privilege`. Así cubre también
"privileges" (es el texto de Trivy, p. ej. KSV001 "Process can elevate its own privileges") y el hallazgo mapea a
CWE-250 en lugar del genérico CWE-16. No cambia la prioridad de ninguna alerta existente.

## Corrección (2026-12-15): recomendaciones de Defender DevOps no son runtime

Cuando el conector de GitHub de Defender for Cloud empezó a entregar recomendaciones del repo de laboratorio
(51, p. ej. "Update PyYAML", "Access to host network"), el agente las tomó como "runtime observado" y la regla
dejó de aplicar. Esas recomendaciones describen el código del repo, no recursos desplegados. Ahora "runtime
observado" exige al menos un recurso de Azure con el tag del repo; las recomendaciones de DevOps se muestran
como contexto y no cambian la prioridad. Prueba: `test_recomendaciones_devops_no_cuentan_como_runtime`.
