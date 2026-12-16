# Decisión: política pol-2026.12-v3 — planificador, carril PR y fuente principal

- **Fecha:** 2026-12-16
- **Aprobó:** J. Rivero (Arquitectura de Seguridad de Software)
- **Versión anterior:** pol-2026.12-v2 (REGLA-IAC-SIN-DESPLIEGUE)

## Caso que la motivó

PR #1 del repo de laboratorio (`0xAF00/ghas-triage-lab`): inyección SQL entre archivos
(`app/movimientos.py` → `app/repositorio.py`, CWE-89, con `ORDER BY` armado con texto del usuario).

| | Antes (v2) | Después (v3) |
|---|---|---|
| Hallazgo | `GH-CS-…-96` (Bandit, por orden alfabético) | `GH-CS-…-98` (CodeQL, flujo de datos) |
| Prioridad | P2: el WAF anti-SQLi bajó un nivel | **P1**: el crédito queda en espera de validación específica |
| Plazo | SLA de 30 días en el backlog | **Gate de PR**: corregir antes del merge, sin SLA ni ticket |
| Feed | La fila de Bandit seguía en P3 | Todas las alertas del hallazgo muestran la prioridad vigente |

## Cambios

1. **Planificador** (`policies.yaml: planificador`). El crédito de un control que bajaría a un candidato **P1**
   exige una validación **específica del hallazgo** registrada en `data/kb/validaciones.yaml` (prueba purple sobre
   el endpoint o MDASH real, vigente). Sin ella la prioridad no baja y se pide la validación al especialista del
   tipo de hallazgo (`code: purple o MDASH`, `iac: purple`, `dependency: MDASH`). Si la prueba muestra que el
   control **no** frena el hallazgo, el crédito se rechaza. Una señal simulada nunca valida.
2. **Carril PR** (`policies.yaml: carril_pr`). Una alerta cuya instancia más reciente está en `refs/pull/N/…` o en
   una rama que no es la principal va al carril PR: sin SLA ni backlog; debe bloquear el merge desde P2. Cuando
   GitHub informa que apareció en la rama principal (`appeared_in_branch`), pasa a producción con SLA.
3. **Fuente principal**: el id, el título y la regla del hallazgo salen de la alerta de GHAS con más evidencia
   (CodeQL > Secret scanning > Dependabot > Trivy > Checkov > Bandit). MDASH no es principal: su veredicto se
   adjunta como validación.

## Sustento

- El crédito de v2 aceptaba evidencia de la **familia** de ataque (purple-sqli-payloads-v3 probó inyección en un
  `WHERE`). Una variante distinta (`ORDER BY`) puede no estar cubierta por las firmas del WAF: bajar un P1 con
  evidencia que no cubre la variante es el error caro (falso negativo en tier 1 expuesto a internet).
- Pedir la validación solo cuando puede cambiar la decisión controla el costo de los especialistas (MDASH,
  Perception, horas del purple team): no se piden para P3/P4 ni cuando ya hay un piso.
- Un hallazgo en un PR no es deuda en producción: medirlo con SLA infla el backlog y distrae al crew. El lugar
  correcto para corregirlo es el PR.

## Efecto en la línea base de ejemplo (Contoso, ficticia)

- CQ-102 conserva el crédito (se registró una validación purple ficticia de su variante).
- CX-502 y CX-506 (paquete de casos) quedan en P1 con validación pendiente.
- KPIs de la línea base sin cambio (6 suben, 3 bajan); las pruebas se ajustaron y suman 63.

## Condiciones y reversa

- Para revertir: quitar `planificador` y `carril_pr` de `policies.yaml` y volver a la versión v2.
- Si el volumen de validaciones pendientes satura al purple team, ajustar `validar_credito_desde` o priorizar
  las validaciones por tier; no se baja la exigencia para P1 en tier 1.
