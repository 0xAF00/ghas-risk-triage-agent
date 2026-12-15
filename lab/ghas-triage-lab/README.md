# ghas-triage-lab — repo de laboratorio (vulnerable a propósito)

**No desplegar ni reutilizar este código.** Existe solo para generar alertas reales de GitHub Advanced Security
(CodeQL y Dependabot) y enviarlas por webhook al agente de priorización desplegado en un sandbox.
No contiene código ni datos del banco.

En el KB del agente, este repo pertenece a `APP-LAB` (tier 1, expuesta a internet por Cloudflare → NGINXaaS → APIM → AKS).

| Endpoint | CWE | Alerta esperada |
|---|---|---|
| `/clientes` | CWE-89 | `py/sql-injection` |
| `/diagnostico` | CWE-78 | `py/command-line-injection` |
| `/vista-previa` | CWE-918 | `py/full-ssrf` |
| `/descargas` | CWE-22 | `py/path-injection` |
| `requirements.txt` | — | Dependabot: Flask, requests y PyYAML |

## Buscadores y herramientas reales

| Herramienta | Qué analiza | Workflow |
|---|---|---|
| CodeQL (security-extended) | `app/` (Python) | `codeql.yml` |
| Bandit | `app/` (Python) | `sast-iac.yml` |
| Checkov | `infra/main.tf`, `Dockerfile`, `k8s/deploy.yaml` | `sast-iac.yml` |
| Dependabot | `requirements.txt` | configuración del repo |
| Secret scanning + push protection | todo el repo | configuración del repo |
| MDASH (Defender CLI) | todo el repo | `mdash.yml`, apagado hasta tener el tenant con Defender XDR |

`infra/`, `Dockerfile` y `k8s/` tienen malas configuraciones a propósito y **no se despliegan**.
