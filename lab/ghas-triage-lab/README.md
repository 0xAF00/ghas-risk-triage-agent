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
