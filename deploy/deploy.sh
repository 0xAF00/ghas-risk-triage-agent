#!/usr/bin/env bash
# Despliega el MVP con Bicep (infra/main.bicep): Managed Identity, ACR sin admin, Key Vault,
# auditoría WORM y Container App con webhook de GHAS firmado.
#
# Uso: ./deploy/deploy.sh <mi-ip-publica>
# Variables opcionales: SUBSCRIPTION, RG, LOCATION, PREFIX, MIN_REPLICAS
set -euo pipefail
RG="${RG:-rg-appsec-ghas-triage-mvp}"
LOCATION="${LOCATION:-eastus2}"
PREFIX="${PREFIX:-ghastri}"
MIN_REPLICAS="${MIN_REPLICAS:-1}"
MY_IP="${1:-}"
SECRET_FILE="deploy/.webhook-secret"

cd "$(dirname "$0")/.."
[[ -n "${SUBSCRIPTION:-}" ]] && az account set --subscription "$SUBSCRIPTION"
az account show --query "{suscripcion:name, id:id, tenant:tenantId, usuario:user.name}" -o table
[[ "${CONFIRM:-}" == "s" ]] && ok=s || read -r -p "¿Desplegar en esta suscripción, grupo $RG, región $LOCATION? [s/N] " ok
[[ "$ok" == "s" || "$ok" == "S" ]] || { echo "Cancelado."; exit 1; }
[[ -z "$MY_IP" ]] && echo "AVISO: sin IP, la demo queda abierta a internet (solo protegida por el webhook HMAC)."

for ns in Microsoft.App Microsoft.ContainerRegistry Microsoft.KeyVault Microsoft.Storage \
          Microsoft.OperationalInsights Microsoft.ManagedIdentity Microsoft.Insights; do
  az provider register --namespace "$ns" --wait --only-show-errors
done

# Secreto HMAC del webhook: se genera una vez y se guarda local (gitignored, 600) para no rotarlo en cada despliegue.
if [[ ! -s "$SECRET_FILE" ]]; then
  (umask 077; python3 -c "import secrets;print(secrets.token_hex(32))" > "$SECRET_FILE")
fi
WEBHOOK_SECRET="$(cat "$SECRET_FILE")"

# Rangos IPv4 desde los que GitHub envía webhooks (para la restricción de ingreso).
HOOKS=$(curl -fsS https://api.github.com/meta | python3 -c \
  "import json,sys;print(json.dumps([c for c in json.load(sys.stdin)['hooks'] if ':' not in c]))")

az group create -n "$RG" -l "$LOCATION" --tags proyecto=ghas-triage-mvp datos=ficticios -o none

PARAMS="$(mktemp)"; trap 'rm -f "$PARAMS"' EXIT
deploy() {  # $1 = deployApp, $2 = image, $3 = configureWorm
  # Parámetros por archivo temporal (600) para no dejar el secreto en la línea de comandos.
  DEPLOY_APP="$1" IMAGE="$2" WORM="$3" HOOKS="$HOOKS" WEBHOOK_SECRET="$WEBHOOK_SECRET" LOCATION="$LOCATION" \
  PREFIX="$PREFIX" MY_IP="$MY_IP" MIN_REPLICAS="$MIN_REPLICAS" python3 - > "$PARAMS" <<'PY'
import json, os
e = os.environ
v = {"location": e["LOCATION"], "prefix": e["PREFIX"], "myIp": e["MY_IP"], "githubHookCidrs": json.loads(e["HOOKS"]),
     "minReplicas": int(e["MIN_REPLICAS"]), "deployApp": e["DEPLOY_APP"] == "true", "configureWorm": e["WORM"] == "true",
     "image": e["IMAGE"], "webhookSecret": e["WEBHOOK_SECRET"]}
print(json.dumps({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
                  "contentVersion": "1.0.0.0", "parameters": {k: {"value": x} for k, x in v.items()}}))
PY
  az deployment group create -g "$RG" -n "ghas-triage-$1" -f infra/main.bicep -p "@$PARAMS" -o none
}
out() { az deployment group show -g "$RG" -n "ghas-triage-$1" --query "properties.outputs.$2.value" -o tsv; }

echo "1/3 Infraestructura base (identidad, ACR, Key Vault, Storage WORM, Log Analytics, entorno)…"
deploy false "ghas-triage:latest" true
ACR=$(out false acrName)

TAG="ghas-triage:$(git rev-parse --short HEAD 2>/dev/null || date +%s)"
echo "2/3 Construyendo $TAG en $ACR (build remoto, sin Docker local)…"
az acr build -r "$ACR" -t "$TAG" . --only-show-errors

echo "3/3 Container App…"
deploy true "$TAG" false
FQDN=$(out true fqdn)

cat <<EOF

Demo:     https://${FQDN}
Salud:    https://${FQDN}/healthz
Webhook:  https://${FQDN}/api/webhook/github
Secreto:  guardado en $SECRET_FILE (y en Key Vault $(out true keyVaultName))

Configura el webhook en el repo u org de laboratorio (Settings → Webhooks → Add webhook):
  Payload URL  = https://${FQDN}/api/webhook/github
  Content type = application/json
  Secret       = contenido de $SECRET_FILE
  Eventos      = Code scanning alerts, Dependabot alerts, Secret scanning alerts
EOF
