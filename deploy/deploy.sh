#!/usr/bin/env bash
# Despliega el MVP en Azure Container Apps (crea RG, ACR, entorno y app con build remoto en ACR).
# Uso: ./deploy/deploy.sh [mi-ip-publica]     (con IP: solo esa IP puede abrir la demo)
set -euo pipefail
RG="${RG:-rg-appsec-ghas-triage-mvp}"
LOCATION="${LOCATION:-eastus2}"
APP="${APP:-ghas-triage-mvp}"
ENV_NAME="${ENV_NAME:-cae-appsec-mvp}"
MY_IP="${1:-}"

cd "$(dirname "$0")/.."
az account show --query "{suscripcion:name, id:id, tenant:tenantId}" -o table
az extension add --name containerapp --upgrade --only-show-errors
az provider register --namespace Microsoft.App --wait
az provider register --namespace Microsoft.OperationalInsights --wait

az group create -n "$RG" -l "$LOCATION" --tags proyecto=ghas-triage-mvp datos=ficticios >/dev/null
az containerapp up \
  --name "$APP" --resource-group "$RG" --location "$LOCATION" --environment "$ENV_NAME" \
  --source . --ingress external --target-port 8000

az containerapp update -n "$APP" -g "$RG" --min-replicas 1 --max-replicas 1 >/dev/null

if [[ -n "$MY_IP" ]]; then
  az containerapp ingress access-restriction set -n "$APP" -g "$RG" \
    --rule-name solo-mi-ip --ip-address "${MY_IP}/32" --action Allow >/dev/null
  echo "Ingreso restringido a ${MY_IP}/32"
fi

FQDN=$(az containerapp show -n "$APP" -g "$RG" --query properties.configuration.ingress.fqdn -o tsv)
echo "Demo: https://${FQDN}"
echo "Salud: https://${FQDN}/healthz"
