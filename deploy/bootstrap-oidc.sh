#!/usr/bin/env bash
# Arranque único para desplegar desde GitHub Actions sin secretos (C10 del LLD). Pensado para Azure Cloud Shell
# (bash), incluso desde el móvil. Requiere que el MVP ya esté desplegado una vez (grupo y app existentes).
#
#   curl -fsSL https://raw.githubusercontent.com/0xAF00/ghas-risk-triage-agent/main/deploy/bootstrap-oidc.sh -o b.sh && bash b.sh
#
# Hace:
#   1. Crea la identidad id-ghastri-deployer (UAMI) en el grupo del MVP.
#   2. Le agrega una credencial federada que solo confía en el entorno "azure-demo" de este repo.
#   3. Le da Contributor sobre el grupo y "Role Based Access Control Administrator" sobre el grupo, con condición ABAC:
#      solo puede asignar/quitar AcrPull, Key Vault Secrets User, Storage Blob Data Contributor, Reader y
#      Security Reader (lectura de exposición en Azure, solo en el grupo) y Cognitive Services OpenAI User
#      (solo inferencia en el Foundry del grupo), y solo a la
#      identidad de la app. Nada a nivel de suscripción.
#   4. (OPEN_NOW=1, por defecto) quita las restricciones de IP de la demo para probarla desde el móvil.
#   5. Con gh: guarda AZURE_CLIENT_ID/TENANT_ID/SUBSCRIPTION_ID como variables (no secretos) y crea el entorno
#      azure-demo, que pide tu aprobación y solo acepta la rama main.
set -euo pipefail
REPO="${REPO:-0xAF00/ghas-risk-triage-agent}"
RG="${RG:-rg-appsec-ghas-triage-mvp}"
APP="${APP:-ca-ghastri-agent}"
APP_IDENTITY="${APP_IDENTITY:-id-ghastri-app}"
DEPLOYER="${DEPLOYER:-id-ghastri-deployer}"
ENVIRONMENT="${ENVIRONMENT:-azure-demo}"
OPEN_NOW="${OPEN_NOW:-1}"

SUB=$(az account show --query id -o tsv)
TENANT=$(az account show --query tenantId -o tsv)
az account show --query "{suscripcion:name, id:id}" -o table
LOCATION=$(az group show -n "$RG" --query location -o tsv)
SCOPE="/subscriptions/$SUB/resourceGroups/$RG"

echo "1/5 Identidad de despliegue $DEPLOYER"
az identity create -g "$RG" -n "$DEPLOYER" -l "$LOCATION" --tags proyecto=ghas-triage-mvp -o none
CLIENT_ID=$(az identity show -g "$RG" -n "$DEPLOYER" --query clientId -o tsv)
DEPLOYER_PID=$(az identity show -g "$RG" -n "$DEPLOYER" --query principalId -o tsv)
APP_PID=$(az identity show -g "$RG" -n "$APP_IDENTITY" --query principalId -o tsv)

echo "2/5 Credencial federada (repo:$REPO:environment:$ENVIRONMENT)"
az identity federated-credential create -g "$RG" --identity-name "$DEPLOYER" -n github-azure-demo \
  --issuer https://token.actions.githubusercontent.com \
  --subject "repo:$REPO:environment:$ENVIRONMENT" \
  --audiences api://AzureADTokenExchange -o none 2>/dev/null \
  || echo "   (ya existía)"
# GitHub puede emitir el subject con IDs inmutables (repo:OWNER@OWNER_ID/REPO@REPO_ID:environment:ENV).
# Si el login falla con AADSTS700213, el log de azure/login muestra el subject exacto: pásalo como OIDC_SUBJECT_IDS.
if [[ -n "${OIDC_SUBJECT_IDS:-}" ]]; then
  az identity federated-credential create -g "$RG" --identity-name "$DEPLOYER" -n github-azure-demo-ids \
    --issuer https://token.actions.githubusercontent.com --subject "$OIDC_SUBJECT_IDS" \
    --audiences api://AzureADTokenExchange -o none 2>/dev/null || echo "   (ya existía la credencial con IDs)"
fi

echo "3/5 Roles mínimos sobre $RG"
sleep 20  # propagación del service principal recién creado
az role assignment create --assignee-object-id "$DEPLOYER_PID" --assignee-principal-type ServicePrincipal \
  --role Contributor --scope "$SCOPE" -o none
# AcrPull, Key Vault Secrets User, Storage Blob Data Contributor, Reader y Security Reader (lectura de runtime en Azure)
ROLES="7f951dda-4ed3-4680-a7ca-43fe172d538d, 4633458b-17de-408a-b874-0445c86b69e6, ba92f5b4-2d11-453d-a403-e96b0029c9fe, acdd72a7-3385-48ef-bd42-f606fba81ae7, 39bc4728-0917-49c7-9d2c-d95423bc2eb4, 5e0bd9bd-7b93-4f28-af87-19fc36ad61bd"
CONDITION="((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {$ROLES} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {$APP_PID})) AND ((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {$ROLES}))"
az role assignment create --assignee-object-id "$DEPLOYER_PID" --assignee-principal-type ServicePrincipal \
  --role "Role Based Access Control Administrator" --scope "$SCOPE" \
  --condition "$CONDITION" --condition-version 2.0 -o none

if [[ "$OPEN_NOW" == "1" ]]; then
  echo "4/5 Abriendo la demo a internet (datos ficticios; el webhook sigue exigiendo HMAC)"
  for rule in $(az containerapp ingress access-restriction list -g "$RG" -n "$APP" --query "[].name" -o tsv); do
    az containerapp ingress access-restriction remove -g "$RG" -n "$APP" --rule-name "$rule" -o none
  done
  FQDN=$(az containerapp show -g "$RG" -n "$APP" --query properties.configuration.ingress.fqdn -o tsv)
  echo "   Demo abierta: https://$FQDN"
else
  echo "4/5 (sin cambios en el acceso de la demo)"
fi

echo "5/5 Variables y entorno en GitHub ($REPO)"
gh auth status >/dev/null 2>&1 || gh auth login -h github.com -p https -w -s repo
gh variable set AZURE_CLIENT_ID -R "$REPO" -b "$CLIENT_ID"
gh variable set AZURE_TENANT_ID -R "$REPO" -b "$TENANT"
gh variable set AZURE_SUBSCRIPTION_ID -R "$REPO" -b "$SUB"
ME=$(gh api user --jq .id)
gh api -X PUT "repos/$REPO/environments/$ENVIRONMENT" --input - >/dev/null <<EOF
{"reviewers":[{"type":"User","id":$ME}],
 "deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}
EOF
gh api -X POST "repos/$REPO/environments/$ENVIRONMENT/deployment-branch-policies" -f name=main -f type=branch >/dev/null 2>&1 || true

cat <<EOF

Listo. Desde ahora, cada merge a main que toque la app o la infraestructura despliega solo,
después de que apruebes el job en GitHub (Actions → deploy → Review deployments).
También puedes lanzarlo a mano: Actions → deploy → Run workflow.
EOF
