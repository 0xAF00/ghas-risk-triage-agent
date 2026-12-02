# Despliega el MVP en Azure Container Apps. Uso: .\deploy\deploy.ps1 [-MyIp 200.1.2.3]
param([string]$MyIp = "",
      [string]$Rg = "rg-appsec-ghas-triage-mvp",
      [string]$Location = "eastus2",
      [string]$App = "ghas-triage-mvp",
      [string]$EnvName = "cae-appsec-mvp")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
az account show --query "{suscripcion:name, id:id, tenant:tenantId}" -o table
az extension add --name containerapp --upgrade --only-show-errors
az provider register --namespace Microsoft.App --wait
az provider register --namespace Microsoft.OperationalInsights --wait
az group create -n $Rg -l $Location --tags proyecto=ghas-triage-mvp datos=ficticios | Out-Null
az containerapp up --name $App --resource-group $Rg --location $Location --environment $EnvName `
  --source . --ingress external --target-port 8000
az containerapp update -n $App -g $Rg --min-replicas 1 --max-replicas 1 | Out-Null
if ($MyIp) {
  az containerapp ingress access-restriction set -n $App -g $Rg --rule-name solo-mi-ip `
    --ip-address "$MyIp/32" --action Allow | Out-Null
  Write-Host "Ingreso restringido a $MyIp/32"
}
$fqdn = az containerapp show -n $App -g $Rg --query properties.configuration.ingress.fqdn -o tsv
Write-Host "Demo: https://$fqdn"
Write-Host "Salud: https://$fqdn/healthz"
