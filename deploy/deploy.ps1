# Despliega el MVP con Bicep (infra/main.bicep). Equivalente a deploy.sh.
# Uso: .\deploy\deploy.ps1 -MyIp 200.1.2.3 [-Subscription <id>] [-Location eastus2] [-Yes]
# -Yes omite la confirmación (solo después de haber confirmado la suscripción con el usuario).
param([string]$MyIp = "",
      [string]$Subscription = "",
      [string]$Rg = "rg-appsec-ghas-triage-mvp",
      [string]$Location = "eastus2",
      [string]$Prefix = "ghastri",
      [int]$MinReplicas = 1,
      [switch]$Yes)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if ($Subscription) { az account set --subscription $Subscription }
az account show --query "{suscripcion:name, id:id, tenant:tenantId, usuario:user.name}" -o table
if (-not $Yes -and (Read-Host "¿Desplegar en esta suscripción, grupo $Rg, región $Location? [s/N]") -ne "s") { throw "Cancelado." }
if (-not $MyIp) { Write-Warning "Sin IP, la demo queda abierta a internet (solo protegida por el webhook HMAC)." }

foreach ($ns in "Microsoft.App","Microsoft.ContainerRegistry","Microsoft.KeyVault","Microsoft.Storage",
                "Microsoft.OperationalInsights","Microsoft.ManagedIdentity","Microsoft.Insights") {
  az provider register --namespace $ns --wait --only-show-errors
}

$secretFile = "deploy/.webhook-secret"
if (-not (Test-Path $secretFile) -or -not (Get-Content $secretFile)) {
  $bytes = New-Object byte[] 32
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  ($bytes | ForEach-Object { $_.ToString("x2") }) -join "" | Set-Content -NoNewline $secretFile
}
$webhookSecret = (Get-Content $secretFile -Raw).Trim()

$hooks = ((Invoke-RestMethod https://api.github.com/meta).hooks | Where-Object { $_ -notmatch ":" })
$hooksJson = ConvertTo-Json @($hooks) -Compress
$paramsFile = New-TemporaryFile

az group create -n $Rg -l $Location --tags proyecto=ghas-triage-mvp datos=ficticios -o none

function Deploy([bool]$App, [string]$Image, [bool]$Worm) {
  # Parámetros por archivo temporal para no exponer el secreto ni romper el JSON en la línea de comandos.
  @{ '$schema' = "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#"
     contentVersion = "1.0.0.0"
     parameters = @{ location = @{ value = $Location }; prefix = @{ value = $Prefix }; myIp = @{ value = $MyIp }
                      githubHookCidrs = @{ value = @($hooks) }; minReplicas = @{ value = $MinReplicas }
                      deployApp = @{ value = $App }; configureWorm = @{ value = $Worm }; image = @{ value = $Image }
                      webhookSecret = @{ value = $webhookSecret } } } | ConvertTo-Json -Depth 5 | Set-Content $paramsFile
  az deployment group create -g $Rg -n "ghas-triage-$($App.ToString().ToLower())" -f infra/main.bicep -p "@$paramsFile" -o none
  if ($LASTEXITCODE) { throw "Falló el despliegue" }
}
function Out([string]$Name, [string]$Key) { az deployment group show -g $Rg -n $Name --query "properties.outputs.$Key.value" -o tsv }

try {
  Write-Host "1/3 Infraestructura base…"
  Deploy $false "ghas-triage:latest" $true
  $acr = Out "ghas-triage-false" "acrName"
  $tag = "ghas-triage:" + (git rev-parse --short HEAD)
  Write-Host "2/3 Construyendo $tag en $acr…"
  $env:PYTHONIOENCODING = "utf-8"  # evita UnicodeEncodeError (cp1252) de az al mostrar el log del build
  az acr build -r $acr -t $tag . --only-show-errors
  if ($LASTEXITCODE) { throw "Falló az acr build (si es TasksOperationsNotAllowed, ver docs/mvp-azure.md)" }
  Write-Host "3/3 Container App…"
  Deploy $true $tag $false
} finally { Remove-Item $paramsFile -ErrorAction SilentlyContinue }

$fqdn = Out "ghas-triage-true" "fqdn"
Write-Host ""
Write-Host "Demo:     https://$fqdn"
Write-Host "Salud:    https://$fqdn/healthz"
Write-Host "Webhook:  https://$fqdn/api/webhook/github  (secreto en $secretFile)"
Write-Host "Eventos:  Code scanning alerts, Dependabot alerts, Secret scanning alerts · Content type application/json"
