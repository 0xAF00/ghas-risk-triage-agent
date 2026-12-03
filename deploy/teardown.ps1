# Elimina todo lo creado por deploy.ps1. Equivalente a teardown.sh.
# Uso: .\deploy\teardown.ps1 [-Rg rg-appsec-ghas-triage-mvp] [-Yes]
param([string]$Rg = "rg-appsec-ghas-triage-mvp", [switch]$Yes)
if (-not $Yes -and (Read-Host "Se borrará el grupo $Rg y su bitácora de auditoría. ¿Continuar? [s/N]") -ne "s") { throw "Cancelado." }
$st = az storage account list -g $Rg --query "[0].name" -o tsv 2>$null
if ($st) {
  $etag = az storage container immutability-policy show -g $Rg --account-name $st -c audit --query etag -o tsv 2>$null
  if ($etag) { az storage container immutability-policy delete -g $Rg --account-name $st -c audit --if-match $etag -o none }
}
$kv = az keyvault list -g $Rg --query "[0].name" -o tsv 2>$null
az group delete -n $Rg --yes
if ($LASTEXITCODE) { throw "No se pudo borrar $Rg" }
if ($kv) { az keyvault purge -n $kv -o none }
Write-Host "Eliminado $Rg $(if ($kv) { "y purgado $kv" })"
