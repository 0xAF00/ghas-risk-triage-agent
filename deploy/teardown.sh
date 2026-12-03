#!/usr/bin/env bash
# Elimina todo lo creado por deploy.sh. Quita primero la política WORM (sin bloquear) de la auditoría
# y purga el Key Vault para poder volver a desplegar con los mismos nombres.
set -euo pipefail
RG="${RG:-rg-appsec-ghas-triage-mvp}"
[[ "${CONFIRM:-}" == "s" ]] && ok=s || read -r -p "Se borrará el grupo $RG y su bitácora de auditoría. ¿Continuar? [s/N] " ok
[[ "$ok" == "s" || "$ok" == "S" ]] || { echo "Cancelado."; exit 1; }

ST=$(az storage account list -g "$RG" --query "[0].name" -o tsv 2>/dev/null || true)
if [[ -n "$ST" ]]; then
  ETAG=$(az storage container immutability-policy show -g "$RG" --account-name "$ST" -c audit --query etag -o tsv 2>/dev/null || true)
  [[ -n "$ETAG" ]] && az storage container immutability-policy delete -g "$RG" --account-name "$ST" -c audit --if-match "$ETAG" -o none || true
fi
KV=$(az keyvault list -g "$RG" --query "[0].name" -o tsv 2>/dev/null || true)
az group delete -n "$RG" --yes
[[ -n "$KV" ]] && az keyvault purge -n "$KV" -o none || true
echo "Eliminado $RG${KV:+ y purgado $KV}."
