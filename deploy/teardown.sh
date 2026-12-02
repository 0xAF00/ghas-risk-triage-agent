#!/usr/bin/env bash
# Elimina todo lo creado por deploy.sh (grupo de recursos completo).
set -euo pipefail
RG="${RG:-rg-appsec-ghas-triage-mvp}"
az group delete -n "$RG" --yes --no-wait
echo "Eliminación de $RG iniciada."
