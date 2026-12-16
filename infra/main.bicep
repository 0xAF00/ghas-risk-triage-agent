// MVP del agente de priorización contextual de GHAS en Azure (subconjunto del LLD físico).
// Sin claves: ACR sin usuario admin, Storage sin shared key, Log Analytics sin shared key,
// secretos en Key Vault leídos por la Managed Identity (UAMI) de la app.
//
// Se despliega en dos fases (ver deploy/deploy.sh): deployApp=false crea la base y el ACR;
// luego se construye la imagen en ACR; deployApp=true crea la Container App.

targetScope = 'resourceGroup'

@description('Región. eastus2 por costo y disponibilidad; brazilsouth o chilecentral por cercanía a Perú.')
param location string = resourceGroup().location

@description('Prefijo corto para nombres (3-8 letras minúsculas).')
@minLength(3)
@maxLength(8)
param prefix string = 'ghastri'

@description('Secreto HMAC compartido con el webhook de GitHub. Vacío = no tocar el secreto que ya está en Key Vault (lo usa el pipeline, que nunca lo conoce).')
@secure()
param webhookSecret string = ''

@description('IP pública (IPv4) autorizada a abrir la demo. Vacío = ingreso abierto a internet (solo con datos ficticios; el webhook sigue exigiendo HMAC).')
param myIp string = ''

@description('Rangos IPv4 de los webhooks de GitHub (hooks de https://api.github.com/meta).')
param githubHookCidrs array = []

@description('false: solo infraestructura base. true: también la Container App.')
param deployApp bool = false

@description('Imagen en el ACR, p. ej. ghas-triage:abc123.')
param image string = 'ghas-triage:latest'

@description('1 = sin arranque en frío para los webhooks (GitHub corta a los 10 s). 0 = más barato.')
@minValue(0)
@maxValue(1)
param minReplicas int = 1

@description('Días de retención WORM de la auditoría. La política queda SIN bloquear para poder borrar la demo; en producción se bloquea con la retención que pida la SBS.')
@minValue(1)
param auditRetentionDays int = 1

@description('Crear/actualizar la política WORM. El script la aplica solo en la primera fase para no reescribirla.')
param configureWorm bool = true

@description('true: el pipeline asigna a la app Reader y Security Reader sobre el grupo (requiere el bootstrap actualizado). false: se asignan a mano una vez (ver docs/herramientas-reales.md).')
param grantRuntimeRead bool = false

@description('1 = el agente lee la exposición real en Azure (Resource Graph + Defender for Cloud) con su Managed Identity.')
@allowed([ '0', '1' ])
param azureRuntimeSignals string = '1'

@description('Repo de GitHub cuyo runtime es esta Container App (tag repo, convención del onboarding).')
param appRepoTag string = 'ghas-risk-triage-agent'

@description('Recurso de Azure AI Foundry/OpenAI existente en este grupo (vacío = capa de IA apagada).')
param openaiAccountName string = ''

@description('Deployment del modelo que redacta el sustento (p. ej. triage-gpt-5-4-mini).')
param openaiDeployment string = ''

@description('Endpoint de un recurso de Foundry en OTRA suscripción del mismo tenant (p. ej. la de pago por uso). Si se usa, el rol OpenAI User se asigna fuera de este despliegue (el pipeline no tiene acceso a esa suscripción). Vacío = recurso local openaiAccountName.')
param openaiEndpoint string = ''

@description('App de Entra (SPA, sin secreto) para la integración delegada con Microsoft Perception. Vacío = apagada.')
param perceptionClientId string = ''

param tags object = {
  proyecto: 'ghas-triage-mvp'
  datos: 'ficticios'
}

var suffix = uniqueString(resourceGroup().id)
var names = {
  identity: 'id-${prefix}-app'
  logs: 'log-${prefix}-${suffix}'
  acr: take('acr${prefix}${suffix}', 50)
  kv: take('kv-${prefix}-${suffix}', 24)
  storage: take('st${prefix}${suffix}', 24)
  env: 'cae-${prefix}'
  app: 'ca-${prefix}-agent'
}

// IDs de roles integrados
var roles = {
  acrPull: '7f951dda-4ed3-4680-a7ca-43fe172d538d'
  kvSecretsUser: '4633458b-17de-408a-b874-0445c86b69e6'
  blobDataContributor: 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
  reader: 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
  securityReader: '39bc4728-0917-49c7-9d2c-d95423bc2eb4'
  openaiUser: '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd' // Cognitive Services OpenAI User: solo inferencia
}

// ---------------------------------------------------------------- Identidad de la app (C-credencial única)
resource uami 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: names.identity
  location: location
  tags: tags
}

// ---------------------------------------------------------------- Observabilidad
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: names.logs
  location: location
  tags: tags
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    workspaceCapping: { dailyQuotaGb: 1 } // tope de costo para la demo
  }
}

// ---------------------------------------------------------------- Registro de imágenes
resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: names.acr
  location: location
  tags: tags
  sku: { name: 'Basic' }
  properties: {
    adminUserEnabled: false
    anonymousPullEnabled: false
    publicNetworkAccess: 'Enabled' // Basic no admite Private Link; en producción Premium + PE
  }
}

resource acrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(acr.id, uami.id, roles.acrPull)
  scope: acr
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.acrPull)
    principalId: uami.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// ---------------------------------------------------------------- Secretos
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: names.kv
  location: location
  tags: tags
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    publicNetworkAccess: 'Enabled' // demo; en producción Private Endpoint
  }
}

resource hookSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = if (!empty(webhookSecret)) {
  parent: kv
  name: 'github-webhook-secret'
  properties: {
    value: webhookSecret
    contentType: 'HMAC SHA-256 del webhook de GitHub'
  }
}

resource kvRead 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kv.id, uami.id, roles.kvSecretsUser)
  scope: kv
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.kvSecretsUser)
    principalId: uami.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// ---------------------------------------------------------------- Auditoría WORM
resource st 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: names.storage
  location: location
  tags: tags
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    allowSharedKeyAccess: false
    defaultToOAuthAuthentication: true
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    publicNetworkAccess: 'Enabled' // demo; en producción Private Endpoint
  }
}

resource blobSvc 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: st
  name: 'default'
}

resource auditContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobSvc
  name: 'audit'
  properties: { publicAccess: 'None' }
}

resource worm 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies@2023-05-01' = if (configureWorm) {
  parent: auditContainer
  name: 'default'
  properties: {
    immutabilityPeriodSinceCreationInDays: auditRetentionDays
    allowProtectedAppendWrites: true // solo se puede anexar a la bitácora; nada se reescribe
  }
}

resource auditWrite 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(auditContainer.id, uami.id, roles.blobDataContributor)
  scope: auditContainer
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.blobDataContributor)
    principalId: uami.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Lectura de exposición real (Resource Graph + Defender for Cloud): solo el grupo de recursos, nada en la suscripción.
resource runtimeReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (grantRuntimeRead) {
  name: guid(resourceGroup().id, uami.id, roles.reader)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.reader)
    principalId: uami.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource runtimeSecReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (grantRuntimeRead) {
  name: guid(resourceGroup().id, uami.id, roles.securityReader)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.securityReader)
    principalId: uami.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Capa de IA: la identidad del agente solo puede invocar modelos de este recurso (sin claves, sin administrar).
// Con endpoint externo (otra suscripción) el rol se asigna aparte y aquí solo se configura la app.
var iaExterna = !empty(openaiEndpoint) && !empty(openaiDeployment)
var iaLocal = !iaExterna && !empty(openaiAccountName) && !empty(openaiDeployment)
var iaActiva = iaExterna || iaLocal
var iaEndpoint = iaExterna ? openaiEndpoint : (iaLocal ? 'https://${openaiAccountName}.cognitiveservices.azure.com/' : '')

resource openai 'Microsoft.CognitiveServices/accounts@2024-10-01' existing = if (iaLocal) {
  name: openaiAccountName
}

resource openaiUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (iaLocal) {
  name: guid(resourceGroup().id, openaiAccountName, uami.id, roles.openaiUser)
  scope: openai
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.openaiUser)
    principalId: uami.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// ---------------------------------------------------------------- Entorno de Container Apps
resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: names.env
  location: location
  tags: tags
  properties: {
    appLogsConfiguration: { destination: 'azure-monitor' } // logs vía diagnostic settings, sin shared key
    zoneRedundant: false
  }
}

resource envDiag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'to-log-analytics'
  scope: env
  properties: {
    workspaceId: logs.id
    logs: [ { categoryGroup: 'allLogs', enabled: true } ]
    metrics: [ { category: 'AllMetrics', enabled: true } ]
  }
}

var myIpRules = empty(myIp) ? [] : [ { name: 'demo-equipo', ipAddressRange: '${myIp}/32', action: 'Allow' } ]
var githubRules = [for (cidr, i) in githubHookCidrs: { name: 'github-hooks-${i}', ipAddressRange: cidr, action: 'Allow' }]
// Sin IP no se aplica ninguna regla: con al menos una regla Allow, todo lo demás queda denegado.
var ipRules = empty(myIp) ? [] : concat(myIpRules, githubRules)

// ---------------------------------------------------------------- Agente (triage + publisher en un contenedor para el MVP)
resource app 'Microsoft.App/containerApps@2024-03-01' = if (deployApp) {
  name: names.app
  location: location
  tags: union(tags, { repo: appRepoTag })
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${uami.id}': {} }
  }
  dependsOn: [ acrPull, kvRead, auditWrite, envDiag, hookSecret ]
  properties: {
    managedEnvironmentId: env.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8000
        transport: 'auto'
        allowInsecure: false
        ipSecurityRestrictions: ipRules
      }
      registries: [ { server: acr.properties.loginServer, identity: uami.id } ]
      secrets: [
        { name: 'github-webhook-secret', keyVaultUrl: '${kv.properties.vaultUri}secrets/github-webhook-secret', identity: uami.id } // sin versión: toma la vigente
      ]
    }
    template: {
      containers: [
        {
          name: 'triage-agent'
          image: '${acr.properties.loginServer}/${image}'
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          env: [
            { name: 'GITHUB_WEBHOOK_SECRET', secretRef: 'github-webhook-secret' }
            { name: 'AUDIT_STORAGE_ACCOUNT', value: st.name }
            { name: 'AUDIT_CONTAINER', value: auditContainer.name }
            { name: 'AZURE_CLIENT_ID', value: uami.properties.clientId }
            { name: 'AZURE_RUNTIME_SIGNALS', value: azureRuntimeSignals }
            { name: 'AZURE_SUBSCRIPTION_ID', value: subscription().subscriptionId }
            { name: 'INTEL_LIVE', value: '1' }
            { name: 'AZURE_OPENAI_ENDPOINT', value: iaEndpoint }
            { name: 'AZURE_OPENAI_DEPLOYMENT', value: iaActiva ? openaiDeployment : '' }
            { name: 'LLM_MAX_LLAMADAS_DIA', value: '300' }
            { name: 'PERCEPTION_CLIENT_ID', value: perceptionClientId }
            { name: 'PERCEPTION_TENANT_ID', value: empty(perceptionClientId) ? '' : tenant().tenantId }
          ]
          probes: [
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8000 }, periodSeconds: 30 }
            { type: 'Readiness', httpGet: { path: '/healthz', port: 8000 }, periodSeconds: 10 }
          ]
        }
      ]
      scale: { minReplicas: minReplicas, maxReplicas: 1 }
    }
  }
}

output acrName string = acr.name
output acrLoginServer string = acr.properties.loginServer
output keyVaultName string = kv.name
output storageAccountName string = st.name
output appName string = names.app
output fqdn string = deployApp ? app.properties.configuration.ingress.fqdn : ''
