// infra/azure/main.bicep
// Vorsyghta Azure Container Apps deployment with Nvidia LLM and Sentinel SIEM
//
// Target resource group: vorsyghta-rg-new (eastus2)
// Reuses existing resources in that RG where present:
//   - ACR  vorsyghtaacr1782424350 (vorsyghta-rg-new, moved from vorsyghta-rg-final)
//   - ACA env: existing env vorsyghta-env if passed via existingEnvName
//
// Bicep params prefixed with `existing` are optional: when empty, the
// resource is created. This lets the template be idempotent across
// first-deploy (everything new) and redeploy (reuse what exists).
param location string = resourceGroup().location
param prefix string = 'vorsyghta'
@secure()
param postgresAdminPassword string
@secure()
param nvidiaApiKey string
@secure()
param vorsyghtaSecretKey string

@secure()
param acrPassword string

@secure()
@description('Azure Cache for Redis primary access key. Required for REDIS_URL auth since enableNonSslPort is false.')
param redisPassword string

@description('Azure Container Registry name (login server prefix)')
param acrName string = 'vorsyghtaacr1782424350'

@description('Name of the existing Container Apps environment to reuse. Leave empty to create one.')
param existingEnvName string = ''

@description('Existing Log Analytics workspace to reuse. Leave empty to create one.')
param existingLawName string = ''

@description('Existing Redis cache to reuse. Leave empty to create one.')
param existingRedisName string = ''

@description('Existing Key Vault name (for app secret references, no direct access from Bicep).')
param keyVaultName string = 'vorsyghta-kv-alt'

@description('Image tag to deploy for the API (immutable tags make every code change roll a new revision).')
param apiImageTag string = 'build-ch5'

@description('Image tag to deploy for the web app.')
param webImageTag string = 'build-ch3'

var envName = existingEnvName != '' ? existingEnvName : '${prefix}env'
var apiName = '${prefix}api'
var webName = '${prefix}web'
var postgresName = '${prefix}pg'
var redisName = existingRedisName != '' ? existingRedisName : '${prefix}redis${uniqueString(resourceGroup().id)}'
var lawName = existingLawName != '' ? existingLawName : '${prefix}law'
// Image references. Azure Container Apps treats a re-deployment that changes
// only a *mutable* ``:latest``-style tag as unchanged, so code fixes pushed
// under the same tag silently keep running the previously-cached revision.
// Deploy an immutable, per-build tag (or a sha256 digest) so every code change
// rolls a new revision.
var apiImage = '${acrName}.azurecr.io/vorsyghta-api:${apiImageTag}'
var webImage = '${acrName}.azurecr.io/vorsyghta-web:${webImageTag}'

var createLaw = existingLawName == ''
var createRedis = existingRedisName == ''
var createEnv = existingEnvName == ''

// ---------------------------------------------------------------------------
// Existing or new infrastructure
// ---------------------------------------------------------------------------
resource existingLaw 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = if (!createLaw) {
  name: lawName
}

resource newLaw 'Microsoft.OperationalInsights/workspaces@2022-10-01' = if (createLaw) {
  name: lawName
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

resource existingRedis 'Microsoft.Cache/Redis@2023-08-01' existing = if (!createRedis) {
  name: redisName
}

resource newRedis 'Microsoft.Cache/Redis@2023-08-01' = if (createRedis) {
  name: redisName
  location: location
  properties: {
    sku: { name: 'Basic', family: 'C', capacity: 0 }
    enableNonSslPort: false
  }
}

resource postgres 'Microsoft.DBforPostgreSQL/flexibleServers@2023-03-01-preview' = {
  name: postgresName
  location: location
  sku: { name: 'Standard_D2s_v3', tier: 'GeneralPurpose' }
  properties: {
    version: '16'
    administratorLogin: 'vorsyghta'
    administratorLoginPassword: postgresAdminPassword
    storage: { storageSizeGB: 32 }
    network: { publicNetworkAccess: 'Enabled' }
    authConfig: {
      activeDirectoryAuth: 'Disabled'
      passwordAuth: 'Enabled'
    }
  }
}

resource postgresDb 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2023-03-01-preview' = {
  parent: postgres
  name: 'vorsyghta'
}

resource containerEnv 'Microsoft.App/managedEnvironments@2024-03-01' existing = if (!createEnv) {
  name: envName
}

resource newEnv 'Microsoft.App/managedEnvironments@2024-03-01' = if (createEnv) {
  name: envName
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: createLaw ? newLaw.properties.customerId : existingLaw.properties.customerId
        sharedKey: createLaw ? newLaw.listKeys().primarySharedKey : existingLaw.listKeys().primarySharedKey
      }
    }
  }
}

// ---------------------------------------------------------------------------
// ACR pull credentials
// ---------------------------------------------------------------------------
resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = {
  name: acrName
}

// ACR admin credentials, referenced directly by both container apps so image
// pulls are authorized synchronously at revision provisioning. (The managed-
// identity AcrPull role assignment below is kept as the durable path but must
// be applied separately — it cannot satisfy the initial revision validate,
// because the app identity does not exist until after the app is created.)
resource acrPullRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: acr
  name: guid(acr.id, apiName, 'AcrPull')
  properties: {
    roleDefinitionId: resourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
    principalId: apiApp.identity.principalId
  }
}

resource webPullRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: acr
  name: guid(acr.id, webName, 'AcrPull')
  properties: {
    roleDefinitionId: resourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
    principalId: webApp.identity.principalId
  }
}

// ---------------------------------------------------------------------------
// Container apps
// ---------------------------------------------------------------------------
resource apiApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: apiName
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    managedEnvironmentId: createEnv ? newEnv.id : containerEnv.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8000
        transport: 'auto'
      }
      secrets: [
        { name: 'nvidiaapikey', value: nvidiaApiKey }
        { name: 'vorsyghtasecretkey', value: vorsyghtaSecretKey }
        { name: 'postgrespwd', value: postgresAdminPassword }
        { name: 'acrpwd', value: acrPassword }
      ]
      registries: [
        {
          server: '${acrName}.azurecr.io'
          username: acrName
          passwordSecretRef: 'acrpwd'
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'api'
          image: apiImage
          env: [
            { name: 'DATABASE_URL', value: 'postgresql://vorsyghta:${postgresAdminPassword}@${postgres.properties.fullyQualifiedDomainName}:5432/vorsyghta' }
            { name: 'REDIS_URL', value: 'rediss://:${redisPassword}@${createRedis ? newRedis.properties.hostName : existingRedis.properties.hostName}:6380/0' }
            { name: 'VORSYGHTA_SECRET_KEY', secretRef: 'vorsyghtasecretkey' }
            { name: 'DEFAULT_LLM_PROVIDER', value: 'nvidia' }
            { name: 'NVIDIA_API_KEY', secretRef: 'nvidiaapikey' }
            { name: 'NVIDIA_BASE_URL', value: 'https://api.nvcf.nvidia.com/v1' }
            { name: 'ENVIRONMENT', value: 'production' }
            { name: 'LOG_LEVEL', value: 'INFO' }
            // Stripe is not yet wired for this deployment; without live
            // credentials the readiness gate would fail forever. Gate billing
            // explicitly rather than leaving it to default to production.
            { name: 'VORSYGHTA_BILLING_REQUIRED', value: 'false' }
            { name: 'AZURE_KEY_VAULT_URL', value: 'https://${keyVaultName}.vault.azure.net/' }
            { name: 'SIEM_PLATFORM', value: 'sentinel' }
            { name: 'SIEM_URL', value: 'https://api.loganalytics.io/v1/workspaces/${createLaw ? newLaw.properties.customerId : existingLaw.properties.customerId}' }
            { name: 'SIEM_INDEX', value: 'main' }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 3 }
    }
  }
}

resource webApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: webName
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    managedEnvironmentId: createEnv ? newEnv.id : containerEnv.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 3000
        transport: 'auto'
      }
      secrets: [
        { name: 'acrpwd', value: acrPassword }
      ]
      registries: [
        {
          server: '${acrName}.azurecr.io'
          username: acrName
          passwordSecretRef: 'acrpwd'
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'web'
          image: webImage
          env: [
            { name: 'VORSYGHTA_API_URL', value: 'https://${apiApp.properties.configuration.ingress.fqdn}' }
            { name: 'VORSYGHTA_ALLOW_INSECURE_INTERNAL_API', value: 'false' }
            { name: 'NEXT_PUBLIC_API_URL', value: 'https://${apiApp.properties.configuration.ingress.fqdn}' }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 2 }
    }
  }
}

output apiUrl string = 'https://${apiApp.properties.configuration.ingress.fqdn}'
output webUrl string = 'https://${webApp.properties.configuration.ingress.fqdn}'
output logAnalyticsWorkspaceId string = createLaw ? newLaw.properties.customerId : existingLaw.properties.customerId