#!/usr/bin/env bash
# ==============================================================================
# Vorsyghta Azure Deployment Script
# Deploys Vorsyghta to Azure Container Apps using Bicep and Azure CLI
# ==============================================================================
set -euo pipefail

# ==============================================================================
# Configuration
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$SCRIPT_DIR"

# Default configuration
# Consolidated deployment target: everything lives in vorsyghta-rg-new (eastus2),
# reusing the existing ACR vorsyghtaacr1782424350, ACA env vorsyghta-env,
# Redis vorsyghtaredis, and LAW vorsyghtalaw.
RESOURCE_GROUP="${RESOURCE_GROUP:-vorsyghta-rg-new}"
LOCATION="${LOCATION:-eastus2}"
PREFIX="${PREFIX:-vorsyghta}"
ENVIRONMENT="${ENVIRONMENT:-production}"

# Required secrets (must be set via environment or prompt)
POSTGRES_ADMIN_PASSWORD="${POSTGRES_ADMIN_PASSWORD:-}"
NVIDIA_API_KEY="${NVIDIA_API_KEY:-}"
VORSYGHTA_SECRET_KEY="${VORSYGHTA_SECRET_KEY:-}"
ACR_PASSWORD="${ACR_PASSWORD:-}"

# Existing consolidated resources — never generate a new ACR name.
ACR_NAME="${ACR_NAME:-vorsyghtaacr1782424350}"
CONTAINER_REGISTRY="${ACR_NAME}.azurecr.io"

# Browser-reachable API origin. NEXT_PUBLIC_* values are inlined into the client
# bundle at build time, so it must be known when the web image is built. Default
# matches the deployed Container App FQDN; override when the domain changes.
WEB_API_URL="${WEB_API_URL:-https://vorsyghtaapi.salmonfield-d5e1b484.eastus2.azurecontainerapps.io}"

# ==============================================================================
# Helpers
# ==============================================================================
log() { echo -e "\033[1;34m[$(date +'%H:%M:%S')]\033[0m $*"; }
warn() { echo -e "\033[1;33m[$(date +'%H:%M:%S')] WARN:\033[0m $*"; }
error() { echo -e "\033[1;31m[$(date +'%H:%M:%S')] ERROR:\033[0m $*" >&2; }
success() { echo -e "\033[1;32m[$(date +'%H:%M:%S')] ✓\033[0m $*"; }

check_cmd() {
    if ! command -v "$1" &>/dev/null; then
        error "Required command '$1' not found. Please install it."
        exit 1
    fi
}

prompt_secret() {
    local var_name="$1"
    local prompt_text="$2"
    if [[ -z "${!var_name}" ]]; then
        read -rsp "$prompt_text: " val
        echo
        export "$var_name"="$val"
    fi
}

# ==============================================================================
# Prerequisites
# ==============================================================================
check_prerequisites() {
    log "Checking prerequisites..."
    check_cmd az
    check_cmd docker
    check_cmd openssl

    # Check Azure CLI login
    if ! az account show &>/dev/null; then
        error "Not logged into Azure CLI. Run 'az login' first."
        exit 1
    fi
    success "Prerequisites check passed"
}

# ==============================================================================
# Prompt for secrets if not provided
# ==============================================================================
prompt_secrets() {
    log "Collecting required secrets..."
    prompt_secret POSTGRES_ADMIN_PASSWORD "PostgreSQL admin password"
    prompt_secret NVIDIA_API_KEY "NVIDIA API key"
    prompt_secret VORSYGHTA_SECRET_KEY "Vorsyghta secret key (32+ chars)"
    prompt_secret ACR_PASSWORD "ACR password"
    success "Secrets collected"
}

# ==============================================================================
# Create resource group
# ==============================================================================
create_resource_group() {
    log "Creating resource group '$RESOURCE_GROUP' in '$LOCATION'..."
    if az group show --name "$RESOURCE_GROUP" &>/dev/null; then
        warn "Resource group '$RESOURCE_GROUP' already exists"
    else
        az group create --name "$RESOURCE_GROUP" --location "$LOCATION" -o none
        success "Resource group created"
    fi
}

# ==============================================================================
# Create Azure Container Registry
# ==============================================================================
create_acr() {
    log "Creating Azure Container Registry '$ACR_NAME'..."
    if az acr show --name "$ACR_NAME" --resource-group "$RESOURCE_GROUP" &>/dev/null; then
        warn "ACR '$ACR_NAME' already exists"
    else
        az acr create \
            --resource-group "$RESOURCE_GROUP" \
            --name "$ACR_NAME" \
            --sku Standard \
            --admin-enabled true \
            --location "$LOCATION" \
            -o none
        success "ACR created"
    fi

    # Login to ACR
    log "Logging into ACR..."
    az acr login --name "$ACR_NAME"
    
    # Get ACR password for Container App registry authentication
    if [[ -z "$ACR_PASSWORD" ]]; then
        log "Retrieving ACR password..."
        ACR_PASSWORD=$(az acr credential show --name "$ACR_NAME" --query "passwords[0].value" -o tsv)
        export ACR_PASSWORD
    fi
    success "ACR login complete"
}

# ==============================================================================
# Build and push API image
# ==============================================================================
build_push_api() {
    log "Building API Docker image..."
    docker build \
        --platform linux/amd64 \
        -t "$CONTAINER_REGISTRY/vorsyghta-api:local" \
        -f "$PROJECT_ROOT/Dockerfile" \
        "$PROJECT_ROOT"

    log "Pushing API image to ACR..."
    docker push "$CONTAINER_REGISTRY/vorsyghta-api:local"
    success "API image pushed"
}

# ==============================================================================
# Build and push Web image
# ==============================================================================
build_push_web() {
    log "Building Web Docker image..."
    docker build \
        --platform linux/amd64 \
        --build-arg "NEXT_PUBLIC_VORSYGHTA_API_URL=$WEB_API_URL" \
        -t "$CONTAINER_REGISTRY/vorsyghta-web:local" \
        -f "$PROJECT_ROOT/frontend/Dockerfile" \
        "$PROJECT_ROOT/frontend"

    log "Pushing Web image to ACR..."
    docker push "$CONTAINER_REGISTRY/vorsyghta-web:local"
    success "Web image pushed"
}

# ==============================================================================
# Deploy Bicep infrastructure
# ==============================================================================
deploy_bicep() {
    log "Deploying Bicep infrastructure..."
    az deployment group create \
        --resource-group "$RESOURCE_GROUP" \
        --template-file "$PROJECT_ROOT/infra/azure/main.bicep" \
        --parameters "$PROJECT_ROOT/infra/azure/main.parameters.json" \
        --parameters \
            location="$LOCATION" \
            prefix="$PREFIX" \
            postgresAdminPassword="$POSTGRES_ADMIN_PASSWORD" \
            nvidiaApiKey="$NVIDIA_API_KEY" \
            vorsyghtaSecretKey="$VORSYGHTA_SECRET_KEY" \
            acrPassword="$ACR_PASSWORD" \
        -o none
    success "Infrastructure deployed"

    # Get output URLs
    API_URL=$(az deployment group show \
        --resource-group "$RESOURCE_GROUP" \
        --name main \
        --query properties.outputs.apiUrl.value -o tsv)
    WEB_URL=$(az deployment group show \
        --resource-group "$RESOURCE_GROUP" \
        --name main \
        --query properties.outputs.webUrl.value -o tsv)

    success "Deployment complete!"
    echo
    echo "==========================================="
    echo "Deployment Summary"
    echo "==========================================="
    echo "API URL:  $API_URL"
    echo "Web URL:  $WEB_URL"
    echo "ACR:      $CONTAINER_REGISTRY"
    echo "Resource Group: $RESOURCE_GROUP"
    echo "==========================================="
}

# ==============================================================================
# Update container images in ACR (if already deployed)
# ==============================================================================
update_images() {
    log "Updating container images..."
    build_push_api
    build_push_web

    log "Restarting Container Apps to pick up new images..."
    az containerapp update \
        --name "${PREFIX}api" \
        --resource-group "$RESOURCE_GROUP" \
        --set-template-name api \
        -o none

    az containerapp update \
        --name "${PREFIX}web" \
        --resource-group "$RESOURCE_GROUP" \
        --set-template-name web \
        -o none

    success "Images updated and apps restarted"
}

# ==============================================================================
# Full deployment
# ==============================================================================
deploy_all() {
    check_prerequisites
    prompt_secrets
    create_resource_group
    create_acr
    build_push_api
    build_push_web
    deploy_bicep
}

# ==============================================================================
# Show usage
# ==============================================================================
usage() {
    cat <<EOF
Vorsyghta Azure Deployment Script

Usage: $0 [command] [options]

Commands:
  deploy          Full deployment (default)
  build           Build and push images only
  deploy-infra    Deploy Bicep infrastructure only
  update-images   Build/push images and restart apps
  help            Show this help

Environment Variables:
  RESOURCE_GROUP       Azure resource group name (default: vorsyghta-rg)
  LOCATION             Azure region (default: eastus)
  PREFIX               Resource name prefix (default: vorsyghta)
  POSTGRES_ADMIN_PASSWORD  PostgreSQL admin password (or prompt)
  NVIDIA_API_KEY       NVIDIA API key (or prompt)
  VORSYGHTA_SECRET_KEY Application secret key (or prompt)
  WEB_API_URL          Browser-reachable API origin baked into the web bundle
                       (default: the deployed API Container App FQDN)

Examples:
  # Full deployment with prompts for secrets
  ./deploy.sh

  # Deploy with env vars (CI/CD)
  POSTGRES_ADMIN_PASSWORD=xxx NVIDIA_API_KEY=xxx VORSYGHTA_SECRET_KEY=xxx ./deploy.sh

  # Build and push images only
  ./deploy.sh build

  # Update images after code changes
  ./deploy.sh update-images
EOF
}

# ==============================================================================
# Main
# ==============================================================================
main() {
    local command="${1:-deploy}"

    case "$command" in
        deploy)
            deploy_all
            ;;
        build)
            check_prerequisites
            prompt_secrets
            create_acr
            build_push_api
            build_push_web
            ;;
        deploy-infra)
            check_prerequisites
            prompt_secrets
            create_resource_group
            deploy_bicep
            ;;
        update-images)
            check_prerequisites
            update_images
            ;;
        help|--help|-h)
            usage
            ;;
        *)
            error "Unknown command: $command"
            usage
            exit 1
            ;;
    esac
}

main "$@"