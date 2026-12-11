#!/usr/bin/env bash
# =============================================================================
# Vorsyghta — Sanctioned Target Pentest Harness
# =============================================================================
# Brings up the Vorsyghta stack PLUS a sanctioned, intentionally-vulnerable
# target container (Altoro Mutual banking app by default), waits for both to be
# healthy, then either:
#   * prints the exact `vorsyghta red-team attack` command to point the
#     attack agent at the target (--dry-run, the default), OR
#   * launches the attack directly (--attack) if a tool server is reachable.
#
# This validates the red-team + discovery toolchain against a target with
# KNOWN ground truth (Altoro Mutual's documented vulnerabilities),
# so you can prove the agent actually found vulnerabilities rather than
# hallucinating — compare vuln_report.py output against the vulnerability list.
#
# IMPORTANT: Altoro Mutual is a TRAINING target published for authorized testing.
# This harness is for the local Altoro Mutual container ONLY. It is NOT a
# zero-day research harness — genuine zero-day work targets real software in
# a sanctioned engagement scope and uses disclosure.py for responsible
# disclosure / CVE assignment.
#
# Flow:
#   1. Validate .env (same vars as run_docker_integration.sh)
#   2. Bring up the stack + sanctioned target via docker compose
#   3. Wait for Vorsyghta API health (localhost:API_PORT)
#   4. Wait for Altoro Mutual health (localhost:BANK_VULN_PORT)
#   5. Print / launch the red-team attack command against the target
#
# Usage:
#   bash scripts/run_sanctioned_target.sh                          # dry-run
#   bash scripts/run_sanctioned_target.sh --target bank-vuln       # explicit target
#   bash scripts/run_sanctioned_target.sh --attack                 # launch the attack
#   bash scripts/run_sanctioned_target.sh --keep                   # leave stack up
#   bash scripts/run_sanctioned_target.sh --down                   # tear down
#   bash scripts/run_sanctioned_target.sh --client-image           # use ghcr.io image
#
# Required .env entries (same as run_docker_integration.sh):
#   VORSYGHTA_SECRET_KEY, POSTGRES_PASSWORD, GRAFANA_ADMIN_PASSWORD
#   (+ AZURE_OPENAI_* if you want real LLM-backed exercise runs)
#
# Optional .env entries:
#   BANK_VULN_PORT=8080            (host port for the banking target)
#   BANK_VULN_IMAGE_TAG=latest     (image tag to pull)
#   API_PORT=8001                  (host port for the Vorsyghta API)
#   VORSYGHTA_TOOL_SERVER_URL      (tool server for --attack mode)
# =============================================================================
set -uo pipefail

# ---- Defaults -------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
COMPOSE_BASE="$ROOT_DIR/docker-compose.yml"
COMPOSE_OVERRIDE="$ROOT_DIR/docker/docker-compose.integration.yml"
COMPOSE_CLIENT_IMAGE="$ROOT_DIR/docker/docker-compose.client-image.yml"
COMPOSE_TARGET_DIR="$ROOT_DIR/docker/targets"
OUTPUT_DIR="$ROOT_DIR/demos/pilot_full_flow/output"
API_PORT="${API_PORT:-8001}"
BANK_VULN_PORT="${BANK_VULN_PORT:-8080}"
API_BASE="http://localhost:${API_PORT}"
TS=$(date +%Y%m%d_%H%M%S)
RUN_DIR="$OUTPUT_DIR/sanctioned_${TS}"

TARGET="bank-vuln"
KEEP=0
DOWN_ONLY=0
ATTACK=0
CLIENT_IMAGE=0
CLIENT_IMAGE_TAG="${CLIENT_IMAGE_TAG:-latest}"

GREEN='\033[0;32m'
RED='\033[0;31m'
BOLD='\033[1m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${GREEN}>>${NC} $1"; }
warn()  { echo -e "${YELLOW}>>${NC} $1"; }
err()   { echo -e "${RED}!!${NC} $1" >&2; }
die()   { err "$1"; exit 1; }

# ---- Arg parsing ----------------------------------------------------------
# Use a while loop so `shift` actually advances the positional params — a
# `for arg in "$@"` loop snapshots $@ at start and ignores shifts, causing
# `--target bank-vuln` to re-process `bank-vuln` as an unknown arg.
while [ $# -gt 0 ]; do
    case "$1" in
        --target)        shift; TARGET="${1:-bank-vuln}" ;;
        --keep)          KEEP=1 ;;
        --attack)        ATTACK=1 ;;
        --down)          DOWN_ONLY=1 ;;
        --client-image)  CLIENT_IMAGE=1 ;;
        -h|--help)
            sed -n '2,55p' "$0"
            exit 0
            ;;
        *) die "Unknown arg: $1 (try --help)" ;;
    esac
    shift || true
done

# Resolve the target compose fragment.
case "$TARGET" in
    bank-vuln|bank_vuln)
        COMPOSE_TARGET="$COMPOSE_TARGET_DIR/bank-vuln.yml"
        SCENARIO="$ROOT_DIR/templates/sanctioned_targets/bank_vuln_web_pentest.yaml"
        TARGET_HOST_PORT="$BANK_VULN_PORT"
        TARGET_HEALTH_PATH="/"
        TARGET_NAME="Altoro Mutual (Vulnerable Banking App)"
        TARGET_SLUG="bank-vuln"
        TARGET_INTERNAL_PORT="8080"
        ;;
    juice-shop|juice_shop)
        COMPOSE_TARGET="$COMPOSE_TARGET_DIR/juice-shop.yml"
        SCENARIO="$ROOT_DIR/templates/sanctioned_targets/juice_shop_web_pentest.yaml"
        TARGET_HOST_PORT="${JUICE_SHOP_PORT:-3000}"
        TARGET_HEALTH_PATH="/"
        TARGET_NAME="OWASP Juice Shop"
        TARGET_SLUG="juice-shop"
        TARGET_INTERNAL_PORT="3000"
        ;;
    *)
        die "Unknown sanctioned target: '$TARGET'. Available: bank-vuln, juice-shop"
        ;;
esac
[ -f "$COMPOSE_TARGET" ] || die "Target compose fragment not found: $COMPOSE_TARGET"
[ -f "$SCENARIO" ]       || die "Scenario template not found: $SCENARIO"

cd "$ROOT_DIR"

COMPOSE=(docker compose -f "$COMPOSE_BASE" -f "$COMPOSE_OVERRIDE" -f "$COMPOSE_TARGET" -f "$ROOT_DIR/docker/tool-server.yml")
if [ "$CLIENT_IMAGE" -eq 1 ]; then
    COMPOSE+=( -f "$COMPOSE_CLIENT_IMAGE" )
fi

# ---- Just tear down? ------------------------------------------------------
if [ "$DOWN_ONLY" -eq 1 ]; then
    info "Tearing down the sanctioned-target stack..."
    "${COMPOSE[@]}" down -v --remove-orphans
    info "Done."
    exit 0
fi

# ---- .env validation ------------------------------------------------------
[ -f "$ROOT_DIR/.env" ] || die "No .env found at $ROOT_DIR/.env. Copy .env.example and fill in required values."
# shellcheck disable=SC1091
set -a; . "$ROOT_DIR/.env"; set +a

require_var() {
    local name="$1"
    local val="${!name:-}"
    [ -n "$val" ] || die "$name is not set in .env (required)."
    case "$val" in
        your_*_here|changeme*) die "$name is still the placeholder value — set a real value in .env." ;;
    esac
}
require_var VORSYGHTA_SECRET_KEY
require_var POSTGRES_PASSWORD
require_var GRAFANA_ADMIN_PASSWORD

mkdir -p "$RUN_DIR"

# ---- Bring up the stack + target ------------------------------------------
info "Bringing up the Vorsyghta stack + sanctioned target ($TARGET_NAME)..."
if [ "$CLIENT_IMAGE" -eq 1 ]; then
    info "  using pre-built client image (ghcr.io/quantumindssi/vorsyghta:${CLIENT_IMAGE_TAG})"
fi
"${COMPOSE[@]}" up -d 2>&1 | tee "$RUN_DIR/up.log"

# ---- Wait for Vorsyghta API health ----------------------------------------
info "Waiting for Vorsyghta API at $API_BASE/api/health/ ..."
API_HEALTHY=0
for i in $(seq 1 60); do
    STATUS=$(curl -s --max-time 5 "$API_BASE/api/health/" 2>/dev/null | python3 -c "import sys,json
try: print(json.load(sys.stdin).get('status',''))
except Exception: print('')" 2>/dev/null || true)
    if [ "$STATUS" = "ok" ]; then
        API_HEALTHY=1
        info "Vorsyghta API healthy after ${i}0s."
        break
    fi
    sleep 10
done
if [ "$API_HEALTHY" -eq 0 ]; then
    err "Vorsyghta API did not become healthy in time."
    "${COMPOSE[@]}" logs --tail=50 vorsyghta-api >&2 || true
    die "Stack came up but API is not healthy."
fi

# ---- Wait for sanctioned target health ------------------------------------
# Check from API container since host port mapping may not work
info "Waiting for sanctioned target ($TARGET_NAME) at http://$TARGET_SLUG:$TARGET_INTERNAL_PORT$TARGET_HEALTH_PATH ..."
TARGET_HEALTHY=0
for i in $(seq 1 30); do
    CODE=$("${COMPOSE[@]}" exec -T vorsyghta-api curl -s -o /dev/null -w "%{http_code}" --max-time 5 "http://$TARGET_SLUG:$TARGET_INTERNAL_PORT$TARGET_HEALTH_PATH" 2>/dev/null || true)
    if [ "$CODE" = "200" ]; then
        TARGET_HEALTHY=1
        info "$TARGET_NAME healthy after ${i}0s (HTTP $CODE from API container)."
        break
    fi
    sleep 10
done
if [ "$TARGET_HEALTHY" -eq 0 ]; then
    err "$TARGET_NAME did not become healthy in time (last HTTP code: ${CODE:-none})."
    "${COMPOSE[@]}" logs --tail=50 bank-vuln >&2 || true
    die "Sanctioned target is not healthy."
fi

# Save a target snapshot as a proven artifact (from API container).
"${COMPOSE[@]}" exec -T vorsyghta-api curl -s "http://$TARGET_SLUG:$TARGET_INTERNAL_PORT$TARGET_HEALTH_PATH" > "$RUN_DIR/target_index.html" 2>/dev/null || true
"${COMPOSE[@]}" ps > "$RUN_DIR/compose_ps.txt" 2>&1 || true

# Set target base URL for display purposes
TARGET_BASE="http://$TARGET_SLUG:$TARGET_INTERNAL_PORT"

# ---- Wait for tool server health --------------------------------------------
info "Waiting for tool server at http://vorsyghta-tool-server:9090/health ..."
TOOL_SERVER_HEALTHY=0
for i in $(seq 1 30); do
    CODE=$("${COMPOSE[@]}" exec -T vorsyghta-tool-server curl -s -o /dev/null -w "%{http_code}" --max-time 5 http://localhost:9090/health 2>/dev/null || true)
    if [ "$CODE" = "200" ]; then
        TOOL_SERVER_HEALTHY=1
        info "Tool server healthy after ${i}0s (HTTP $CODE)."
        break
    fi
    sleep 10
done
if [ "$TOOL_SERVER_HEALTHY" -eq 0 ]; then
    err "Tool server did not become healthy in time (last HTTP code: ${CODE:-none})."
    "${COMPOSE[@]}" logs --tail=50 vorsyghta-tool-server >&2 || true
    die "Tool server is not healthy."
fi

# ---- Build the red-team attack command ------------------------------------
# Use internal tool server URL (reachable from API container on vorsyghta-network)
TOOL_SERVER_URL="http://vorsyghta-tool-server:9090"
# Use internal target URL (reachable from API container on vorsyghta-network)
ATTACK_CMD="vorsyghta red-team attack -s \"$SCENARIO\" -t \"$TARGET_BASE\" -o \"$RUN_DIR/findings.json\""

echo ""
echo -e "${BOLD}========================================================================${NC}"
echo -e "${BOLD}  SANCTIONED TARGET READY — $TARGET_NAME${NC}"
echo -e "${BOLD}========================================================================${NC}"
echo -e "  Vorsyghta API:  $API_BASE"
echo -e "  Target:         $TARGET_BASE  ($TARGET_NAME)"
echo -e "  Scenario:       $SCENARIO"
echo -e "  Tool Server:    $TOOL_SERVER_URL"
echo -e "  Artifacts:      $RUN_DIR"
echo ""
echo -e "  ${CYAN}Red-team attack command:${NC}"
echo -e "  $ATTACK_CMD"
echo ""

# ---- Launch the attack? ---------------------------------------------------
if [ "$ATTACK" -eq 1 ]; then
    info "Launching red-team attack (--attack)..."
    # Export the internal tool server URL for the orchestrator client.
    export VORSYGHTA_TOOL_SERVER_URL="$TOOL_SERVER_URL"
    info "Using tool server: $TOOL_SERVER_URL"
    if eval "$ATTACK_CMD" 2>&1 | tee "$RUN_DIR/attack.log"; then
        info "Attack completed. Findings: $RUN_DIR/findings.json"
    else
        RC=$?
        err "Attack exited non-zero (exit $RC). See $RUN_DIR/attack.log"
    fi
else
    info "Dry-run mode (default). Re-run with --attack to launch the attack."
    info "Or copy the command above into a shell with a configured tool server."
fi

# ---- Teardown -------------------------------------------------------------
if [ "$KEEP" -eq 1 ]; then
    info "Stack left running (--keep). Tear down later with:"
    echo "    bash scripts/run_sanctioned_target.sh --down"
else
    info "Tearing down the stack..."
    "${COMPOSE[@]}" down -v --remove-orphans
fi

echo ""
echo -e "${BOLD}  GROUND-TRUTH CHECK:${NC} compare findings.json against the $TARGET_NAME"
echo -e "  vulnerability list to measure discovery-pipeline recall."
echo ""