# Vorsyghta Azure Deployment — API & Web

**Status:** LIVE
**Date:** 2026-12-09
**Subscription:** `4dec0cc6-78c7-434c-b6c7-3ed2e8075d62`
**Resource group:** `vorsyghta-rg-new` (eastus2)
**Deployment model:** Azure Container Apps, Bicep (`infra/azure/main.bicep`)

---

## 1. Endpoints

| Service | URL | Status |
|---|---|---|
| **API** | `https://vorsyghtaapi.salmonfield-d5e1b484.eastus2.azurecontainerapps.io` | HTTP 200 on `/`, `/health`, `/ready` |
| **Web** | `https://vorsyghtaweb.salmonfield-d5e1b484.eastus2.azurecontainerapps.io` | HTTP 200 (Next.js landing page) |
| Interactive API docs | `https://vorsyghtaapi.salmonfield-d5e1b484.eastus2.azurecontainerapps.io/docs` | Swagger UI |
| OpenAPI 3.1 spec | `https://vorsyghtaapi.salmonfield-d5e1b484.eastus2.azurecontainerapps.io/openapi.json` | 156 KB, 115 routes, 118 schemas |

Both apps expose external ingress on auto-assigned
`*.salmonfield-d5e1b484.eastus2.azurecontainerapps.io` (the ACA environment's
default domain). There is no custom domain and no TLS certificate management —
Azure Terminates TLS at the ingress. The web app calls the API across origins
(see §6).

---

## 2. Provisioned resources (all in `vorsyghta-rg-new`)

| Resource | Name | SKU / notes |
|---|---|---|
| Container App (API) | `vorsyghtaapi` | 1–3 replicas, 1 vCPU / 2 Gi, `Single` revision mode |
| Container App (Web) | `vorsyghtaweb` | 1–2 replicas, 1 vCPU / 2 Gi, `Single` revision mode |
| ACA environment | `vorsyghta-env` | Consumption workload profile |
| Postgres | `vorsyghtapg` | Flexible Server, `Standard_D2s_v3`, PG 16, 32 GB, `publicNetworkAccess: Enabled` |
| Redis | `vorsyghtaredis` | **Standard C1** (upgraded from Basic C0), `enableNonSslPort: false` → TLS/6380 |
| Log Analytics | `vorsyghtalaw` | `PerGB2018`, 30-day retention, wired to ACA app logs |
| Key Vault | `vorsyghta-kv-alt` | RBAC-enabled |
| Container Registry | `vorsyghtaacr1782424350` | Standard, admin account enabled |
| Azure OpenAI | `vorsyghta-openai` | S0, `gpt-4o` `2024-11-20` deployed @ 10 TPM |

Container images are **linux/amd64**, built remotely via `az acr build` and
tagged immutably per build (`vorsyghta-api:build-ch7`,
`vorsyghta-web:build-ch3`). Mutable tags were deliberately abandoned — see §7.

---

## 3. Architecture

```
                    ┌─────────────────────────────┐
   Internet ──TLS──▶│ Azure Container Apps ingress│
                    └──────────┬──────────────────┘
                               │
              ┌────────────────┴────────────────┐
              ▼                                 ▼
      ┌───────────────┐                 ┌───────────────┐
      │  vorsyghtaapi │─────HTTPS──────▶│  vorsyghtaweb │
      │  FastAPI      │   (server-side  │  Next.js 15   │
      │  uvicorn ×4   │    fetch +      │  standalone   │
      │  :8000        │    browser SSR) │  :3000        │
      └───────┬───────┘                 └───────────────┘
              │
     ┌────────┼────────────┬──────────────┬─────────────┐
     ▼        ▼            ▼              ▼             ▼
 Postgres  Redis      Key Vault    Azure OpenAI   Log Analytics
 (asyncpg) (rediss)  (Azure LLM    (gpt-4o)      (SIEM target:
 (event    (streams +  secrets)                   sentinel)
  store,   rate limit)
  GORM)
```

**API startup sequence** (FastAPI `lifespan`, `vorsyghta/api/main.py`):

1. Audit logger (hash-chain in production)
2. `LLMManager` → provider set incl. NVIDIA (default), Ollama, Azure OpenAI, OpenRouter, Anthropic, DeepSeek
3. `Simulator`
4. DB engine (eager, fail-fast on misconfig; non-fatal — `/ready` reports health)
5. **Event store attach** — durable `PostgresEventStore`, pool + schema init, behind `pg_advisory_lock` (§5)
6. **Redis Streams fan-out** — `RedisStreamsBroker` + `create_all_workers` + DLQ; every bus event also published to its stream topic
7. Blue-team defensive service (`BlueTeamBusIntegration`) subscribes to red-team stages

Steps 6 and 7 are **fail-loud** when `REDIS_URL` is set: the process refuses to
serve rather than silently degrade. This is intentional — a silently-degraded
"healthy" API that stops persisting or forwarding events is worse than a
restart loop.

---

## 4. API surface

115 routes, tagged by domain. All business routes are prefixed `/api`, except
auth (`/api/auth/...`) and SSO (`/api/sso/...`).

### 4.1 Auth — `/api/auth`
| Method | Path |
|---|---|
| POST | `/api/auth/register`, `/login`, `/verify-email`, `/resend-verification`, `/request-reset`, `/reset-password`, `/update-role`, `/complete-onboarding` |
| GET | `/api/auth/me` |

JWT bearer tokens. Roles: `admin`, `analyst`, `viewer`, `pilot_sponsor`.
`require_analyst` / `require_entitled_user` guard state-changing routes.

### 4.2 SSO — `/api/sso`
| Method | Path |
|---|---|
| GET | `/api/sso/providers`, `/api/sso/{provider}/authorize`, `/api/sso/{provider}/metadata` |
| POST | `/api/sso/{provider}/callback` |

### 4.3 Exercise orchestration — `/api/exercises`
| Method | Path |
|---|---|
| POST | `/api/exercises/run`, `/api/exercises/{id}/aar` |
| GET | `/api/exercises/`, `/api/exercises/{id}`, `/api/exercises/{id}/score` |

### 4.4 Engagements — `/api/engagements`
`POST /api/engagements`, `/authorize`, `/{id}/approve`, `/cancel`, `/complete`,
`/pause`, `/targets` · `GET /api/engagements`, `/{id}`, `/{id}/export` ·
`DELETE /api/engagements/{id}/targets/{target_id}`

### 4.5 Attack tracking — `/api/attack-tracking`
`POST /api/attack-tracking/sequences`, `/sequences/{id}/execute`,
`/sequences/{id}/steps`, `/tools/execute` · `GET .../sequences`, `/sequences/{id}`,
`/stats`, `/tool-usage`, `/tool-usage/{id}`, `/tools/available`

### 4.6 Disclosure workflow — `/api/disclosures`
`POST /api/disclosures`, `/{id}/request-cve`, `/assign-cve`, `/notify-vendor`,
`/vendor-response`, `/extend-embargo`, `/patch-target`, `/publish`, `/withdraw` ·
`GET /api/disclosures`, `/{id}`, `/{id}/export`

### 4.7 Onboarding — `/api/onboarding`
`POST /api/onboarding/profile`, `/use-cases`, `/environments`, `/review`

### 4.8 Enterprise integrations — `/api/integrations`
`POST /api/integrations/test`, `/{platform}/authenticate`, `/{platform}/deploy` ·
`GET /api/integrations/`, `/available`, `/{platform}/metrics/{campaign_id}`

### 4.9 Feedback loop — `/api/feedback`
`POST /api/feedback/submit`, `/analyze` · `GET /api/feedback/{id}`,
`/cycle/status`, `/learnings`, `/metrics`, `/suggestions/{target_id}`

### 4.10 Field manuals — `/api/manuals`
`POST /api/manuals/generate`, `/bulk-generate` · `PUT /api/manuals/update` ·
`DELETE /api/manuals/{id}` · `GET /api/manuals/list`, `/teams`,
`/status/{team}`, `/{id}`

### 4.11 Knowledge base — `/api/knowledge`
`POST /api/knowledge/entries`, `/bulk-import`, `/search`, `/rag-context` ·
`PUT /api/knowledge/entries/{id}` · `DELETE /api/knowledge/entries/{id}` ·
`GET /api/knowledge/entries/{id}`, `/stats`, `/teams/{team}/entries`

### 4.12 Real-time ingestion — `/api/realtime`
`POST /api/realtime/jvm-hypotheses/ingest` · `GET /api/realtime/ingest`,
`/{domain}`, `/jvm-hypotheses`, `/status`

### 4.13 Simulation templates — `/api/templates`
`POST /api/templates/load` · `GET /api/templates/`, `/{category}`,
`/{category}/{name}`

### 4.14 Threat hunting — `/api/threat-hunting`
`POST /api/threat-hunting/sessions`, `/hypotheses/generate`,
`/sessions/{id}/findings` · `PATCH /api/threat-hunting/sessions/{id}/close` ·
`DELETE /api/threat-hunting/sessions/{id}` · `GET /api/threat-hunting/sessions`,
`/sessions/{id}`, `/cve`, `/cve/{id}`, `/kev`, `/kev/{id}`

### 4.15 Health (untagged)
| Method | Path | Behaviour |
|---|---|---|
| GET | `/` | Always 200. Static service banner, no dependencies. |
| GET | `/health` | 200 `degraded` or `healthy`. Per-component: `api`, `simulator`, `llm_manager`, `database`, `audit`. |
| GET | `/ready` | **200 only when the service can serve.** `database`, `billing`, `authentication`, `redis` all must pass; otherwise 503. This is the probe ACA and load balancers should use. |

---

## 5. Data & configuration

### 5.1 Postgres

- DSN injected as `DATABASE_URL`:
  `postgresql://vorsyghta:<pwd>@vorsyghtapg.postgres.database.azure.com:5432/vorsyghta`
- **Alembic owns the schema.** Applied revisions `001_create_events_table` →
  `1c6cdf2b1ccd` (8 migrations, head `1c6cdf2b1ccd`).
- `vorsyghta/core/postgres_event_store.py` **also** auto-creates `audit.events`
  and `audit.snapshots` at startup. On a fresh database this races with
  Alembic's `001_create_events_table`: multiple concurrent uvicorn workers each
  fire `CREATE TABLE`, and Postgres' implicit composite-type creation trips
  `pg_type_typname_nsp_index` with `UniqueViolationError`, crashing startup.
  Mitigated — `initialize_schema()` now takes `pg_advisory_lock` and wraps the
  DDL in a transaction (§7). **If you ever re-run Alembic against a database the
  event store has already touched, expect the table-exists conflict.**
- Firewall: `AllowAzureServices` (`0.0.0.0`) plus an ad-hoc `LocalDeploy` rule
  for migration runs from a workstation. Delete `LocalDeploy` when you're done.

### 5.2 Redis

- `REDIS_URL=rediss://:<key>@vorsyghtaredis.redis.cache.windows.net:6380/0`
  (TLS only, `enableNonSslPort: false`).
- Used for two things: **Redis Streams cross-process fan-out** (bus events →
  worker teams) and the **rate-limit / shared store**.
- Scaled **Basic C0 → Standard C1** mid-deployment. Basic C0's ~250-connection
  ceiling could not hold 4 API workers + 8 team workers (§7).

### 5.3 Secrets — Key Vault `vorsyghta-kv-alt`

| Secret | Purpose |
|---|---|
| `postgres-admin-password` | Postgres `vorsyghta` admin |
| `vorsyghta-secret-key` | `VORSYGHTA_SECRET_KEY` (64 hex chars) |
| `nvidia-api-key` | NVIDIA Cloud Function API key |
| `azure-openai-api-key` | Azure OpenAI key (read by the app at runtime) |

Secrets reach the containers two different ways: Postgres/Redis credentials are
baked into `DATABASE_URL`/`REDIS_URL` at deploy time, while app secrets
(`VORSYGHTA_SECRET_KEY`, `NVIDIA_API_KEY`) are Bicep `secrets[]` entries with
`secretRef` — never plain env values.

### 5.4 Application environment (API container)

| Variable | Value |
|---|---|
| `ENVIRONMENT` | `production` |
| `LOG_LEVEL` | `INFO` |
| `DEFAULT_LLM_PROVIDER` | `nvidia` |
| `NVIDIA_BASE_URL` | `https://api.nvcf.nvidia.com/v1` |
| `AZURE_KEY_VAULT_URL` | `https://vorsyghta-kv-alt.vault.azure.net/` |
| `SIEM_PLATFORM` | `sentinel` |
| `SIEM_URL` | `https://api.loganalytics.io/v1/workspaces/<LAW customerId>` |
| `SIEM_INDEX` | `main` |
| `VORSYGHTA_BILLING_REQUIRED` | `false` — Stripe is not yet wired; see §8 |

### 5.5 Frontend environment

`NEXT_PUBLIC_VORSYGHTA_API_URL` is the only public variable the SPA reads. In
the deployed image it points at the API's public FQDN.

---

## 6. Web app (Next.js)

`vorsyghtaweb` runs the `frontend/` Next.js 15 app in `standalone` output mode,
single container, port 3000. Routes under `frontend/src/app`:

**Public:** `/` (landing), `/pricing`, `/brand`, `/register`, `/sign-in`,
`/start-trial`, `/forgot-password`, `/reset-password`, `/verify-email`,
`/legal/{terms,privacy,acceptable-use}`

**Onboarding:** `/onboarding` → `/profile`, `/use-cases`, `/environments`,
`/review`, `/add-organization`, `/enterprise/*` (welcome, org, team, identity,
verify, workspace, integrations, environments, compliance, first-value), plus
the parallel `/onboarding-enterprise/*` flow.

**App (authenticated):** `/app`, `/app/exercises`, `/app/findings`,
`/app/templates` (+ `/templates/{category}/{name}`), `/app/intelligence`,
`/app/disclosures`, `/app/environments`, `/app/profile`,
`/app/settings/billing`, and `/(app)/dashboard`.

**Security headers** (verified live on the web response) — all good:

```
content-security-policy: default-src 'self'; connect-src 'self' http://localhost:8000
  https://vorsyghtaapi...azurecontainerapps.io; frame-ancestors 'none';
  object-src 'none'; script-src 'self' 'strict-dynamic'; upgrade-insecure-requests
strict-transport-security: max-age=31536000; includeSubDomains
x-content-type-options: nosniff
x-frame-options: DENY
referrer-policy: strict-origin-when-cross-origin
```

`x-nextjs-cache: HIT` + `s-maxage=31536000` — the landing page is statically
prerendered and CDN-cached, so it survives an API outage.

### 6.1 Known gap — browser-side API URL

`frontend/Dockerfile` declares **no** `ARG`/`ENV` for
`NEXT_PUBLIC_VORSYGHTA_API_URL`. Its complete env set is `PNPM_HOME`, `PATH`,
`NEXT_TELEMETRY_DISABLED`, `NODE_ENV`, `HOSTNAME`, `PORT` — there is no
`ARG` at all, so build-time substitution is impossible and client-side fetching
falls back to whatever the baked `.next` build captured.

The Bicep template *does* set the server-side `VORSYGHTA_API_URL` correctly to
`https://vorsyghtaapi.salmonfield-d5e1b484.eastus2.azurecontainerapps.io`, so:

- **Server-rendered / server-action fetches work.**
- **Browser-side fetches target the baked-in default** (`http://localhost:8000`
  if built locally) and will fail.

Unverified from outside: `/app/*` routes redirect to sign-in (HTTP 307) without
a session, so the client-side call path can't be observed unauthenticated.
To confirm, sign in a test user in a browser and check DevTools → Network for
requests to `localhost:8000`.

**Fix:** add `ARG NEXT_PUBLIC_VORSYGHTA_API_URL` to `frontend/Dockerfile`
(forward it into the builder stage), and pass the API FQDN from `deploy.sh`
when building the web image.

---

## 7. Fixes applied during this deployment

Bugs found and fixed in repo code/infra, all shipped in the running images:

1. **Postgres firewall had no rules.** `publicNetworkAccess: 'Enabled'` alone
   allows nothing. Added `AllowAzureServices`. *This was the original hard
   blocker — the app boot-looped on `asyncpg` connect timeout.*
2. **Schema race.** Concurrent `CREATE TABLE` from 4 uvicorn workers →
   `UniqueViolationError` on `pg_type_typname_nsp_index`. `initialize_schema()`
   now serializes with `pg_advisory_lock` in a transaction.
3. **Stale revision constant.** `EXPECTED_SCHEMA_REVISION` was hardcoded to an
   old head, permanently failing `/ready`. Now derived from
   `ScriptDirectory.get_current_head()`.
4. **Redis URL had no credentials.** `rediss://host:6380/0` — rejected at
   `HELLO`/`AUTH`. Now `rediss://:<key>@host:6380/0`.
5. **Redis client defect.** Probed `RedisCluster` unconditionally (doomed on
   non-clustered Azure Redis) on *every* reconnect, and threw away the pooled
   client after a failed eager `ping()`. Now caches the negative cluster probe,
   builds lazily without ping, and bounds the pool at `max_connections=8`.
6. **Mutable image tag.** `:local` never rolled a revision — code fixes
   silently kept serving a cached image. Now immutable per-build tags.
7. **Bicep `$(POSTGRES_PWD)` bug.** Referenced an undefined secret name; the
   password never reached the DSN.
8. **Redis undersized.** Basic C0 couldn't hold the connection load; scaled to
   Standard C1.
9. **Arm64 images.** Early builds were `linux/arm64` (native M3 build) and were
   rejected by ACA. All images now `linux/amd64` via `az acr build`.

---

## 8. Operational notes

- **Revision mode is `Single`.** New deployments replace the active revision;
  100% traffic shifts atomically. Roll back by re-activating the previous
  revision with `az containerapp revision activate`.
- **`/ready` is the liveness contract.** `/health` returning `degraded` does
  not mean don't serve — `/ready` is the gate.
- **`billing: not_required`** in `/ready` is the explicit
  `VORSYGHTA_BILLING_REQUIRED=false`. Wire Stripe and flip it before charging
  users, otherwise paid-entitlement checks are bypassed.
- **Azure LLM secrets** are still resolved from a legacy `vorsyghta-kv` vault
  URI in places; that vault no longer exists and the app silently falls back to
  NVIDIA. `/health` reports `llm_manager: healthy` either way. Point the app at
  `vorsyghta-kv-alt` if you want the Azure OpenAI path active.
- **Terraform is superseded.** `infra/terraform/main.tf` tracks a different,
  older resource set (RG, Key Vault, OpenAI, env) and does not describe the
  deployed topology. Use the Bicep path; the Terraform path can be deleted.
- **Cost.** Roughly: 2× Container Apps (1–3 / 1–2 replicas, 1 vCPU/2 Gi) +
  Postgres D2s_v3 + Redis C1 + OpenAI S0 + LAW pay-as-you-go. The app scales to
  0 replicas only on Consumption+ no-traffic; with `minReplicas` unset the API
  can cold-start.

---

## 9. Redeploy

```bash
# Full redeploy (openssl/Docker not needed — builds happen on ACR)
./deploy.sh

# Or, explicit and reproducible:
API_TAG=build-ch8
az acr build --registry vorsyghtaacr1782424350 --platform linux/amd64 \
    -f Dockerfile -t vorsyghta-api:$API_TAG .
az acr build --registry vorsyghtaacr1782424350 --platform linux/amd64 \
    --file frontend/Dockerfile -t vorsyghta-web:$API_TAG frontend
# bump apiImageTag/webImageTag in infra/azure/main.parameters.json to $API_TAG
# then re-run the az deployment group create from §9.1
```

### 9.1 Infrastructure-only deploy (images unchanged)

```bash
PG=$(az keyvault secret show --vault-name vorsyghta-kv-alt --name postgres-admin-password --query value -o tsv)
VS=$(az keyvault secret show --vault-name vorsyghta-kv-alt --name vorsyghta-secret-key --query value -o tsv)
NV=$(az keyvault secret show --vault-name vorsyghta-kv-alt --name nvidia-api-key --query value -o tsv)
AC=$(az acr credential show -n vorsyghtaacr1782424350 --query "passwords[0].value" -o tsv)
RK=$(az redis list-keys -n vorsyghtaredis -g vorsyghta-rg-new --query primaryKey -o tsv)

az deployment group create --resource-group vorsyghta-rg-new \
    --template-file infra/azure/main.bicep \
    --parameters infra/azure/main.parameters.json \
    --parameters postgresAdminPassword="$PG" nvidiaApiKey="$NV" \
                  vorsyghtaSecretKey="$VS" acrPassword="$AC" redisPassword="$RK" \
    --name deploy-$(date +%s)
```

Always use a **unique** `--name` per deploy. `main` is a reserved default slot;
a still-running deployment named `main` blocks new ones with
`DeploymentActive`.

### 9.2 Database migrations

```bash
PG=$(az keyvault secret show --vault-name vorsyghta-kv-alt --name postgres-admin-password --query value -o tsv)
DATABASE_URL="postgresql://vorsyghta:${PG}@vorsyghtapg.postgres.database.azure.com:5432/vorsyghta?sslmode=require" \
    .venv/bin/python -m alembic upgrade head
```

Requires your source IP in the Postgres firewall. If the event store has already
auto-created `audit.events`, drop `audit.events` + `audit.snapshots` first (see
§5.1).

### 9.3 Verify

```bash
curl -s https://vorsyghtaapi.salmonfield-d5e1b484.eastus2.azurecontainerapps.io/ready | jq
# → {"status":"ready","checks":{"database":"ready","billing":"not_required",
#      "authentication":"configured","redis":"ready"}}
curl -s https://vorsyghtaweb.salmonfield-d5e1b484.eastus2.azurecontainerapps.io/ -o /dev/null -w '%{http_code}\n'
```

Probe `/ready` several times: a single `unavailable` can be a cold-start or a
transient connection spike, not a failure.

---

## 10. Cleanup / decommission

| Action | Command |
|---|---|
| Delete everything (RG-scoped) | `az group delete --name vorsyghta-rg-new --yes` |
| Stop only the apps | `az containerapp update -n vorsyghtaapi -g vorsyghta-rg-new --min-replicas 0 --max-replicas 0` (same for `vorsyghtaweb`) |
| Remove the workstation firewall rule | `az postgres flexible-server firewall-rule delete -g vorsyghta-rg-new --server-name vorsyghtapg --name LocalDeploy` |

`vorsyghta-rg-final` is empty and `vorsyghta-rg` still contains only the
orphaned ACA environment reference from the old VM-sandbox path — both can be
deleted once you're satisfied nothing references them.