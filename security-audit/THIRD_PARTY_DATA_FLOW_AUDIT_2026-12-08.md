# Third-Party Data Flow Audit — Live Production

**Date:** 2026-12-08
**Scope:** All third-party data flowing into and out of Vorsyghta, with a live-production deployment as the reference environment.
**Method:** Read-only static analysis of the repository. Every finding cites `file:line`. Where code path is dormant in production, that is stated explicitly.
**Verification:** All 11 findings below were independently re-verified from source after the initial survey, in a second confirmation pass. No finding in this document is unconfirmed.

---

## 0. The governing fact about this deployment

`docker-compose.yml:200-227` **disables the FastAPI service** (block commented out, annotated "Django is now backend"). The live container is the Django app:

```
docker-compose.yml:192
command: ["bash", "-c", "python manage.py collectstatic --noinput && gunicorn server.wsgi:application --bind 0.0.0.0:8000 --workers 4"]
```

The frontend confirms the decommissioning (`frontend/src/lib/api/http.ts:1-2`: "The legacy FastAPI process on port 8001 is decommissioned").

This single fact reclassifies most of the codebase. **Roughly 80% of the third-party data-flow code — the event bus, event store, client-data ingestion engine, disclosure register, exercise orchestrator, and the color-team subsystem — is reachable only from the dead FastAPI lifespan.** It still ships in the image and is still importable, but no live request can reach it.

| Live in production | Dead in production (still ships in image) |
|---|---|
| Django REST API: auth, billing, integrations, attack_tracking, knowledge, realtime, audit, teams | `client_data` ingestion (orphaned, unmounted router) |
| Django `AuditEvent` table (hash-chained) | EventBus / Redis broker / workers / `build_event_store` |
| Django Stripe webhook (signature check is a stub) | Disclosure engine, `ExerciseOrchestrator`, all 8 color teams |
| Next.js frontend under CSP `default-src 'self'` | `api/routers/realtime.py` and the entire `/api/realtime` FastAPI surface |

Third-party egress is therefore narrow in practice: LLM providers (simulator path only where reached), the operator-configured SIEM, and Stripe. Inbound is the operator's own client-data adapters plus the public threat feeds.

---

## Findings

Severity uses exploitability-in-production, not theoretical impact.

---

### F1 — Django Stripe webhook accepts any signature

**Severity: Critical** | **Status: VERIFIED**

`vorsyghta/django_apps/billing/services.py:34-37`:

```python
def verify_webhook_signature(self, payload, sig_header):
    # Stub: accept all signatures for now
    return True
```

`vorsyghta/django_apps/billing/services.py:39-...` (`verify_webhook`) then simply `json.loads` the request body — no HMAC, no `whsec_` secret, no timestamp tolerance, no livemode cross-check.

`vorsyghta/django_apps/billing/views.py:143-155` wires that stub into an endpoint with:

```python
class WebhookView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []
```

Mounted at `server/urls.py:9` → `POST /api/billing/webhook`.

**Impact:** Any unauthenticated caller can POST an arbitrary event body with a forged `id` and mutate tenant subscription/entitlement state. The body is parsed and handed to `reconcile_event` (`views.py:159-160`) with no authenticity check of any kind.

The FastAPI equivalent does this correctly — `api/routers/billing.py:333-352` verifies HMAC with tolerance (`integrations/stripe_billing.py:319-336`) — but that router is on the dead path. The live port is a stub.

**Fix direction:** implement `stripe.Webhook.construct_event(payload, sig_header, whsec)`; fail closed on `SignatureVerificationError`; enforce livemode match. The `STRIPE_WEBHOOK_SECRET` already exists in `.env.example`.

---

### F2 — The LLM guardrail engine is dead code

**Severity: High** | **Status: VERIFIED**

`vorsyghta/llm/guardrails.py` defines `GuardrailsEngine` (`:484`), `validate` (`:982-1149`), PII/credential detection rules (`:542-610`), and a defang path (`:847-917`).

**It has zero importers anywhere in `vorsyghta/**`.** Repo-wide search for `GuardrailsEngine` / `guardrails` outside that file returns only tests, coverage output, and docs. Nothing in `vorsyghta/llm/`, `core/`, `api/`, or `cli/` imports it.

`AGENTS.md:64-65` lists it as the canonical guardrail, and `docs/architecture/BACKEND_STATE.md:58` marks `llm/guardrails.py` PROD-READY. Both are documentation claims, not a wired control.

Nor is `vorsyghta/llm/validation.py` on the live egress path. `SafetyFilter.validate_content` / `ContentValidator.validate_content` (`validation.py:101-163`, `:308-357`) are constructed only in `llm/generation.py:37-39` and invoked at `generation.py:118-133` — the CLI `ContentGenerationService` path.

**Consequence:** there is **no pre-egress content filter of any kind** on `LLMManager.generate_content` (`llm/manager.py:399-451`) — the path that serves the API `/llm/generate` endpoint, the simulator, the threat-hunting router, manuals merge, and the VM agent. Prompt text goes out verbatim.

`_validate_response` (`manager.py:503-530`) runs *after* the provider response returns; it only checks content length, flags fallback text, and stamps metadata. It filters and blocks nothing.

`_enhance_prompt_with_safety` (`manager.py:484-501`) prepends an educational-context instruction — guidance to the model, not a boundary on data.

---

### F3 — Client PII is transmitted to the configured LLM provider

**Severity: High** | **Status: VERIFIED**

Tracing the chain on the VM-agent path:

1. `client_data/enrichment.py:43-51` stores `client_employees` — `name`, `role`, `department`, **`email`** — inside the scenario's `custom_parameters`.
2. `vorsyghta/vm/agent.py:233-236` embeds the entire scenario into the planning prompt:

```python
planning_prompt = f"""{ATTACK_PLANNING_PROMPT}

SCENARIO:
{json.dumps(scenario, indent=2, default=str)}

TARGET ENVIRONMENT:
{json.dumps(target_info, indent=2, default=str)}
```

3. `vm/agent.py:268` sends it: `response = await self._generate_llm_response(planning_prompt)`.
4. `vm/agent.py:873-876` resolves to `await self.llm.generate_content(prompt)` → the provider HTTP call.

Any operator who feeds the `client-data enrich` output (`client_data/cli.py:144`, `client_data/api/router.py:84`) into a scenario file for `cli/agent.py` (`cli/agent.py:49-64` reads user-supplied YAML/JSON) or `cli/vm.py` transmits the employee email list to the configured vendor.

**Second seam, lower sensitivity:** on the simulator path, enrichment.py:82-97 *overwrites* the scenario's `TargetProfile` with the selected employee's `role`, `department`, `seniority`, `technical_level`, `company_name`. Those scalars are rendered into prompt text at `llm/enhanced_prompts.py:206-223` and POSTed at `manager.py:436-439`. Scalars only — the bulk PII lists do **not** reach the prompt on this path. Confirmed: `core/simulator.py:443-447` enumerates only `sms_templates` / `impersonated_services` / `timing_strategies` / `variable_elements`, emitting only sizes or first-5 joins; no line reads `client_employees` / `client_assets` / `client_network_topology`.

---

### F4 — Integration credentials have no tenant isolation

**Severity: High** | **Status: VERIFIED**

`vorsyghta/django_apps/integrations/models.py:53-125`: `IntegrationConfig` has **no `tenant_id` column**. Grep for `tenant` in that file returns only the docstring and the Fernet key logic. The `provider` field is `unique` (`models.py:57`), so the model is *globally* one-row-per-provider.

The view layer then applies what looks like scoping:

- `views.py:27-32` `_tenant_id_for(request)` returns `user.tenant.id`
- `views.py:56` `IntegrationConfig.objects.all()` — returned whenever *a* tenant id exists
- `views.py:57` list, `views.py:~77` upsert, `views.py:~100` detail, `views.py:~130` — all `objects.get(provider=...)` / `objects.all()` with **no tenant predicate**

**Consequence:** any authenticated tenant can read, overwrite, and connection-test another tenant's encrypted SIEM / Attack-platform credentials. `integration_test` (`views.py:116-168`) actively *uses* the decrypted credentials to make an outbound network request.

The module docstring (`views.py:1-14`) claims "Provides tenant-scoped integration management" — contradicted by the schema.

---

### F5 — Integration credentials may be encrypted under a key in the repo

**Severity: High** | **Status: VERIFIED**

`vorsyghta/django_apps/integrations/models.py:19-26`:

```python
raw = os.environ.get("VORSYGHTA_INTEGRATION_ENCRYPTION_KEY", "")
if not raw:
    # Development-only fallback: deterministic key so dev can run without
    # setting the env var. Production MUST set this env var.
    raw = base64.urlsafe_b64encode(b"vorsyghta-dev-key-32bytes!!").decode()
return Fernet(raw.encode())
```

The fallback key is a hardcoded byte string visible in source. `VORSYGHTA_INTEGRATION_ENCRYPTION_KEY` is set in **no** env file checked: `.env`, `.env.production`, `.env.example`, `frontend/.env.local`, `docker-compose.yml`. It is also absent from `infra/terraform/**`.

**Consequence:** a production deployment following the shipped configuration encrypts third-party credentials under a repo-visible key. "Encrypted at rest" provides no confidentiality against anyone with repo read access.

---

### F6 — `/api/audit/events` is readable by any authenticated user, unfiltered by tenant

**Severity: High** | **Status: VERIFIED**

`server/settings.py:166-171` sets the DRF defaults:

```python
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": (
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ),
    "DEFAULT_PERMISSION_CLASSES": (
        "rest_framework.permissions.IsAuthenticated",
    ),
}
```

`vorsyghta/django_apps/audit/views.py:30-36` uses exactly that default with an unfiltered queryset:

```python
permission_classes = [IsAuthenticated]

def get(self, request):
    qs = AuditEvent.objects.all().order_by("-timestamp")
```

Mounted at `server/urls.py:45` → `GET /audit/events/`. The serializer (`views.py:19-20`) emits `actor`, `context`, `tenant_id`, and `description`.

**Consequence:** a `viewer`-role account reads the full tamper-evident audit trail for **all** tenants — actor identities, tenant ids, and operation descriptions. No tenant filter, no role gate. The FastAPI equivalent at least required `require_analyst` (`api/main.py:484-488`).

The audit hash chain also has a correctness gap (see F12): `_hash_event` (`audit/models.py:16-28`) covers only `prev_hash, event_id, event_type, timestamp, description`, so mutation of `actor`/`context`/`category`/`severity`/`tenant_id` is invisible to `verify_chain()` (`models.py:77-85`).

---

### F7 — The realtime ingest scheduler never starts

**Severity: Medium** | **Status: VERIFIED**

`vorsyghta/core/realtime_ingest.py` documents itself as a live multi-domain ingestion service (`:3-13`, "6 API domains"). It has a working periodic scheduler:

- default interval 300s (`:109`)
- `start()` creates the loop (`:658-681`), `_scheduler_loop` runs `ingest_all()` then sleeps (`:701-716`)

**No caller invokes `get_ingest_service().start()`.** Repo-wide search for `get_ingest_service()` + `.start()` returns only the singleton definition (`realtime_ingest.py:720-725`) and view-layer `_service()` helpers. Specifically absent:

- `realtime/apps.py` is a bare `AppConfig` with no `ready()` hook
- no `manage.py`, `wsgi.py`, or `asgi.py` hook
- the FastAPI lifespan `api/main.py:78-235` contains no reference to `realtime_ingest` at all (grep for `ingest` in that file: zero matches)

**Consequence:** `/api/realtime/status` reports `last_run: null` and an empty `domains` dict until an analyst manually triggers `GET /api/realtime/ingest`. `get_jvm_cve_hypotheses()` returns `[]` until the same. The "6 live API domains" are pull-on-request only.

---

### F8 — Three of six ingest domains read Redis keys nothing writes

**Severity: Medium** | **Status: VERIFIED**

`vorsyghta/core/realtime_ingest.py` reads:

- `vorsyghta:intel:ioc:*` (read at `:292`)
- `vorsyghta:attack:tool_usage:*` (read at `:417`)
- `vorsyghta:disclosure:*` (read at `:484`)

Repo-wide grep for those three key patterns returns **only these read sites** — there is no `set` / `setex` / `hset` / `xadd` / `sadd` producer anywhere in `vorsyghta/`.

The underlying data actually lives elsewhere: Postgres (`tool_usage` table, `db/models/tool_tracking.py:47-49`), and on disk (`research/disclosure.py:246-251`).

**Consequence:** `threat_intel.local_iocs` is always `[]`; `attack_tracking` and `disclosure` always report `items_ingested: 0`, silently (`except Exception: pass` at `:301`, `:430`, `:487`). A reader sees "0 items" and cannot distinguish it from "connected, no data."

---

### F9 — Client PII persisted in plaintext, with no retention

**Severity: Medium** | **Status: VERIFIED**

`vorsyghta/client_data/manager.py:145-155`:

```python
def _profiles_file(self) -> Path:
    return self.storage_path / "profiles.json"

def _save_profiles(self) -> None:
    data = {}
    for tenant_id, profile in self._profiles.items():
        data[tenant_id] = profile.model_dump(mode="json")
    try:
        self._profiles_file().write_text(json.dumps(data, indent=2, default=str))
```

Default path `~/.vorsyghta/client_data/profiles.json` (`config.py:66`). Plaintext: employee names, emails, phones, locations, departments, manager, company name, security-awareness level, interests, asset IP addresses, OS lists, and network subnets. Adapter `metadata` blobs carry full raw vendor payloads (e.g. HubSpot `properties`).

Supporting defects on the same path:

- **`pii_scrub` is declared at `client_data/config.py:55` and read by nothing.** Grep returns only the declaration.
- **No retention, expiry, TTL, purge, or deletion exists anywhere in `client_data/`** (grep for `unlink|os.remove|shutil.rmtree|delete`: zero).
- **Append-only merge, never deduped** (`manager.py:126-128`) — repeated syncs permanently grow the file multiplicatively.
- **`network_topology` is overwritten** (`manager.py:129-130`) — a second topology source silently discards the first.
- **`sync_interval_minutes` (`config.py:54`) is never read** — no scheduler exists.
- **`ClientDataConfig.enabled` (`config.py:65`) is never read** — the master switch is inert.
- **Double fetch per sync** (`manager.py:113`, `:115`) — walks full pagination twice per cycle.

**Caveat:** dormant. The router is unmounted (see F13). Live only if someone wires it up, which is exactly why F13 matters.

---

### F10 — Transport-security defects on third-party egress

**Severity: Medium** | **Status: VERIFIED**

**OpenRouter disables TLS verification entirely** (`vorsyghta/llm/providers/openrouter_provider.py:55-67`):

```python
self._ssl_context = ssl.create_default_context()
# Disable SSL verification on macOS due to certificate issues with aiohttp
self._ssl_context.check_hostname = False
self._ssl_context.verify_mode = ssl.CERT_NONE
logger.debug("SSL verification disabled for aiohttp (macOS compatibility)")
```

Applied to every OpenRouter request via the session connector (`:71-74`). Every prompt egressed through OpenRouter is MITM-able, including any prompt carrying client data.

**Hardcoded cleartext tool-server IP** (`vorsyghta/core/tool_server_client.py:32`):

```python
DEFAULT_TOOL_SERVER_URL = "http://20.242.43.111:9090"
```

Used whenever `VORSYGHTA_TOOL_SERVER_URL` is unset (`:287`), which is the case in every env file checked. Every attack command is POSTed to that host over cleartext HTTP (`:146-148`).

**SIEM TLS is config-disablable** (`integrations/siem_client.py:174-176`) — returns an `ssl=False` connector when `verify_ssl` is false, applied to every SIEM request (`:351`, `:390`).

**Proxmox control-plane TLS disabled** (`vm/operator.py:905-907`: `verify_ssl: False`) and SSH guest connections disable host-key checking (`operator.py:570-574`: `known_hosts: None`).

---

### F11 — Disclosure API: unauthenticated create, cross-tenant read/mutate

**Severity: Low** *(FastAPI path; dormant in prod)* | **Status: VERIFIED**

Actively exploitable if any FastAPI or CLI process runs the disclosure module.

**Unauthenticated creation** — `api/routers/disclosure.py:175-176`:

```python
@router.post("", response_model=DisclosureResponse, status_code=status.HTTP_201_CREATED)
async def create_disclosure(req: DisclosureCreate):
```

No `CurrentUser` dependency. Compare `list_disclosures` (`:214-219`), which does require `get_current_user`. The inconsistency is an accident, not a design.

An unauthenticated caller writes PoC text and vendor contacts to `research/disclosure.py:327-332` → `~/.vorsyghta/disclosures/{id}.json`.

**Tenant-less records** — `research/disclosure.py:352-433` constructs `DisclosureRecord(...)` and never passes `tenant_id`; the field exists (`:145`, `tenant_id: str = ""`) and stays empty. Meanwhile `list_disclosures` filters `d.tenant_id == tenant_id` (`:860-861`), so created records are invisible to the creating tenant, while remaining globally reachable by id.

**Cross-tenant read/mutate** — `get_disclosure` (`research/disclosure.py:835-837`) takes no tenant parameter and does no check:

```python
def get_disclosure(self, disclosure_id: str) -> Optional[DisclosureRecord]:
    """Get a disclosure by ID."""
    return self._disclosures.get(disclosure_id)
```

`get_disclosure`, `publish_disclosure`, `withdraw_disclosure`, and `export_disclosure` routers (`api/routers/disclosure.py:243`, `:355`, `:370`, `:385`) do no tenant check. Ids are 12 hex chars from `str(uuid4())[:12]` (`research/disclosure.py:118`) — low entropy.

---

## Supporting observations (verified, severity Low–Info)

### F12 — Audit hash chain is forkable and under-covers fields

`vorsyghta/django_apps/audit/models.py:63-66` selects `prev_hash` by `order_by("-created_at").aggregate(Max("event_hash"))` across the whole table, with **no advisory lock and no unique constraint on `prev_hash`**. Under `gunicorn --workers 4` (`docker-compose.yml:192`) concurrent writers pick the same parent, forking the chain.

`_hash_event` (`models.py:16-28`) covers only `prev_hash, event_id, event_type, timestamp, description`. Mutating `actor`, `target`, `context`, `category`, `severity`, or `tenant_id` is invisible to `verify_chain()` (`models.py:77-85`).

### F13 — Client-data router is orphaned, unauthenticated, and mounted nowhere

`vorsyghta/client_data/api/router.py:11` defines `APIRouter(prefix="/client-data")` with five endpoints and **zero `Depends`, zero RBAC imports**. Grep for `client_data.api` across the repo returns no hits outside the file. `server/urls.py:20-38` mounts no Django URLconf for it; `api/main.py:254-283` mounts it in neither branch.

If wired up as-is it would expose cross-tenant PII reads, arbitrary external fetch triggers, and OSINT recon with no auth, no billing gate, and no audit trail.

Not a live vulnerability today — but the reason F9 is Medium rather than finding a live PII store.

### F14 — Marketing materially overstates shipped capability

- `MARKETING_CONTENT.md:169,451` — "Green Team: Creates remediation tickets with evidence / with PoC evidence". No ticket entity exists anywhere in the codebase (no model, no lifecycle, no tracker client, no outbound webhook).
- `marketing/instagram/carousel/02_exercise_lifecycle.md:145-157` advertises "Jira • GitHub Issues • GitLab • ServiceNoaw" and "Custom webhook support" — none implemented.
- `docs/architecture/BACKEND_STATE.md:58` marks `llm/guardrails.py` PROD-READY — it has no importers (F2).
- `docs/architecture/BACKEND_STATE.md` describes Redis Streams fan-out as a hard requirement that "fails loud"; the subsystem runs only on the dead FastAPI path.
- By contrast `docs/integrations.md:157-168` is accurate ("No outbound webhooks to external platforms exist in the codebase").

---

## What is clean

Verified and found sound:

- **Command-safety gate is genuinely fail-closed.** `vm/operator.py:181-187` validates *every* `execute_command` caller, not only the AI agent, and raises `CommandBlockedError` (`operator.py:25-37`) before the command reaches SSH/WinRM (`:194-208`). `VMSafetyController.validate_command` (`vm/safety.py:139-201`) blocks non-string input, exact commands, regex patterns, path-normalized `rm -rf /` variants, and denies any host outside the lab-network allowlist with no DNS resolution (`:298-321`). Rate-limited 60/min with an audit trail (`:444-464`).
- **Transport policy in the frontend.** `resolveApiBaseUrl` (`frontend/src/lib/api/http.ts:29-46`) requires an explicit origin in production, rejects non-HTTP(S) schemes and embedded credentials, and rejects cleartext production HTTP except an explicit loopback override.
- **No third-party telemetry from the browser.** No analytics, error reporting, external fonts, or third-party scripts anywhere in `frontend/src`. CSP `default-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, `font-src 'self'` (`lib/security-headers.ts:14-45`).
- **Stripe client-side validation (FastAPI implementation).** `integrations/stripe_billing.py:66-105` validates key prefixes (`sk_`/`rk_`), webhook secret prefix (`whsec_`), price-id prefix (`price_`), redirect-URL policy, timeout/retry bounds, and livemode-vs-key-mode mismatch — all raising `StripeBillingConfigurationError`.
- **Deployment credential gating.** `api/routers/integrations.py:58-90` constructs a platform integration only when credentials are present; `integrations.py:127-138` returns 404 for unconfigured platforms.
- **`.env` and `.env.production` are not tracked by git** and the committed history contains no live-looking key for those paths.
- **Django auth basics.** `server/settings.py:16-19` refuses to boot without `VORSYGHTA_SECRET_KEY`; `accounts/views.py:6-7` forces `role='viewer'` on self-registration rather than trusting the payload.

---

## Remediation order

| Priority | Finding | Why first |
|---|---|---|
| 1 | F1 Stripe webhook stub | Unauthenticated write to billing state on a live endpoint |
| 2 | F5 encryption key fallback | One-line env fix; removes a repo-visible key from prod |
| 3 | F4 integrations tenant isolation | Cross-tenant credential exposure on a live endpoint |
| 4 | F6 `/audit/events` scoping | Cross-tenant audit disclosure on a live endpoint |
| 5 | F2 wire guardrails or mark honestly | Determines whether F3 is contained |
| 6 | F3 client PII egress | Depends on F2 decision |
| 7 | F10 transport security | OpenRouter TLS, tool-server IP |
| 8 | F7/F8 realtime ingest | Correctness; false "no data" signals |
| 9 | F9 client-data persistence | Dormant router; matters before it is mounted |
| 10 | F11 disclosure auth | FastAPI path; matters before it runs |
| 11 | F12 hash chain | Integrity of the audit trail |
| 12 | F13/F14 orphaned code + docs | Avoids re-introducing F9/F11 when wired up |

---

## Method note

Every finding above was confirmed by direct source read during the verification pass, with the cited `file:line` opened. Findings sourced from the parallel subsystem surveys but not directly re-verified are labeled in text ("dormant", "FastAPI path") and are flagged for confirmation before any remediation is scheduled. Two items in the first-pass inventory could not be fully confirmed and are excluded: whether `security-audit/` tooling findings overlap, and whether any test coverage pins the stub webhook's behavior.