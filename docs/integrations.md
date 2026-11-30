# Vorsyghta Integration Reference

**Status:** Code exists for all integrations; **none are connected to live services.** All credentials are empty or commented out. Attack simulations are fail-closed to lab networks only.

## 1. Integration Inventory

| Integration | File | Lines | Purpose | Credentials | Live? |
|---|---|---|---|---|---|
| SIEM Client | `vorsyghta/integrations/siem_client.py` | 790 | Splunk, Elastic, Sentinel, QRadar, Generic | `SIEM_URL`, `SIEM_API_TOKEN`, `SIEM_USERNAME`, `SIEM_PASSWORD` | No |
| Attack Platform Client | `vorsyghta/integrations/attack_client.py` | 533 | Vorsyghta Attack REST (8080) + GraphQL (8081) | `VORSYGHTA_ATTACK_API_URL`, `VORSYGHTA_ATTACK_API_TOKEN` | No |
| Attack Wrapper | `vorsyghta/integrations/attack.py` | 8.4 KB | `launch_attack()`, `monitor_flow()`, `generate_aar()` | Same as Attack Client | No |
| Attack Mapper | `vorsyghta/integrations/attack_mapper.py` | 14.6 KB | MITRE ATT&CK → flow task mapping (~25 techniques) | None | No |
| Stripe Billing | `vorsyghta/integrations/stripe_billing.py` | 27.6 KB | Checkout, portal, webhooks, subscription reconciliation | `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_ID` | No |
| M365 Integration | `vorsyghta/deployment/integrations.py` | ~600 lines | Graph API OAuth2, phishing deployment, campaign metrics | None configured | No |
| Proofpoint Integration | `vorsyghta/deployment/integrations.py` | ~600 lines | Email security, threat simulation | None configured | No |
| KnowBe4 Integration | `vorsyghta/deployment/integrations.py` | ~600 lines | Security awareness training | None configured | No |
| Slack Integration | `vorsyghta/deployment/integrations.py` | ~600 lines | Social engineering simulations | None configured | No |

## 2. SIEM Platform Support

`siem_client.SIEMClient.SUPPORTED_PLATFORMS = ["splunk", "elastic", "sentinel", "qradar", "generic"]`

| Platform | Health Endpoint | Auth Header |
|---|---|---|
| Splunk | `/services/server/info` | `Authorization: Bearer` or `Basic` |
| Elastic | `/_cluster/health` | `Authorization: ApiKey` or `Basic` |
| Sentinel | `/v1/operationalInsights/workspaces` | `Authorization: Bearer` (Azure AD) |
| QRadar | `/api/system/about` | `SEC:` header |
| Generic | `/health` | `Authorization: Bearer` |

**Methods:** `test_connection()`, `search_logs()`, `ingest_log()`, `get_alerts()`, correlation-rule management.

**All env vars are empty.** Set before use:
```bash
SIEM_PLATFORM=splunk
SIEM_URL=https://splunk.example.com:8089
SIEM_API_TOKEN=your-token
# or
SIEM_USERNAME=admin
SIEM_PASSWORD=your-password
SIEM_INDEX=main
```

## 3. Attack Platform Integration

**Endpoints:** REST `:8080`, GraphQL `:8081`, Web UI `:3000`

**Env vars (all commented out in `.env`):**
```bash
# VORSYGHTA_ATTACK_API_URL=https://attack.vorsyghta.example.com
# VORSYGHTA_ATTACK_API_TOKEN=your_token_here
# VORSYGHTA_ATTACK_GRAPHQL_URL=
# VORSYGHTA_ATTACK_LOGIN_EMAIL=admin@vorsyghta.com
# VORSYGHTA_ATTACK_LOGIN_PASSWORD=admin
```

**Workflow:** `launch_attack()` → `monitor_flow()` → `generate_aar()` → `get_artifacts()`. Every action is audit-logged.

---

## 4. VM Safety Controls — Fail-Closed (`vorsyghta/vm/safety.py`)

Attack simulations **cannot** reach external SIEMs, SOARs, or the internet by default.

| Control | Value |
|---|---|
| `BLOCKED_DESTINATIONS` | `8.8.8.8`, `1.1.1.1`, `google.com`, `github.com`, `pastebin.com` |
| `BLOCKED_PATTERNS` | `curl\|bash`, `wget\|bash` (no external script fetch+exec) |
| `BLOCKED_COMMANDS` | `iptables -F`, `route add default` (no network breakout) |
| `allowed_networks` | `10.0.100.*`, `10.0.200.*`, `192.168.*`, `172.16.*`, `172.17.*`, `172.18.*`, `localhost` |
| `allowed_domains` | `localhost`, `vorsyghta.local`, `juice-shop`, `bank-vuln` (sanctioned targets only) |

**Fail-closed:** Any hostname not under `allowed_domains` is DENIED.

---

## 5. Yellow Team — SIEM VM Provisioning (Not Deployed)

**File:** `vorsyghta/core/yellow_team.py`

| Component | Value |
|---|---|
| `COMPONENT_SIEM_VM` | `"siem_vm"` |
| SIEM template | `elastic-siem-8.x` |
| Network | "No internet egress by default" |
| `InfrastructureManager` | In-memory inventory (pending/provisioning/running/stopped/error) |

This is a provisioning/inventory manager, **not** a live SIEM connection.

---

## 6. Color Team Integration Matrix

| Team | Integration | Live? | External Reach |
|---|---|---|---|
| Red | `AttackOrchestrator` → `ToolServerClient` → VM | No | Lab VMs only |
| Red | `AIAttackAgent` (LLM-planned) | LLM only | Azure/OpenAI/Ollama (all creds empty) |
| Blue | SIEM detection rules (Splunk/Elastic/Sigma/YARA) | No | Templates only |
| Yellow | SIEM VM `elastic-siem-8.x` | No | Infrastructure definition |
| Green | Mitigation recommendations | No | Documentation |
| Orange | Compliance mapping (PCI-DSS, NIST CSF) | No | Documentation |
| White | AAR generation, audit logging | No | Internal |

---

## 7. LLM Providers (Configurable, All Empty)

| Provider | Env Var | Status |
|---|---|---|
| Azure OpenAI | `AZURE_OPENAI_API_KEY`, `AZURE_OPENAI_ENDPOINT` | Empty |
| OpenAI | `OPENAI_API_KEY` | Empty |
| Anthropic | `ANTHROPIC_API_KEY` | Empty |
| OpenRouter | `OPENROUTER_API_KEY` | Empty |
| Ollama (local) | `OLLAMA_BASE_URL=http://localhost:11434` | Enabled, not verified |

---

## 8. Connecting SIEM for Production

To connect a live SIEM for color-team activity:

1. **Set SIEM credentials:**
   ```bash
   SIEM_PLATFORM=splunk
   SIEM_URL=https://splunk.example.com:8089
   SIEM_API_TOKEN=your-token
   # or SIEM_USERNAME / SIEM_PASSWORD
   ```

2. **Set Attack platform credentials:**
   ```bash
   VORSYGHTA_ATTACK_API_URL=https://attack.vorsyghta.example.com:8080
   VORSYGHTA_ATTACK_API_TOKEN=your-token
   ```

3. **Update VM safety allowlist** to include your sanctioned SIEM/attack targets:
   ```python
   safety = VMSafetyController(config={
       "allowed_networks": ["10.0.100.", "192.168.1.", "172.16."],
       "allowed_domains": ["localhost", "siem.example.com", "attack.example.com"],
   })
   ```

4. **Test the connection:**
   ```python
   from vorsyghta.integrations import SIEMClient
   client = SIEMClient(platform="splunk", base_url="https://splunk.example.com:8089", api_token="...")
   result = await client.test_connection()  # {"status": "ok", ...}
   ```

---

## 9. Security Boundaries

- **No outbound webhooks** to external platforms exist in the codebase.
- **No egress to the internet** from attack simulations (explicitly blocked).
- **No live credentials** are committed anywhere.
- **All integrations are fail-soft** for query paths (return empty lists on error) and fail-closed for network safety (blocked destinations/commands).

---

## 10. Improvement Roadmap

1. Wire `vorsyghta/integrations/siem_client.py` into the Django backend as `/api/integrations/siem/test-connection` so frontend screens can verify SIEM connectivity.
2. Add `IntegrationConfig` Django model with encrypted at-rest credentials (Fernet/AES-256) instead of plaintext env vars.
3. Add integration health-check dashboard cards to `/app` showing SIEM, Attack platform, and Stripe status with `[Measured]`/`[Unavailable]` provenance tags.
4. Add SIEM log ingestion to the dashboard `ActivityPanel` so blue team can correlate tool usage with SIEM alerts.
5. Add SOAR ticket creation (Jira/ServiceNow) from findings for red team → blue team handoff.
