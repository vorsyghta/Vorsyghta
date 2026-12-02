# Vorsyghta - Current State Document

**Generated:** 2026-12-01
**Source:** Codebase inspection of `vorsyghta/`, `frontend/`, `docs/architecture/`, `scripts/`, `docker/`, `templates/`
**Scope:** The Vorsyghta agentic cyber ops harness - color-team orchestration platform

---

## 1. Summary

Vorsyghta is a color-team orchestration platform that simulates adversaries (Red), defends with evidence (Blue), correlates gaps (Purple), and scores/evaluates (Black/White), with supporting teams (Yellow, Green, Orange). A single exercise runs all teams in sequence through a shared **event bus**, producing an `ExerciseResult` with red stages, blue alerts, AAR, and black-team scorecard.

**Bottom line:** Red and Blue are individually "Complete" / "Implemented" but they do **not** yet form a measured red→blue→purple loop. Attack events are not reliably persisted or published across process boundaries; there is no long-running defensive service; no `blue-team engage`; no standalone black-team scorer. The platform functions as a single-process exercise orchestrator, not yet as an autonomous multi-agent system.

---

## 2. Architecture & Core Components

### 2.1 Exercise Orchestrator

**File:** `vorsyghta/core/exercise_orchestrator.py`

- `ExerciseOrchestrator(tenant_id, event_bus=None, llm_provider=None)` - builds `EventBus()` if not injected; subscribes `_blue_team_handler` to `RED_TEAM_ATTACK_STAGE`
- `run_exercise(scenario, teams, exercise_id)`:
  1. `_ensure_event_store()` - lazily attaches durable store (best-effort, swallowed exception)
  2. Yellow provisions infra → White approves ROE (abort if denied) → Red runs → Blue runs → Purple → Black → Green → Orange → Yellow teardown
- Team order is hardcoded in `run_exercise`; no dynamic team graph
- `ExerciseResult` dataclass holds: exercise_id, tenant_id, scenario_name, start/end time, status, red_team_stages, blue_team_alerts, aar, score, white/yellow/green/orange team reports, errors

### 2.2 Event Bus

**File:** `vorsyghta/core/event_bus.py`

- `EventBus` - in-process async pub/sub, one instance per application, shared across color teams
- `subscribe(event_type, handler)` / `publish(event)` / `attach_event_store(store)`
- Handlers can be sync or async; delivered concurrently via `asyncio.gather`
- Optional persistence: if `event_store` attached, each event is persisted via `BusEventToEventAdapter` before handler delivery
- **Critical gap:** `ExerciseOrchestrator.__init__` creates `EventBus()` with **no event store**. `_ensure_event_store()` lazily attaches one via `build_event_store()` on first exercise, but persistence failures are swallowed.

### 2.3 Event Types

**File:** `vorsyghta/core/event_types.py`

`EventType` enum + `BusEvent` base + typed events:
- `RedTeamAttackStageEvent`, `BlueTeamAlertEvent`, `BlueTeamHuntEvent`, `BlueTeamIncidentCreatedEvent`
- `WhiteTeamROECheckEvent`, `WhiteTeamROEViolationEvent`
- `YellowTeamEnvReadyEvent`
- `GreenTeamTrainingAssignedEvent`
- `OrangeTeamComplianceGapEvent`
- Purple AAR and black `BLACK_TEAM_SCORE` events

### 2.4 Event Store Port

**File:** `vorsyghta/core/contracts/event_store_port.py`

- `EventStorePort` protocol (append-only, replayable)
- `InMemoryEventStore` - non-durable, per-aggregate list
- `SqliteEventStore` - durable single-node, aiosqlite-backed
- `build_event_store(database_url)` factory: Postgres URL → `PostgresEventStore`; sqlite path → `SqliteEventStore`; otherwise `InMemoryEventStore`
- `PostgresEventStore.create()` initializes schema itself

---

## 3. Color Teams Status

| Team | Role | Status | Implementation | Key gaps |
|------|------|--------|----------------|----------|
| **Red** | Offense — adaptive MITRE ATT&CK attacks | Implemented / Complete | `vorsyghta/cli/red_team.py`, `vorsyghta/vm/agent.py` (`AIAttackAgent`), `vorsyghta/db/models/red_team.py` | ~20 `except Exception` swallows in `cli/red_team.py`; no event-bus publishing of attack stages for Blue/Purple |
| **Blue** | Defense — detect/correlate/respond | Implemented / Complete | `vorsyghta/cli/blue_team.py`, `vorsyghta/defense/blue_team/` (8 modules: SIEM, IDS, EDR, IR, hunting, logs, triage, forensics), `EDRAgent`, `vorsyghta/db/models/blue_team.py` | `BlueTeamBusIntegration` only created lazily inside `_run_red_team`; SIEM doesn't feed IDS; no `blue-team engage` command; incident response is stub |
| **Purple** | Integration — red→blue gap analysis + AAR | Partial | `vorsyghta/core/aar_generator.py`, orchestrator `_run_purple`/AAR phase | `vorsyghta/cli/purple_team.py` missing; `vorsyghta/agents/purple_team_agent.py` missing; config-only |
| **Yellow** | Builders/Infra — sandbox provisioning, hardening | Implemented | `vorsyghta/core/yellow_team.py` (InfrastructureManager), `vorsyghta/db/models/yellow_team.py` | |
| **Green** | Remediation/Automation — findings→fixes | Partial | `vorsyghta/core/green_team.py` (TrainingAwarenessEngine) | Remediation engine Planned, not built |
| **White** | Governance/Referee — RoE, ethics, halt | Implemented | `vorsyghta/core/white_team.py` (WhiteTeamCoordinator), `vorsyghta/db/models/white_team.py` | |
| **Black** | Observation/Evaluation — scoring, AAR scorecard | Partial | `vorsyghta/core/evaluation_engine.py` (EvaluationEngine), orchestrator `_run_black_team`, event `BLACK_TEAM_SCORE` | Dedicated `black_team.py` CLI/agent Planned; scoring in-memory, not standalone service |
| **Orange** | Code review / attack-surface governance | Partial | `vorsyghta/core/orange_team.py`, SAST integrations | Pre-release code review advisor; RBAC perms planned not wired |

---

## 4. Functional Teams Status

| Team | Role | Status | Implementation |
|------|------|--------|----------------|
| SOC | 24/7 alert triage over event store | Partial | `vorsyghta/defense/blue_team/alert_triage.py`, `siem_client` |
| DFIR | Forensics & incident response, chain-of-custody | Implemented | `vorsyghta/defense/blue_team/incident_response.py`, `forensics.py` |
| Vulnerability Management | Scan orchestration, crash triage, disclosure | Implemented | `vorsyghta/research/crash_pipeline.py`, `vuln_report.py`, `disclosure.py` |
| SecOps / DevSecOps | Tooling/pipelines, detection-as-code | Implemented | `vorsyghta/analytics/detection_rules/` (sigma/splunk/elastic/sentinel) |
| AppSec | Real SAST + LLM enrichment (feeds Orange) | Partial | `vorsyghta/core/orange_team.py`, SAST integrations |
| CloudSec | — | Not implemented | No dedicated module |
| IAM | — | Not implemented | No dedicated module |
| GRC | — | Not implemented | No dedicated module |
| Threat Intel | — | Not implemented | `intelligence/` docs exist but no dedicated functional team module |

---

## 5. Redis Broker & Workers (Not Wired)

**File:** `vorsyghta/core/broker/redis_broker.py`

- `RedisStreamsBroker` - `publish(topic, event)` → `XADD`; `stream(topic, group, consumer)` → `XREADGROUP` with consumer groups
- `encode_event`/`decode_event` via `BusEvent.to_dict()`/`from_dict`
- **Not wired** into the API or CLI process lifecycle; no consumer startup/shutdown

**File:** `vorsyghta/core/worker/teams.py`

- `create_red_worker`, `create_blue_worker`, `create_purple_worker`, `create_white_worker`, `create_black_worker`, `create_yellow_worker`, `create_green_worker`, `create_orange_worker`
- `create_all_workers(broker)` builds one `TeamWorker` per color team
- **Not invoked anywhere** in the API or CLI entry points

**File:** `vorsyghta/defense/blue_team/bus_integration.py`

- `BlueTeamBusIntegration` - wires SIEM simulator, IDS detector, EDR agent, alert triage, incident response to the bus
- `register()` subscribes handlers for `RED_TEAM_ATTACK_STAGE`, `ALERT_GENERATED`, etc.
- `_forward_alert()` forwards to real SIEM via `SIEMClient` when credentials configured
- **Instantiated lazily only inside `_run_red_team`**, never as a standalone service

---

## 6. Red Team — AI Attack Agent

**File:** `vorsyghta/vm/agent.py`

- `AIAttackAgent(llm_manager, vm_operator, safety_controller=None, config=None, audit_sink=None)`
- `_resolve_llm`: prefers pydantic-ai provider (Azure gpt-4o in production) via `llm_manager.get_provider("pydantic_ai")`; falls back to manager itself
- `_emit_audit(event_type, **fields)`: typed audit event to sink + in-memory `audit_events` trail (command executed, command blocked, step completed)
- System prompt `ATTACK_PLANNING_PROMPT`: ReAct-style loop, MITRE ATT&CK classification, lab-only, cleanup/evidence collection
- VM tools: nmap, masscan, metasploit, hydra, hashcat, impacket, crackmapexec, sqlmap, nikto, proxychains, ssh
- Methods: `plan_attack(scenario, target_info)`, `execute_attack(plan, attacker_vm, target_vms)`

**File:** `vorsyghta/core/simulator.py`

- `Simulator` - core threat simulation engine used by orchestrator's red team phase
- `execute_simulation(scenario)` → `SimulationResult` with stages (technique_id, tactic, content, metadata)

---

## 7. VM Safety & Execution Boundary

**File:** `vorsyghta/vm/operator.py`

- `VMOperator` - fail-closed gate in `execute_command()`: `VMSafetyController.validate_command()` blocks destructive ops, pipe-to-shell, external C2
- `CommandBlockedError` raised on rejection
- Hypervisors: `DockerHypervisor`, `ProxmoxHypervisor`, `LibvirtHypervisor` (all extend `BaseHypervisor`)

**File:** `vorsyghta/vm/safety.py`

- `VMSafetyController` - lab-network allowlist, external-destination denylist, emergency stop
- `AttackScopeValidator`: allowed targets, allowed techniques, excluded systems, time window
- `is_target_in_scope`, `is_technique_allowed`, `is_within_time_window`

---

## 8. LLM Stack

**File:** `vorsyghta/llm/manager.py`

- `LLMManager` - multi-provider: Azure OpenAI, OpenRouter, Anthropic, Ollama, NVIDIA, DeepSeek, pydantic-ai, HuggingFace, LlamaCpp
- `_autoload_config()`: loads `.env` + `llm:` block from `config.yaml`
- Azure Key Vault resolution for production secrets
- `self.provider` is always a concrete `BaseLLMProvider`, never a dict

**Providers** (`vorsyghta/llm/providers/`): `openai_provider.py`, `anthropic_provider.py`, `openrouter_provider.py`, `ollama_provider.py`, `azure_provider.py`, `pydantic_ai_provider.py`, `deepseek_provider.py`, `nvidia_provider.py`, plus `local_base.py` and `base.py` (`BaseLLMProvider`, `LLMResponse`)

**File:** `vorsyghta/llm/guardrails.py`

- `GuardrailsEngine` - `MAX_TEXT_LENGTH=50KB`, `REGEX_TIMEOUT_SECONDS=0.1` (ReDoS protection), circuit breaker (`MAX_VALIDATOR_FAILURES=5`), rate limiter (per-user + global)
- `Severity`/`Action`/`ViolationType` enums; `Rule`, `RuleMatch`, `ValidationResult` dataclasses
- PII defanging, injection detection, unsafe tool-use blocking

---

## 9. Sanctioned Targets (lab-only)

| Target | Image | File | Purpose |
|--------|-------|------|---------|
| OWASP Juice Shop | — | `docker/targets/juice-shop.yml` | Web app pentest, ~100 documented challenges |
| Altoro Mutual (bank-vuln) | `eystsen/altoro:latest` | `docker/targets/bank-vuln.yml` | Vulnerable banking app (IBM/Watchfire), SQLi/XSS/auth bypass |

**Harness:** `scripts/run_sanctioned_target.sh` — default target `bank-vuln`; `--attack` runs `vorsyghta red-team attack -s templates/sanctioned_targets/bank_vuln_web_pentest.yaml -t http://bank-vuln:8080 -o findings.json`

**Bank scenario** (`templates/sanctioned_targets/bank_vuln_web_pentest.yaml`):
- MITRE techniques: T1595, T1595.001, T1592, T1046, T1082, T1083, T1190, T1504.003, T1110
- Expected CVEs/ground truth: CWE-89 SQLi, CWE-79 XSS, CWE-22 Path Traversal, CWE-287 Improper Auth, CWE-639 IDOR, CWE-352 CSRF, CWE-200 Info Exposure, CWE-362 Race Condition
- Reporting target: >70% recall for Critical/High against expected CWEs

All targets carry `com.vorsyghta.role=sanctioned-target` label for `VMSafetyController` distinction from production surfaces.

---

## 10. API & CLI Surface

**API** (`vorsyghta/api/routers/exercise.py`):
- Module-level `_event_bus = EventBus()` (no store), `_orchestrators` dict per tenant, `_completed_exercises` dict
- `POST /exercises/run` - runs exercise, returns `ExerciseRunResponse` with `is_real_ai` flag
- `GET /exercises/{id}`, `GET /exercises/`, `POST /{id}/aar`, `GET /{id}/score`
- `GET /auth/me` - returns `CurrentUser` (user_id, tenant_id, role, email, is_verified, onboarding_complete)
- `POST /auth/update-role` - updates user role (viewer/analyst/pilot_sponsor/admin)

**CLI:**
- `vorsyghta red-team attack|status|report|steer|stop|list|search|health`
- `vorsyghta blue-team siem|ids|edr|ir|hunt|logs|triage|forensics`
- `vorsyghta purple-team coordinate|aar` (planned, not implemented)
- `vorsyghta black-team observe|evaluate` (planned, not implemented)

**Frontend** (Next.js, `frontend/src/`):
- `/app/profile` - user identity (username, role, tenant, email, verified, onboarding) + role update + sign-out
- `/app/settings/billing` - subscription state via Stripe
- `/app/exercises`, `/app/findings`, `/app/intelligence`, `/app/disclosures`, `/app/templates`, `/app/environments`
- Onboarding: profile → use-cases → environments → review → activate
- Role enum: `admin`, `analyst`, `viewer`, `pilot_sponsor`

---

## 11. Known Gaps & Limitations

### Critical (blocks autonomy)
1. **No event store attached by default** - `EventBus()` created with no store; persistence is best-effort and silently skipped
2. **Redis broker not wired** - `RedisStreamsBroker` + `create_all_workers` exist but are never started in API/CLI; teams cannot communicate across processes
3. **Blue integration is lazy** - `BlueTeamBusIntegration` only created inside `_run_red_team`, not as a long-running defensive service
4. **No `blue-team engage`** - incident response is a stub; SIEM doesn't feed IDS; no `detected_at` timestamps on findings
5. **Black team scoring is in-memory** - no standalone black team CLI/agent; scorecard lives in `ExerciseResult.score` only

### High
6. **~20 `except Exception` swallows** in `cli/red_team.py` hiding failures across `_load_scenario`, `_attack_async`, `_status_async`, `_report_async`, `_steer_async`, etc.
7. **Purple team has no CLI/agent** - `vorsyghta/cli/purple_team.py` and `vorsyghta/agents/purple_team_agent.py` missing
8. **Event bus persistence not guaranteed** - `_ensure_event_store()` catches all exceptions and continues without persistence
9. **No cross-process team communication** - workers defined but never launched

### Medium
10. **Unbounded memory lists** across blue team modules (EDR, SIEM, forensics, alert triage, etc.)
11. **Green team remediation engine** planned, not built
12. **Django rewrite in progress** - `server/` project with `accounts`, `audit`, `api_health` apps; FastAPI and Django running in parallel; migration incomplete

---

## 12. What "Autonomous" Currently Means vs. Missing

**Currently works (in-process, single exercise):**
- Orchestrator chains teams in fixed order within one `run_exercise()` call
- Red publishes `RedTeamAttackStageEvent` to bus; Blue handler consumes in same process
- Events persisted lazily if `DATABASE_URL` is set (Postgres) or sqlite path
- Audit trail from `AIAttackAgent._emit_audit` (in-memory `audit_events` + optional sink)

**Missing for true autonomy:**
1. Event bus → event store → Redis broker → worker teams (cross-process)
2. Blue integration as a long-running service, not lazy-in-red
3. Black team scorer as standalone CLI/agent
4. Purple team CLI/agent for AAR refinement loop back to red
5. `detected_at` timestamps on findings for MTTD/MTTR measurement

**To make Vorsyghta act autonomously**, close the loop: event bus → event store → Redis broker → worker teams → blue integration as service → black team scorer → purple AAR refinement → back to red.

---

## 13. Related Documents

- `docs/architecture/TEAM_ARCHITECTURE.md` - team taxonomy and re-engineering plan
- `docs/architecture/BACKEND_STATE.md` - backend state, event-store wiring, migration status
- `docs/architecture/color-team-architecture-plan.md` - eight-colour model build target
- `docs/architecture/end-to-end-audit.md` - audit findings (red/blue/purple integration gaps)
- `docs/content-calendar-200-day.md` - 200-day content calendar
- `docs/content-bible.md` - content/source-of-truth bible
- `AGENTS.md` - operating guardrails for AI agents
- `README.md` - platform overview and sanctioned target usage
