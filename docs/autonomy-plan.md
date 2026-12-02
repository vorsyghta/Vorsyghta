# Vorsyghta - Autonomy Gap Plan (40% Clearance)

**Generated:** 2026-12-02
**Source:** `docs/current-state.md` §11 (12 gaps) and §12 (autonomy loop)
**Target:** Clear 5 of 12 gaps (~42%), prioritized to close the red→blue→purple→black autonomy loop

---

## 1. Goal

Close the autonomy loop so Vorsyghta acts as a multi-agent system rather than a single-process exercise orchestrator. The 5 gaps below are the minimum set that, together, create a persistent, cross-process, scored loop:

```
Red publishes stage → Event Bus → Event Store → Redis → Workers
  (Blue service consumes) → Black scores → Purple AAR → back to Red
```

Clearing these 5 of 12 gaps = ~42% clearance.

---

## 2. The 5 Gaps to Clear

| # | Gap (from §11) | Severity | Why it's in the 40% | Autonomy effect |
|---|----------------|----------|---------------------|-----------------|
| 1 | No event store attached by default | Critical | Persistence is the foundation; without it nothing survives restart | Events durable across exercises |
| 2 | Event bus persistence not guaranteed | High | Makes #1 actually enforced instead of best-effort/silent-skip | Persistence is a hard requirement, not optional |
| 3 | Redis broker not wired | Critical | Cross-process team communication doesn't exist today | Teams communicate across processes |
| 4 | Blue integration is lazy | Critical | No long-running defensive service; detection only runs inside red phase | Blue runs independently, reacts in real time |
| 5 | Black team scoring in-memory | Critical | No standalone scorer; no historical scorecard | Black team evaluates and persists scores |

**Not in this 40% batch (deferred):** #6 except-swallows (reliability, not autonomy), #7 purple CLI/agent (needs black scores first), #9 cross-process workers (subset of #3), #10 unbounded memory, #11 green remediation, #12 Django rewrite.

---

## 3. Execution Order (dependencies)

```
Step A: Gap #1 + #2  (event store attached by default, failure is loud)
   ↓
Step B: Gap #3       (Redis broker started in API process lifecycle)
   ↓
Step C: Gap #4       (BlueTeamBusIntegration as standalone service)
   ↓
Step D: Gap #5       (BlackTeam scorer CLI/agent + persistence)
```

Each step gates the next. Do not start B until A is verified.

---

## 4. Step-by-Step Plan

### Step A — Event store attached by default (Gaps #1 + #2)

**Current:** `EventBus()` created with no store in `ExerciseOrchestrator.__init__` and API module-level `_event_bus = EventBus()`. `_ensure_event_store()` swallows all exceptions and continues without persistence.

**Target:** Bus is constructed with a store; if store attach fails, the exercise/API raises loudly instead of silently degrading.

**Files to touch:**
- `vorsyghta/core/exercise_orchestrator.py`
  - `__init__`: require `event_store_url` or resolve `DATABASE_URL`; pass store to `EventBus()` at construction
  - `_ensure_event_store`: remove silent fallback; raise `RuntimeError` on attach failure
- `vorsyghta/api/routers/exercise.py`
  - Module-level `_event_bus`: build with store at import, or fail fast on startup if `DATABASE_URL` absent
- `vorsyghta/core/event_bus.py`
  - No change needed (constructor already accepts `event_store`)

**Acceptance criteria:**
- `ExerciseOrchestrator()` with no `DATABASE_URL` and no `event_bus` raises `RuntimeError` at construction
- `ExerciseOrchestrator()` with valid store URL → `bus.has_event_store is True`
- Running an exercise persists at least one `RedTeamAttackStageEvent` to the store (verify via store query)

**Verification:**
- Python REPL: construct orchestrator without `DATABASE_URL` → expect `RuntimeError`
- Run `scripts/run_sanctioned_target.sh --target bank-vuln --dry-run` → confirms store path exists
- Query SQLite/Postgres store directly: `SELECT count(*) FROM events` > 0 after an exercise

---

### Step B — Redis broker wired into API lifecycle (Gap #3)

**Current:** `RedisStreamsBroker` and `create_all_workers()` exist in `vorsyghta/core/broker/` and `vorsyghta/core/worker/` but are never started in API or CLI.

**Target:** On API startup, create broker, launch all 8 color-team workers as background tasks; on shutdown, gracefully stop them.

**Files to touch:**
- `vorsyghta/api/main.py` (or the FastAPI app factory)
  - `lifespan` / startup event: `await build_event_store()`, create `RedisStreamsBroker(url=REDIS_URL)`, `create_all_workers(broker)`, start each worker's `stream()` loop as `asyncio.create_task()`
  - shutdown: cancel tasks, close broker client
- `vorsyghta/core/worker/teams.py`
  - Ensure each `TeamWorker` has a `start()`/`stop()` lifecycle method (currently appears to be constructor-only)
- `vorsyghta/core/broker/redis_broker.py`
  - Add `async def close()` to close the aioredis client

**Acceptance criteria:**
- API startup logs show all 8 workers subscribed (`get_subscriber_count` > 0 for each event type)
- Publishing a `RedTeamAttackStageEvent` from one process is consumed by a blue worker in another process (or same process, separate task)
- API shutdown completes without hanging on worker tasks

**Verification:**
- Start API, hit `GET /health`, confirm workers active via endpoint or logs
- Publish test event via bus, observe blue worker handler invoked (assert on handler call count)
- Stop API, confirm no orphaned asyncio tasks / redis connections

---

### Step C — Blue integration as standalone service (Gap #4)

**Current:** `BlueTeamBusIntegration` instantiated lazily only inside `_run_red_team` (exercise_orchestrator.py:263-270). No long-running defensive service.

**Target:** Blue runs as an independent service subscribed to `RED_TEAM_ATTACK_STAGE`, `ALERT_GENERATED`, `NETWORK_PACKET`, `PROCESS_EVENT` on the shared bus; produces `BlueTeamAlertEvent` independently of red phase timing.

**Files to touch:**
- `vorsyghta/defense/blue_team/bus_integration.py`
  - Extract `register()` into an async `start()` that subscribes to all blue-relevant event types
  - Add async `stop()` that unsubscribes
- `vorsyghta/api/main.py` (or blue-team service entry)
  - Instantiate `BlueTeamBusIntegration(bus=shared_bus)` in startup; call `.start()`; call `.stop()` on shutdown
- `vorsyghta/core/exercise_orchestrator.py`
  - Remove lazy instantiation of `BlueTeamBusIntegration` from `_run_red_team`; rely on shared bus service

**Acceptance criteria:**
- Blue service subscribes to bus at API startup (not during red phase)
- A red stage published outside an exercise (e.g. via CLI) still triggers blue detection
- Blue alerts persist to event store (from Step A)

**Verification:**
- Publish `RedTeamAttackStageEvent` directly to bus (not via orchestrator) → assert `BlueTeamAlertEvent` appears in store
- Confirm `BlueTeamBusIntegration` no longer instantiated inside `_run_red_team`

---

### Step D — Black team scorer CLI/agent (Gap #5)

**Current:** `EvaluationEngine.score_exercise()` exists in `vorsyghta/core/evaluation_engine.py` but runs in-memory inside `_run_black_team`; no CLI, no persisted scorecard, no standalone agent.

**Target:** `vorsyghta/cli/black_team.py` with `observe` and `evaluate` subcommands; scorer reads persisted events from store and writes `BLACK_TEAM_SCORE` event back to bus/store.

**Files to touch:**
- `vorsyghta/cli/black_team.py` (new)
  - `black-team observe --exercise <id>` — read-only observation of exercise events from store
  - `black-team evaluate --exercise <id>` — run `EvaluationEngine.score_exercise()`, persist score to store, publish `BLACK_TEAM_SCORE` event
- `vorsyghta/core/evaluation_engine.py`
  - Ensure `score_exercise()` accepts persisted event data (not just in-memory dicts) — read from store by exercise_id
- `vorsyghta/core/event_types.py`
  - Confirm `BLACK_TEAM_SCORE` event type and `BlackTeamScoreEvent` exist (they do per §2.3)

**Acceptance criteria:**
- `python -m vorsyghta black-team evaluate --exercise <id>` returns a scorecard (overall score, rating, recommendations)
- Scorecard written to event store as `BLACK_TEAM_SCORE` event
- Re-running evaluate on same exercise idempotently updates (or appends versioned) score

**Verification:**
- Run an exercise via API, then `black-team evaluate --exercise <id>` → scorecard present in store
- Query store for `BLACK_TEAM_SCORE` events → count >= 1

---

## 5. Verification Plan (end-to-end)

After Steps A–D:

1. **Start API** (startup attaches store + Redis + 8 workers + blue service)
2. **Run exercise** via `POST /exercises/run` or `vorsyghta red-team attack -s ... -t http://bank-vuln:8080`
3. **Confirm red stages** persisted to store (query events by exercise_id)
4. **Confirm blue alerts** created by independent blue service (not lazy-in-red)
5. **Run `black-team evaluate --exercise <id>`** → scorecard in store
6. **Restart API** → previous exercise events and scores still queryable (persistence proven)

If all 6 pass, the autonomy loop is closed for the scored red→blue→black path.

---

## 6. Risk Notes

- **Postgres availability:** `build_event_store()` defaults to `InMemoryEventStore` if no `DATABASE_URL`. Step A must document that production requires `DATABASE_URL=postgresql://...`; local dev can use sqlite but must be explicit.
- **Redis dependency:** Step B requires Redis running (`redis:7-alpine` is already in `docker-compose.yml`). Verify `REDIS_URL` is set.
- **Worker lifecycle:** `create_all_workers()` returns `list[TeamWorker]` but `TeamWorker` may not have `start()`/`stop()` yet — Step B includes adding these; if `TeamWorker` is immutable, wrap in `asyncio.create_task(broker.stream(...))` instead.
- **Django/FastAPI parallel:** The Django rewrite (§12 gap) is out of scope for this 40% batch; all changes target the FastAPI path (`vorsyghta/api/`).

---

## 7. Definition of Done for 40%

- [ ] Step A: `ExerciseOrchestrator()` without store raises `RuntimeError`; exercise persists ≥1 event
- [ ] Step B: API startup launches 8 workers; cross-process publish/consume verified
- [ ] Step C: Blue service subscribes at startup; red stage outside exercise triggers blue alert
- [ ] Step D: `black-team evaluate` produces persisted scorecard; store queryable after restart

When all 4 checkboxes are true, ~42% of current gaps are cleared and Vorsyghta runs as a persistent, scored, multi-agent autonomy loop.
