# Vorsyghta — State-of-the-Art Dashboard Metrics by Page and Role

**Product:** Vorsyghta — the one-stop agentic cyber platform: simulate adversaries, defend with evidence, and hunt zero-days — in one closed loop.
**Version:** 1.0
**Scope:** All frontend pages/screens (`/app`, `/app/templates/*`, `/app/disclosures`, `/app/environments`, `/app/exercises`, `/app/findings`, `/app/intelligence`, `/app/settings/billing`) and all user roles (`admin`, `analyst`, `viewer`, `pilot_sponsor`).
**Source of truth:** `docs/content-bible.md`, `docs/visual-brand-identity.md`, `README.md`, `AGENTS.md`, frontend `src/lib/api/schemas.ts`, `src/app/app/page.tsx`, role pages.
**Evidence contract:** Every metric must carry a provenance tag — `[Measured]`, `[Simulated]`, `[Generated]`, `[Validated]`, `[Unavailable]`. Counts alone are not assurance; per the existing `StatsPanel` footnote, "Counts may combine API, orchestrated, agent-origin, and simulation-linked records. They are neither measured outcomes nor assurance scores."

---

## 1. Current state vs. state of the art

### 1.1 What exists today (from code review)

| Page | Current rendering | Data source | Role access |
|------|-------------------|-------------|-------------|
| `/app` (Evidence workspace) | HealthPanel (component up/down), StatsPanel (raw totals: sequences, tool usage, steps), ActivityPanel (last 8 tool records w/ provenance, outcome, duration), OnboardingPanel, role-specific placeholder panels (Analyst Workspace, Pilot Sponsor View, Administration, Viewer Mode) | `/health/`, `/api/attack-tracking/stats`, `/api/attack-tracking/tool-usage`, `/auth/onboarding/` | All roles (activity restricted to non-viewer) |
| `/app/templates` | Template catalog, categories, severity chips | `/api/templates/` | All entitled roles |
| `/app/templates/[category]/[name]` | Template detail | `/api/templates/{category}/{name}` | All entitled roles |
| `/app/disclosures` | Disclosure register table (severity, CVSS, vendor, product, status, dates) | `/api/disclosures` | All entitled roles |
| `/app/environments` | Adapter category grid (containers, cloud, files, web apps, external infra, directories/CRM, media) | Static config mirroring `client_data/sources/` | All entitled roles |
| `/app/exercises` | Completed colour-team exercises table (scenario, status, red stages, blue alerts, AAR/score flags) | `/api/exercises/runs/` (analyst+, 403 for viewer/pilot_sponsor) | admin, analyst |
| `/app/findings` | Findings register (sequence status, steps completed/successful/failed, target) | `/api/attack-tracking/sequences` (analyst+, 403 for viewer/pilot_sponsor) | admin, analyst |
| `/app/intelligence` | Threat actors, campaigns, indicators, TTPs (counts + tables) | `/api/threat-intel` | All entitled roles |
| `/app/settings/billing` | Subscription status, trial/entitlement dates, cancel-at-period-end, billing required | `/api/billing/status` | All entitled roles |

**Roles:** `admin`, `analyst`, `viewer`, `pilot_sponsor`. `viewer` sees tenant aggregates only; `pilot_sponsor` is an executive summary view; `analyst` gets raw activity + exercises + findings; `admin` gets everything plus user/tenant/billing.

### 1.2 Gap to state of the art

The current dashboard renders **raw counts and tables** with no rates, no time-to-X, no coverage, no effectiveness, and no trend. State-of-the-art security-validation dashboards render:

- **Rate-based metrics** (completion rate, success rate, detection rate) not raw totals.
- **Time-to-X** (MTTD, MTTR, time-to-remediate, time-to-disclose).
- **Coverage** (MITRE ATT&CK technique coverage, adapter/environment coverage, template coverage).
- **Effectiveness** (red-stage vs blue-alert correlation, finding-to-remediation conversion, exercise score distribution).
- **Posture trends** (week-over-week delta, risk direction).
- **Provenance-tagged certainty** (what is measured vs simulated vs generated).

All recommendations below respect Vorsyghta's read-only foundation (no execution controls in frontend) and authorized-use-only boundary (sanctioned targets / lab networks).

---

## 2. Role → page access matrix

| Page | admin | analyst | viewer | pilot_sponsor |
|------|-------|---------|--------|---------------|
| `/app` overview | ✅ full | ✅ full | ✅ aggregates only | ✅ executive subset |
| `/app/templates` | ✅ | ✅ | ✅ | ✅ |
| `/app/disclosures` | ✅ | ✅ | ✅ | ✅ |
| `/app/environments` | ✅ | ✅ | ✅ | ✅ |
| `/app/exercises` | ✅ | ✅ | ❌ (403) | ❌ (403) |
| `/app/findings` | ✅ | ✅ | ❌ (403) | ❌ (403) |
| `/app/intelligence` | ✅ | ✅ | ✅ | ✅ |
| `/app/settings/billing` | ✅ | ✅ | ⚠️ read-only | ✅ |

**Role personas (from content bible §4):**
- **Red Team Lead** → maps to `analyst` (offense, MITRE mapping, sanctioned targets)
- **Vulnerability Researcher** → `analyst` (fuzzing, SAST, binary analysis, crash triage)
- **CISO / Head of Security** → `pilot_sponsor` (measurable posture, board-defensible evidence)
- **Blue Team / SOC Manager** → `analyst` (detection rules, hunt hypotheses, playbooks)
- **Compliance / GRC Lead** → `viewer` or `pilot_sponsor` (immutable audit trail, compliance mapping)
- **AppSec / DevSecOps** → `analyst` (pre-release SAST, threat modelling)
- **Security Researcher / Academic** → `analyst` (agentic simulation, MCP interface)

---

## 3. Metric definitions (formula, source, provenance)

### 3.1 Measurable from current schemas (no new instrumentation)

| Metric | Formula | Source field(s) | Provenance | Primary consumer |
|--------|---------|-----------------|------------|------------------|
| Exercise completion rate | `sequences_completed / total_sequences` | `attackStats.total_sequences`, `sequences_completed` | [Measured] | analyst, pilot_sponsor |
| Exercise failure rate | `sequences_failed / total_sequences` | `sequences_failed`, `total_sequences` | [Measured] | analyst |
| Sequence abort rate | `sequences_aborted / total_sequences` | `sequences_aborted`, `total_sequences` | [Measured] | analyst |
| Tool success rate | `successful_tool_usage / total_tool_usage` | `attackStats` | [Measured] | analyst, viewer |
| Per-tool success rate | `tool.successes / tool.count` | `tools_by_name[]` | [Measured] | analyst |
| Mean tool duration | `avg(duration_seconds)` over completed records | `toolUsage.duration_seconds` where `success=true` | [Measured] | analyst |
| Tool timeout rate | `count(timed_out=true) / total_tool_usage` | `toolUsage.timed_out` | [Measured] | analyst |
| MITRE technique coverage | `distinct(mitre_technique_id) / total_reported` | `toolUsage.mitre_technique_id` | [Measured] | analyst, pilot_sponsor |
| Simulation linkage rate | `count(simulation_id != null) / total_tool_usage` | `toolUsage.simulation_id` | [Measured] | analyst, viewer |
| Agent-origin rate | `count(invocation_source matches agent/autonomous/llm) / total` | `toolUsage.invocation_source` | [Measured] | analyst |
| Finding step completion | `completed_steps / total_steps` | `findingRecord` | [Measured] | analyst |
| Finding success rate | `successful_steps / total_steps` | `findingRecord` | [Measured] | analyst |
| Finding overall success rate | `count(overall_success=true) / total_findings` | `findingRecord.overall_success` | [Measured] | analyst |
| Exercise red-stage coverage | `red_team_stages / planned_stages` | `exerciseSummary.red_team_stages` | [Measured] | analyst |
| Blue alert-to-stage ratio | `blue_team_alerts / red_team_stages` | `exerciseSummary` | [Measured] | analyst, pilot_sponsor |
| AAR coverage | `count(has_aar=true) / total_exercises` | `exerciseSummary.has_aar` | [Measured] | analyst, pilot_sponsor |
| Scored exercise rate | `count(has_score=true) / total_exercises` | `exerciseSummary.has_score` | [Measured] | pilot_sponsor |
| Exercise duration (median) | `median(end_time - start_time)` | `exerciseSummary.start_time`, `end_time` | [Measured] | analyst |
| Disclosure CVSS distribution | `group_by(severity)` weighted by `cvss_score` | `disclosureRecord` | [Measured] | pilot_sponsor, compliance |
| Days until disclosure (avg) | `avg(days_until_disclosure)` | `disclosureRecord.days_until_disclosure` | [Measured] | pilot_sponsor |
| Patch release velocity | `median(patch_released_at - report date)` | `disclosureRecord.patch_released_at` | [Measured] | compliance, pilot_sponsor |
| Embargo compliance rate | `count(embargo_end_date <= public_disclosure_date) / total` | `disclosureRecord` | [Measured] | compliance |
| Indicator freshness | `max(last_seen) per campaign` | `threatIndicator` | [Measured] | analyst |
| TTP coverage per campaign | `distinct(ttp_id) / total_ttps_in_campaign` | `threatTtp`, `threatCampaign` | [Measured] | analyst |
| Onboarding activation rate | `count(review.terms_accepted && acceptable_use_accepted) / total_tenants` | `onboardingData.review` | [Measured] | admin, pilot_sponsor |
| Entitlement health | `status in {trialing, active}` | `billingStatus.status` | [Measured] | admin, pilot_sponsor |

### 3.2 Requires new instrumentation (mark [Unavailable] until instrumented)

| Metric | Why unavailable now | Path to [Measured] |
|--------|---------------------|---------------------|
| Mean time to detect (MTTD) | No `detected_at` timestamp on findings/alerts | Add detection timestamp to blue-team alert records |
| Mean time to respond (MTTR) | No response/completion timestamp on findings | Add remediation timestamp to findings/green-team records |
| Time-to-remediate | Green-team remediation tracking not exposed | Instrument green-team fix PR/commit linkage |
| Remediation conversion rate | No linkage finding → fixed detection control | Link `finding_id` to detection rule / control ID |
| Control effectiveness (detection) | No detection-control registry linked to alerts | Build control registry; map alerts → controls |
| MITRE ATT&CK coverage % (enterprise) | `distinct(mitre_technique_id)` is local only; no full ATT&CK denominator | Maintain ATT&CK v14 technique inventory per tenant |
| Template validation rate | Template validation events not tracked | Instrument template validation endpoint |
| Adapter connection uptime | `targetStatus.connected` is point-in-time, not historical | Persist connection state over time |
| Simulation flag distribution | Exercise results carry `simulation=true` but not aggregated | Aggregate `simulation_id` linkage + exercise `has_score` |

### 3.3 [Generated] / [Simulated] metrics (explicitly flagged)

| Metric | Basis | Provenance | Use constraint |
|--------|-------|------------|----------------|
| Predicted exercise outcome | LLM-guided mutation extrapolation from historical success rates | [Generated] | Never present as measured outcome |
| Simulated attack path coverage | Deterministic scenario replay on sanctioned target | [Simulated] | Must state `simulation=true` |
| AI-generated risk summary | LLM summarization of findings + intel | [Generated] | Analyst must validate before board use |
| Suggested detection rules | LLM-generated from MITRE technique gaps | [Generated] | Requires analyst approval (Purple team) |

---

## 4. Recommended metrics per page, per role

### 4.1 `/app` — Evidence workspace (overview dashboard)

**Current:** HealthPanel, StatsPanel (raw totals), ActivityPanel (last 8), OnboardingPanel, role placeholders.

**State-of-the-art rendering:**

| Role | Metric card(s) | Table / list | Chart | Provenance note |
|------|----------------|--------------|-------|-----------------|
| **admin** | System health (component up/down %), tenant exercise completion rate, tool success rate, entitlement status, onboarding activation rate | Recent tool activity (full, not capped at 8), recent findings, tenant health | Health trend (7d), sequences by status (donut) | Health [Measured]; counts [Measured] |
| **analyst** | Exercise completion rate, tool success rate, MITRE technique coverage, simulation linkage rate, agent-origin rate | Last 50 tool records (filterable by tool, phase, MITRE ID, outcome), active sequences | Tool success by name (bar), sequences by phase (bar) | All [Measured]; classify provenance per record |
| **viewer** | System health, tenant exercise completion rate, tool success rate (aggregate only) | None (raw activity restricted) | Sequences by status (donut) | Aggregates [Measured]; no per-invocation data |
| **pilot_sponsor** | Exercise completion rate, blue alert-to-stage ratio, AAR coverage, scored exercise rate, entitlement health | Recent exercises (scenario, status, score), high-severity disclosures | Exercise score trend (line), disclosure severity (donut) | Outcome metrics [Measured]; never [Generated] as fact |

**New panels to add:**
- **Posture trend card:** week-over-week delta on exercise completion rate and tool success rate (direction only: improving / stable / declining) [Measured].
- **Provenance banner:** "% of records with explicit provenance" [Measured] — reinforces evidence contract.

---

### 4.2 `/app/templates` — Scenario templates

**Current:** Catalog with severity chips; detail view.

**State-of-the-art rendering:**

| Role | Metric card(s) | Table / list | Chart | Provenance note |
|------|----------------|--------------|-------|-----------------|
| **admin** | Template count by category, templates with severity critical/high | Full catalog with severity, MITRE technique tags, last validated | Templates by category (bar), severity mix (donut) | Catalog [Measured]; validation date [Measured] if tracked |
| **analyst** | Same + templates per MITRE technique covered | Catalog filterable by MITRE technique, delivery vector, difficulty | Coverage by ATT&CK tactic (heatmap) | Technique mapping [Measured] |
| **viewer** | Template count by category (read-only) | Catalog (read-only) | — | [Measured] |
| **pilot_sponsor** | Template count, sanctioned-target-only confirmation | Catalog summary | — | Sanctioned-target flag [Measured] |

**Missing instrumentation:** template validation rate, template usage count → mark [Unavailable] until `templates/` validation endpoint emits events.

---

### 4.3 `/app/disclosures` — Responsible-disclosure / CVD register

**Current:** Table of disclosure records (severity, CVSS, vendor, product, status, dates).

**State-of-the-art rendering:**

| Role | Metric card(s) | Table / list | Chart | Provenance note |
|------|----------------|--------------|-------|-----------------|
| **admin** | Open disclosures, critical/high count, avg days until disclosure, embargo compliance rate | Full disclosure table, sortable by days_until_disclosure | CVSS score distribution (histogram), status mix (donut) | All [Measured] |
| **analyst** | Same as admin + findings linked to disclosures | Disclosure table with linked `finding_id` | Finding-to-disclosure conversion (funnel) | Linkage [Measured] |
| **viewer** | Open disclosures, critical/high count | Table (read-only) | CVSS distribution | [Measured] |
| **pilot_sponsor** | Critical/high count, avg days until disclosure, patch release velocity | Table filtered to critical/high | Days-until-disclosure trend (line) | [Measured]; embargo compliance [Measured] |

---

### 4.4 `/app/environments` — Environment / adapter connections

**Current:** Static adapter category grid (no live connection state surfaced except via `AnalystActions.targetStatus`).

**State-of-the-art rendering:**

| Role | Metric card(s) | Table / list | Chart | Provenance note |
|------|----------------|--------------|-------|-----------------|
| **admin** | Connected adapters / total, by category, sanctioned-targets-only confirmation | Adapter grid with connection status, cloud providers, last sync | Adapters by category (bar), connection status (donut) | Connection state [Measured]; uptime [Unavailable] until instrumented |
| **analyst** | Connected / total, by adapter category | Adapter grid, filterable by category, cloud provider | — | [Measured] |
| **viewer** | Connected / total (aggregate) | Grid (read-only) | — | [Measured] |
| **pilot_sponsor** | Environment coverage % (adapters connected / categories in scope) | Summary by category | Coverage donut | [Measured]; coverage denominator [Unavailable] until scope defined |

---

### 4.5 `/app/exercises` — Colour-team exercise console (analyst/admin only)

**Current:** Table with scenario, status, red stages, blue alerts, has_aar, has_score.

**State-of-the-art rendering:**

| Role | Metric card(s) | Table / list | Chart | Provenance note |
|------|----------------|--------------|-------|-----------------|
| **admin** | Total exercises, completion rate, AAR coverage, scored rate, median duration | Exercise table with all fields | Completion rate trend (line), red stages vs blue alerts (scatter) | All [Measured] |
| **analyst** | Same + red-stage completion, blue alert-to-stage ratio, simulation linkage | Exercise table, filterable by scenario, status, team | Red-stage completion (bar), detection gap = stages without alerts | [Measured]; detection gap is a derived [Measured] metric |
| **viewer** / **pilot_sponsor** | ❌ No access (403) — executive view lives on `/app` instead | — | — | — |

**Key derived metrics (all [Measured]):**
- **Detection gap** = `red_team_stages - blue_team_alerts` (stages with no alert = coverage hole).
- **Alert density** = `blue_team_alerts / red_team_stages`.
- **AAR velocity** = median time from exercise end to AAR publication.

---

### 4.6 `/app/findings` — Findings register (analyst/admin only)

**Current:** Table with sequence status, steps completed/successful/failed, overall_success, target.

**State-of-the-art rendering:**

| Role | Metric card(s) | Table / list | Chart | Provenance note |
|------|----------------|--------------|-------|-----------------|
| **admin** | Total findings, step completion rate, overall success rate, failed-step count | Findings table with status, steps, target, exercise link | Step completion (gauge), success/fail (donut), findings by target (bar) | All [Measured] |
| **analyst** | Same + mean steps per finding, failed-step rate by target | Filterable findings table, drill to step detail | Failed steps by MITRE technique (bar), time-to-complete (histogram) | [Measured]; MITRE linkage via tool records [Measured] |
| **viewer** / **pilot_sponsor** | ❌ No access (403) | — | — | — |

---

### 4.7 `/app/intelligence` — Threat intelligence

**Current:** Counts + tables for actors, campaigns, indicators, TTPs.

**State-of-the-art rendering:**

| Role | Metric card(s) | Table / list | Chart | Provenance note |
|------|----------------|--------------|-------|-----------------|
| **admin** | Actor count, campaign count, indicator count, TTP count, indicator freshness (max last_seen) | Four tables (actors, campaigns, indicators, TTPs) | Indicators over time (line), TTPs by tactic (heatmap) | Counts [Measured]; freshness [Measured] |
| **analyst** | Same + TTP coverage per campaign, indicators per actor | Same + filterable by campaign/actor/technique | Campaign-to-TTP mapping (network) | [Measured] |
| **viewer** | Counts (aggregate) | Tables (read-only) | — | [Measured] |
| **pilot_sponsor** | Actor count, campaign count, high-severity indicator count | Executive summary table | Top TTPs (bar) | [Measured] |

---

### 4.8 `/app/settings/billing` — Billing / entitlement

**Current:** Status label, trial/entitlement dates, cancel-at-period-end, billing required.

**State-of-the-art rendering:**

| Role | Metric card(s) | Table / list | Chart | Provenance note |
|------|----------------|--------------|-------|-----------------|
| **admin** | Entitlement status, trial ends, entitlement ends, billing required, seats/users (if tracked) | Subscription history (if available) | — | All [Measured] |
| **analyst** | Entitlement status, product access available | — | — | [Measured] |
| **viewer** | Entitlement status (read-only) | — | — | [Measured] |
| **pilot_sponsor** | Entitlement status, trial/entitlement end dates | — | — | [Measured] |

**Missing:** seat utilization, MRR/ARR, trial-to-paid conversion → [Unavailable] until Stripe events are projected into tenant-readable fields.

---

## 5. Role-specific "most valuable" metric shortlist

If only 3–5 metrics should be prominent per role:

| Role | Top metrics | Page |
|------|-------------|------|
| **CISO / pilot_sponsor** | Exercise completion rate, blue alert-to-stage ratio, AAR coverage, scored exercise rate, critical/high disclosure count, entitlement health | `/app`, `/app/disclosures` |
| **Red Team Lead / analyst** | Exercise completion rate, tool success rate, MITRE technique coverage, simulation linkage rate, agent-origin rate, detection gap | `/app`, `/app/exercises`, `/app/findings` |
| **Blue Team / SOC Manager / analyst** | Blue alert-to-stage ratio, detection gap, AAR coverage, mean tool duration, failed-step rate | `/app/exercises`, `/app/findings`, `/app` |
| **Compliance / GRC Lead / viewer** | Exercise completion rate (aggregate), embargo compliance rate, CVSS distribution, days until disclosure, entitlement status | `/app`, `/app/disclosures`, `/app/settings/billing` |
| **AppSec / DevSecOps / analyst** | Finding step completion, overall success rate, template MITRE coverage, tool success by name | `/app/findings`, `/app/templates`, `/app` |
| **Security Researcher / analyst** | Simulation linkage rate, agent-origin rate, MITRE technique coverage, indicator freshness | `/app`, `/app/intelligence` |
| **admin** | All of the above + onboarding activation rate, connected adapters/total, system health % | All pages |

---

## 6. Implementation guardrails (non-negotiable)

1. **Provenance tag on every metric card.** Render `[Measured]`, `[Simulated]`, `[Generated]`, `[Validated]`, or `[Unavailable]` next to the value. Never show a raw count without context.
2. **No superlatives without proof.** Do not render "best," "fastest," "most secure," or "100% coverage" unless backed by a [Measured] field with a defined denominator.
3. **Read-only foundation.** No execution controls, no "run exercise" buttons, no remediation triggers on dashboard pages. Execution lives in `AnalystActions`/CLI only.
4. **Authorized use only.** Any metric referencing an attack technique or target must reference sanctioned targets / lab networks and human approval. No production-target metrics.
5. **Simulation flag propagates.** If an exercise or sequence is simulation-linked (`simulation_id` present), the metric card must state `simulation=true` and the value must be tagged `[Simulated]` or `[Measured, simulation-linked]`.
6. **Human-in-the-loop.** `[Generated]` metrics (LLM summaries, suggested rules) require analyst validation before they can influence a pilot_sponsor view. Never auto-surface generated risk scores to executives.
7. **Role enforcement unchanged.** `viewer` and `pilot_sponsor` remain 403 on `/app/exercises` and `/app/findings`. Do not weaken this to surface more metrics.
8. **Unavailable is honest.** If a metric cannot be computed from current schemas, render an `[Unavailable]` state with a one-line reason, not a zero or a guess.

---

## 7. Suggested rollout order

| Phase | Pages | Metrics | Effort |
|-------|-------|---------|--------|
| 1 | `/app` | Completion rate, tool success rate, MITRE coverage, simulation linkage, posture trend | Low (all fields exist) |
| 2 | `/app/exercises`, `/app/findings` | AAR coverage, alert-to-stage ratio, detection gap, step completion | Low (fields exist) |
| 3 | `/app/disclosures` | Days until disclosure, patch velocity, embargo compliance | Low (fields exist) |
| 4 | `/app/intelligence` | TTP coverage, indicator freshness | Low (fields exist) |
| 5 | `/app/templates`, `/app/environments` | Validation rate, connection uptime, seat utilization | Medium (new instrumentation) |
| 6 | MTTD/MTTR, control effectiveness, remediation conversion | High (new event timestamps + control registry) |

**Maintained by:** Product & Brand (definitions), Engineering (implementation), Frontend (rendering)
**Next review:** aligned with `docs/content-bible.md` review (2026-12-08)
**Related:** `docs/content-bible.md`, `docs/content-calendar-200-day.md`, `docs/content-kpi-tracking.md`, `frontend/src/lib/api/schemas.ts`, `frontend/src/app/app/page.tsx`
