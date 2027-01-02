# Vorsyghta — The Cyber Agent Operations Kit

**Give your AI agent a mission. Vorsyghta gives it hands, eyes, and guardrails.**

> Vorsyghta is powered by [QuantumindSSI Innovation Labs](https://www.quantumindssi.com) —
> a product of its AI & Cyber Security research team.

---

## The Idea

Modern AI agents can plan, reason, and code — but when a security mission lands
("assess this authorized target", "hunt for exploited CVEs in our stack", "validate
our detection posture"), the agent needs an **operations kit**: a concrete surface of
tools it can drive, evidence it can produce, and guardrails it cannot talk its way
past.

Vorsyghta is that kit. It is a standalone, Apache 2.0 open-source platform:

1. **Copy the repository** into your project or environment.
2. **Point your agent at it** — any LLM-powered agent that can drive a command-line
   interface (or consume structured JSON).
3. **Interface with the agent** — issue missions, review evidence, audit every step.

The agent does the reasoning. Vorsyghta does the operating: scenario execution,
research tooling, threat hunting, engagement records, disclosure workflow, and a
fail-closed safety layer — all deterministic, version-controllable, and auditable.

```
┌──────────────┐      missions       ┌──────────────┐      operations       ┌──────────────────────┐
│  Developer   │ ──────────────────► │  Your AI     │ ────────────────────► │  Vorsyghta Kit       │
│  (interface) │ ◄────────────────── │  Agent       │ ◄──────────────────── │  (CLI · tools ·      │
└──────────────┘      evidence       │  (reasoning) │      results/evidence │  safety · records)   │
                                     └──────────────┘                       └──────────┬───────────┘
                                            bring-your-own model                        │
                                                                              ┌─────────▼─────────┐
                                                                              │ LLM provider      │
                                                                              │ (cloud or local)  │
                                                                              │ Sanctioned targets│
                                                                              └───────────────────┘
```

---

## What's in the Kit

Everything below ships in this repository. Your agent gets the whole surface.

### 1. The Operations Surface — CLI-first by design

Agents are fluent in command lines. Every kit capability is a deterministic CLI
command with structured output:

| Command | What your agent can operate |
|---------|----------------------------|
| `vorsyghta simulate` | Execute threat simulation scenarios (`--dry-run`, `--preview`, JSON/YAML/report output) |
| `vorsyghta validate` | Validate YAML scenario configurations against the schema — the agent's self-check loop |
| `vorsyghta hunt cve` | Look up any CVE in the NVD |
| `vorsyghta hunt kev` | Check the CISA Known Exploited Vulnerabilities catalogue |
| `vorsyghta hunt hypothesis` | Generate MITRE-based hunt hypotheses |
| `vorsyghta hunt session` | Manage hunt sessions across a mission |
| `vorsyghta research engagement` | Create/authorize/track engagement records (rules of engagement, targets, status) |
| `vorsyghta research disclosure` | Run responsible-disclosure workflow (vendor notification, CVE coordination, embargo) |
| `vorsyghta safety` | Check content against safety policies |
| `vorsyghta status` | System status — CLI, config, LLM provider, simulation engine |

### 2. The Mission Toolchain

- **Threat simulation engine** — LLM-driven scenario generation and execution over a
  validated pipeline. Scenarios are YAML: human-readable, git-diffable, machine-editable.
- **Research toolchain** — five fuzzing methods (stateful session, race condition, Java
  deserialization, SpEL injection, IDOR), LLM-guided mutation (seven strategies),
  finding classification, and structured CWE/CVSS vulnerability reports.
- **Threat hunting** — live CVE/KEV intelligence lookups plus hypothesis generation
  mapped to MITRE ATT&CK techniques.
- **Engagement & disclosure records** — engagements, targets, authorization, vendor
  notifications, and disclosure status persist as auditable JSON on disk.

### 3. The Judgment Layer — safety your agent cannot bypass

The stargate is **fail-closed**. Generated content passes through the safety framework
before anything is emitted:

- Content filtering with blocklist patterns and risk-level scoring
- PII detection (SSN, credit cards, and more)
- Authorization token validation
- Rate limiting
- Kill switch

Your agent can propose; the kit decides what is emitted. Safety is not a prompt
instruction your agent can argue with — it is a gate in the pipeline.

### 4. The Governance Layer — rules of engagement as code

The **White team** module (`vorsyghta/core/white_team.py`) implements ROE definition,
scope enforcement, and risk governance as data structures and checks — so an agent
operating a mission is bounded by machine-enforced rules, not vibes.

### 5. Intelligence-Agnostic — bring your own model

The kit abstracts the model layer. Wire in whatever your agent (or the kit itself)
should use:

**OpenAI · Anthropic · OpenRouter · Azure OpenAI · NVIDIA · Ollama (local/offline) ·
Hugging Face · llama.cpp · pydantic-ai**

Air-gapped? Run Ollama or llama.cpp. The kit works fully offline — matching the
sovereign-infrastructure ethos of its parent lab.

### 6. Evidence, Not Theatre

Every simulation result carries structured provenance: provider and model metadata,
quality assessment, metrics, and an explicit real-AI vs. fallback flag
(`is_real_ai`). Your developer interface reviews evidence with a paper trail —
JSON results on disk, engagement records, disclosure history.

---

## Three Ways Developers Wire an Agent to the Kit

### Pattern A — The Agent as Operator

The agent drives the CLI directly through a shell tool. You give it a mission:

> "Assess the sanctioned Juice Shop target and give me a findings report."

The agent brings up the target (`docker compose -f docker/targets/juice-shop.yml up -d`),
runs `vorsyghta simulate -s templates/sanctioned_targets/juice_shop_web_pentest.yaml
-t http://localhost:3000 -o findings.json`, reviews the structured output, and reports
back to you. You interface with the agent; the agent interfaces with the kit.

### Pattern B — The Agent as Analyst

The agent consumes the kit's evidence. Hunt missions:

> "Check our stack against the KEV catalogue from the last 30 days and draft hunt
> hypotheses for anything exposed."

The agent runs `vorsyghta hunt kev --days 30`, correlates against your environment
(which it knows because you told it), runs `vorsyghta hunt hypothesis <technique>`,
and presents you with a prioritized hunt plan. You approve; the agent executes.

### Pattern C — The Agent as Author

The agent authors and validates scenarios. Your team codifies its playbooks as YAML:

> "Write a credential-harvesting simulation scenario for our finance team and make
> it pass validation."

The agent writes the scenario, loops on `vorsyghta validate` until it passes, and
commits it to your templates directory. Every scenario the agent produces is
schema-checked before it ever runs — the validation loop is the kit's contribution
to agent reliability.

---

## Developer Workflow

```bash
# 1. Copy the kit
git clone https://github.com/vorsyghta/Vorsyghta.git
cd Vorsyghta
python -m venv .venv && source .venv/bin/activate
pip install -e .

# 2. Configure the model layer (kit-side or agent-side)
cp .env.example .env
export OPENROUTER_API_KEY="..."        # or Ollama for fully local
vorsyghta status                        # verify the provider is live

# 3. Wire your agent
#    Give your agent shell access to this environment and point it at the
#    CLI reference (README "Command Center" table + this document).

# 4. Interface with the agent — mission examples
vorsyghta simulate -s templates/executive_phishing.yaml --dry-run   # no API calls
vorsyghta hunt cve CVE-2024-1234                                    # intelligence
vorsyghta research engagement list                                  # records
```

A minimal agent system prompt for kit operation looks like:

```text
You are a cyber operations agent. Your operations kit is Vorsyghta, available as
the `vorsyghta` CLI in this environment. Rules:
- Operate only against authorized, sanctioned targets. Never touch production or
  external surfaces.
- Use `vorsyghta validate` before running any scenario you author or modify.
- Use `vorsyghta status` to confirm the model layer before missions.
- Record every engagement through `vorsyghta research engagement`.
- Present findings as structured evidence; never fabricate results. If a tool
  fails, report the failure.
```

---

## Why the Kit Is Agent-Native

| Property | Why agents care |
|----------|----------------|
| **CLI-first surface** | Every capability is a deterministic command — no SDK ceremony, no stateful sessions to manage |
| **YAML scenarios** | Agents can author, edit, and diff mission definitions; git is the mission history |
| **Schema validation loop** | `vorsyghta validate` gives agents a mechanical self-check before execution |
| **JSON on disk** | Results, engagements, and disclosures are files — agents can re-read, correlate, and cite them |
| **Fail-closed safety** | Guardrails are pipeline gates, not prompt hints — agent hallucination cannot emit unsafe content |
| **ROE as data** | Scope and rules are machine-checkable structures, not prose the agent might ignore |
| **Model-agnostic** | Works with cloud APIs or fully local models — no vendor lock-in on the intelligence layer |

---

## What the Kit Is — and Is Not

**It is:** an operations substrate for authorized security work — training exercises,
sanctioned assessments, control validation, vulnerability research under authorization,
and detection engineering — that AI agents can drive reliably and auditably.

**It is not:** an autonomous attack platform. The kit has no interest in, and no
tooling for, unauthorized access. The sanctioned-target pipeline (OWASP Juice Shop and
similar) exists so you can *measure* your agent's discovery pipeline against known
ground truth — proving it finds real vulnerabilities rather than hallucinating them.
Genuine zero-day work happens only in authorized engagement scopes, through the kit's
disclosure workflow.

Every mission starts the same way: the stargate opens only for authorized work.

---

## Build on It

The kit is Apache 2.0 — copy it, fork it, embed it in your product, strip it to the
parts your agent needs. The community edition is the foundation; contributors extend
the toolchain, add scenarios, and harden the safety layer.

- Contributing guide: [`docs/community/CONTRIBUTING.md`](../community/CONTRIBUTING.md)
- User guide: [`docs/guides/USER_GUIDE.md`](USER_GUIDE.md)
- Developer guide: [`docs/guides/DEVELOPER_GUIDE.md`](DEVELOPER_GUIDE.md)
- Security policy: [`SECURITY.md`](../../SECURITY.md)

---

*Vorsyghta — open the stargate for your agents.*

*A QuantumindSSI Innovation Labs product — [www.quantumindssi.com](https://www.quantumindssi.com)*
