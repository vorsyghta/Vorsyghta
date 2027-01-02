# Vorsyghta — Community Edition

**The agentic cyber stargate: simulate adversaries, defend with evidence, and hunt zero-days — through one command center.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-112%20passing-brightgreen.svg)](tests/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](docs/community/CONTRIBUTING.md)
[![Code of Conduct](https://img.shields.io/badge/CoC-Contributor%20Covenant-blue.svg)](docs/community/CODE_OF_CONDUCT.md)

> **Vorsyghta** (noun) — *a guide who leads the way.* We guide security teams from "we ran a phishing test once a year" to "we continuously simulate, detect, hunt, and prove our controls against realistic adversaries."

**Vorsyghta is powered by [QuantumindSSI Innovation Labs](https://www.quantumindssi.com)** — a product of its AI & Cyber Security research team, and a standalone product in the QuantumindSSI portfolio. See [www.quantumindssi.com](https://www.quantumindssi.com) for full context.

---

## The Stargate & Command Center

Vorsyghta is the **stargate** — the gate between an organisation and its own adversarially tested posture. The **command center** is where your security operation runs: four colour teams, one CLI, one workspace.

The stargate is **fail-closed**: it only opens for authorized work. Vorsyghta is built for authorized security testing, training, control validation, and vulnerability research — never for malicious activity. Every generated result carries provenance (measured · simulated · AI-generated · fallback), and every simulation runs through the safety framework before anything is emitted.

---

## What You Get

| # | Capability | What it delivers |
|---|------------|------------------|
| **1** | **Four colour teams** | White (rules of engagement & governance), Yellow (templates & sanctioned-target provisioning), Red (threat hunting & research operations), Blue (safety guardrails) |
| **2** | **Threat simulation engine** | LLM-driven scenario generation, version-controllable YAML templates, validated execution pipeline |
| **3** | **Zero-day research toolchain** | Fuzzing methods, finding classification, CWE/CVSS vulnerability reporting, engagement management, responsible-disclosure workflow |
| **4** | **Threat hunting CLI** | CVE lookups (NVD), CISA KEV checks, MITRE-based hunt hypotheses, hunt sessions |
| **5** | **Command center & safety** | Single CLI, YAML configuration, content filtering with PII detection, rate limiting, authorization validation |

---

## The Colour Teams

| Team | Role | Mission | Community Status |
|------|------|---------|------------------|
| 🔴 **Red** | Offense | Threat hunting, CVE/KEV intelligence lookups, zero-day research operations, engagement & disclosure management | Implemented (`hunt`, `research` CLI) |
| 🔵 **Blue** | Defence | Content safety filtering, PII detection, responsible-use guardrails, kill switch | Implemented (`safety` module) |
| ⚪ **White** | Governance | Rules of engagement, scope enforcement, risk governance, exercise authorization | Implemented (`core/white_team.py`) |
| 🟡 **Yellow** | Builders | Scenario template system, YAML validation, sanctioned-target provisioning (Docker) | Implemented (`templates/`, `docker/targets/`) |

---

## Quick Start

### Prerequisites

- Python 3.11+
- An LLM provider key (OpenRouter, OpenAI, Anthropic, Azure OpenAI, or NVIDIA) **or** a local [Ollama](https://ollama.com) instance
- Docker (optional — only for the sanctioned-target pipeline)

### Install

```bash
git clone https://github.com/vorsyghta/Vorsyghta.git
cd Vorsyghta

python -m venv .venv
source .venv/bin/activate          # Windows: .\.venv\Scripts\Activate.ps1

pip install -e .
```

### Configure

```bash
# Copy the environment template
cp .env.example .env

# Set at least one LLM provider key
export OPENROUTER_API_KEY="your-key-here"
# export OPENAI_API_KEY="..."
# export ANTHROPIC_API_KEY="..."

# Generate a secret key
openssl rand -hex 32   # -> VORSYGHTA_SECRET_KEY in .env

# Edit config.yaml to select your provider and safety settings
```

### Run a Threat Simulation

```bash
vorsyghta --help

# Validate a scenario without executing (no API calls)
vorsyghta simulate -s templates/executive_phishing.yaml --dry-run

# Run it live
vorsyghta simulate -s templates/executive_phishing.yaml

# Validate every YAML scenario in a directory
vorsyghta validate --directory templates/
```

### Validate Against a Sanctioned Target (OWASP Juice Shop)

To prove the toolchain actually finds vulnerabilities, run it against a target with **known ground truth** (~100 documented challenges):

```bash
# 1. Bring up the sanctioned target
docker compose -f docker/targets/juice-shop.yml up -d

# 2. Run the simulation against it
vorsyghta simulate \
  -s templates/sanctioned_targets/juice_shop_web_pentest.yaml \
  -t http://localhost:3000 \
  -o juice_shop_findings.json

# 3. Tear down when done
docker compose -f docker/targets/juice-shop.yml down
```

> **Caveat:** Juice Shop has *known, intentional* vulnerabilities. It validates the *discovery pipeline* (find → triage → structured CWE/CVSS report) — it is **not** zero-day research. Genuine zero-day work targets real software in a sanctioned engagement scope and uses the `research disclosure` workflow for responsible disclosure.

---

## Command Center (CLI)

| Command | Purpose |
|---------|---------|
| `vorsyghta simulate` | Execute a threat simulation scenario (`--dry-run`, `--preview`, JSON/YAML/report output) |
| `vorsyghta validate` | Validate YAML scenario configurations against the schema |
| `vorsyghta hunt cve` | Look up a CVE in the NVD |
| `vorsyghta hunt kev` | Check the CISA Known Exploited Vulnerabilities catalogue |
| `vorsyghta hunt hypothesis` | Generate MITRE-based hunt hypotheses |
| `vorsyghta hunt session` | Manage hunt sessions |
| `vorsyghta research engagement` | Manage research engagements (create, authorize, list, export) |
| `vorsyghta research disclosure` | Track vulnerability disclosures (vendor notification, CVE coordination) |
| `vorsyghta safety` | Check content against safety policies |
| `vorsyghta status` | Show system status (CLI, config, LLM provider, simulation engine) |

---

## Template System

Threat scenarios are version-controllable YAML — readable by humans, diffable in git, and validated by the CLI:

```yaml
template_id: executive_phishing_v1
name: "Executive Phishing Campaign"
threat_type: phishing
severity: high
target_role: executive

scenario:
  sender_persona: "CFO Office"
  urgency_level: high
  social_engineering_tactics: [authority, urgency, fear]

generation:
  max_tokens: 800
  temperature: 0.7

safety:
  content_filtering: true
  pii_masking: true
  disclaimer_required: true
```

Ready-made scenarios ship in [`templates/`](templates/) — executive phishing, BEC, smishing, supply-chain compromise, IT-helpdesk impersonation, and sanctioned-target pipelines.

---

## Research Toolchain

### Fuzzing Methods

| Method | Use Case |
|--------|----------|
| Stateful Session Fuzzer | Session-based HTTP fuzzing |
| Race Condition Fuzzer | Concurrent request testing |
| Java Deserialization Fuzzer | Deserialization vulnerability detection |
| SpEL Injection Fuzzer | Spring Expression Language injection |
| IDOR Fuzzer | Insecure Direct Object Reference testing |

### LLM-Guided Mutation Strategies

| Strategy | Description |
|----------|-------------|
| `grammar_aware` | Parse structured input (JSON, XML) and mutate individual fields |
| `protocol_aware` | Mutate HTTP and binary protocol fields |
| `boundary_testing` | Generate boundary values for numeric fields |
| `injection_testing` | Generate SQLi, XSS, command injection, path traversal payloads |
| `semantic_mutation` | LLM generates semantically valid but edge-case inputs |
| `crash_guided` | Use previous crash info to explore similar code paths |
| `combined` | Use multiple strategies together |

Findings flow through classification → structured CWE/CVSS reports → engagement records → disclosure workflow, all auditable on disk as JSON.

---

## Security, Safety & Responsible Use

Vorsyghta is a **defensive** security platform, and the stargate is fail-closed: the gate only opens for authorized work.

- **Safety framework** — content filtering with blocklist patterns, risk-level scoring, PII detection (SSN, credit cards, and more), kill switch, rate limiting, and authorization token validation. Generated content passes the filter before it is emitted.
- **Authorized use cases** — security awareness training, authorized red team exercises, control validation, compliance evidence, vulnerability research under authorized scope, research and education.
- **Prohibited use cases** — actual attacks, unauthorized access, harassment, bypassing security controls, any illegal activity.

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting.

---

## Technology Stack

- **Language:** Python 3.11+
- **CLI:** Click, Rich
- **LLM providers:** OpenAI, Anthropic, OpenRouter, Azure OpenAI, NVIDIA, Ollama (local/offline), Hugging Face, llama.cpp, pydantic-ai
- **Async:** asyncio, aiohttp, httpx
- **Validation & config:** Pydantic v2, YAML schemas
- **Observability:** structlog
- **Security:** Bandit (CI), content filter, rate limiting
- **Code quality:** black, isort, ruff, mypy, pre-commit, pytest

---

## Documentation

| Topic | Link |
|-------|------|
| User guide | [`docs/guides/USER_GUIDE.md`](docs/guides/USER_GUIDE.md) |
| Developer guide | [`docs/guides/DEVELOPER_GUIDE.md`](docs/guides/DEVELOPER_GUIDE.md) |
| Security guide | [`docs/guides/SECURITY_GUIDE.md`](docs/guides/SECURITY_GUIDE.md) |
| Configuration reference | [`docs/reference/CONFIGURATION_REFERENCE.md`](docs/reference/CONFIGURATION_REFERENCE.md) |
| Development setup | [`docs/dev-setup.md`](docs/dev-setup.md) |
| Docs index | [`docs/README.md`](docs/README.md) |

---

## Contributing

We welcome contributions to the community edition. Please read the guidelines first:

- **Contributing guide:** [`docs/community/CONTRIBUTING.md`](docs/community/CONTRIBUTING.md)
- **Code of Conduct:** [`docs/community/CODE_OF_CONDUCT.md`](docs/community/CODE_OF_CONDUCT.md)
- **Security policy:** [`SECURITY.md`](SECURITY.md)
- **Issues & feature requests:** [GitHub Issues](https://github.com/vorsyghta/Vorsyghta/issues)

```bash
# Dev setup
git clone https://github.com/vorsyghta/Vorsyghta.git && cd Vorsyghta
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,test]"
pre-commit install
pytest
```

---

## About QuantumindSSI

Vorsyghta is a standalone product from [QuantumindSSI Innovation Labs](https://www.quantumindssi.com), built by its AI & Cyber Security research team. QuantumindSSI is a sovereign AI compute and robotics company (London, United Kingdom) working across edge computing, humanoid robotics, managed private AI, and cognition research. Visit [www.quantumindssi.com](https://www.quantumindssi.com) for full context.

---

## License

Vorsyghta Community Edition is open-source under the **Apache License 2.0** — free to use, modify, and distribute, including commercially. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) for details.

Vorsyghta is an open-core project: certain advanced platform capabilities are offered under a commercial license. See [`LICENSE`](LICENSE) for the full licensing statement.

---

*Vorsyghta — open the stargate: guide your security teams from simulation to resilience to discovery.*

*A QuantumindSSI Innovation Labs product — [www.quantumindssi.com](https://www.quantumindssi.com)*
