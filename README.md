# Vorsyghta — Community Edition

**The agentic cyber stargate: simulate adversaries, defend with evidence, and hunt zero-days — through one command center, from one portal.**

**Why teams use it**

- 🎯 **One command center, four colour teams** — `vorsyghta simulate` runs threat scenarios through White (rules of engagement), Yellow (provisioning), Red (attack), and Blue (defence) over one typed event bus.
- 🧠 **Intelligence aimed at the real organisation** — MITRE ATT&CK v14 coverage, threat hunting hypotheses, and responsible disclosure workflow.
- 🔬 **Beyond known CVEs** — fuzzing, SAST, crash triage, LLM-guided mutation, and a responsible-disclosure workflow.
- 🛡️ **Evidence, not theatre** — every result carries provenance (measured · simulated · AI-generated · fallback).
- 🔓 **Open core, Apache 2.0** — free to use, modify, and distribute, including commercially.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20v14-red.svg)](https://attack.mitre.org/)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](docs/community/CONTRIBUTING.md)

> **Vorsyghta** (noun) — *a guide who leads the way.* We guide security teams from "we ran a phishing test once a year" to "we continuously simulate, detect, hunt, discover zero-days, and prove our controls against realistic adversaries."

---

## The Stargate & Command Center

Vorsyghta is the **stargate** — the gate between an organisation and its own adversarially tested posture. The **command center** is where your security operation runs: colour teams, one event bus, one workspace. The **portal** is how you get in — trial, workspace, evidence, and auditor access from a single entry point.

The stargate is fail-closed: it only opens for authorized work. It is built for authorized security testing, training, control validation, compliance, and vulnerability research — never for malicious activity.

---

## Platform Scope — Community Edition

Vorsyghta Community Edition is the open-source core of the Vorsyghta platform. It ships with **four colour teams** and the foundational toolchain:

| # | Capability | What it delivers | Status |
|---|---|---|---|
| **1** | **Four colour teams** | White (rules of engagement & scope), Yellow (provisioning & infrastructure), Red (threat simulation & attack), Blue (defence & detection) | **Shipped** |
| **2** | **Threat simulation engine** | LLM-driven scenario generation, YAML template system, execution pipeline | **Shipped** |
| **3** | **Zero-day research** | Fuzzing, finding classification, vulnerability reporting, disclosure workflow | **Shipped** |
| **4** | **Command center & CLI** | Single command-line interface, configuration, safety guardrails, audit trail | **Shipped** |

The remaining three colour teams (Purple, Green, Orange, Black), the intelligence stack, VM-based autonomous attack agent, MCP server, RAG, RLHF, Django REST API, RBAC, enterprise integrations, and quantum/PQC modules are **commercial** and available in the Vorsyghta-Master repository under a separate commercial license.

---

## What Vorsyghta Actually Is

Vorsyghta is not just a phishing simulator or a training platform. It is the **agentic cyber stargate** — one command center for your security operation.

### 1. Threat Simulation & Red Team Operations

LLM-driven agents plan and execute threat scenarios across the MITRE ATT&CK kill chain — phishing, social engineering, credential stuffing — against sanctioned targets (e.g., OWASP Juice Shop). The simulation adapts based on live results.

**What's implemented:**
- **Simulation engine** (`vorsyghta/core/simulator.py`) — scenario orchestration and execution
- **White team** (`vorsyghta/core/white_team.py`) — rules of engagement, scope enforcement, risk governance
- **Red team** (`vorsyghta/cli/hunt.py`, `vorsyghta/cli/research.py`) — threat hunting, CVE/KEV intelligence, hunt hypotheses
- **Blue team** — detection rule points, log analysis, safety checking
- **Yellow team** — Docker/provisioning basics, template validation, health checks
- **MCP-compatible LLM providers** — OpenAI, Anthropic, OpenRouter, Ollama, Azure, NVIDIA

### 2. Zero-Day Vulnerability Research

Vorsyghta's discovery toolchain extends beyond known-vulnerability scanning into finding new vulnerabilities.

**What's implemented:**
- **Fuzzing methods** (`vorsyghta/research/fuzzing_methods.py`) — stateful session fuzzing, race condition fuzzing, IDOR fuzzing, SpEL injection fuzzing
- **Finding classification** (`vorsyghta/research/finding_classifier.py`) — classify and score discovered findings
- **Vulnerability reporting** (`vorsyghta/research/vuln_report.py`) — structured findings with CWE, CVSS, reproduction steps
- **Engagement management** (`vorsyghta/research/engagement.py`) — rules of engagement, target inventories, authorization
- **Disclosure workflow** (`vorsyghta/research/disclosure.py`) — CVE coordination, vendor notification, embargo tracking
- **LLM-guided mutation** (`vorsyghta/research/llm_mutator.py`) — grammar-aware and protocol-aware mutation strategies

### 3. Command Center & Safety

- **CLI** (`vorsyghta/cli/main.py`) — `simulate`, `validate`, `safety`, `status`, `hunt`, `research` commands
- **Configuration** (`vorsyghta/config/`) — YAML-based configuration system
- **Safety primitives** (`vorsyghta/safety/`) — content filter, safety models, guardrails
- **Utilities** (`vorsyghta/utils/`) — logging, auto content saver
- **Datasets** (`vorsyghta/datasets/`) — basic dataset processing framework

---

## The Colour Teams

| Team | Role | Mission | Status |
|------|------|---------|--------|
| 🔴 **Red** | Offense | Threat simulation and attack scenarios on sanctioned targets | Implemented |
| 🔵 **Blue** | Defence | Detection points, log analysis, safety checking | Implemented |
| ⚪ **White** | Governance | Rules of engagement, scope enforcement, risk governance | Implemented |
| 🟡 **Yellow** | Builders | Provisioning, infrastructure validation, health checks | Implemented |

The Purple (coaching), Green (remediation), Orange (code review), and Black (scoring) teams are commercial modules in Vorsyghta-Master.

---

## Quick Start

### Prerequisites

- Python 3.11+
- An LLM provider key (OpenAI, Anthropic, OpenRouter, Azure, NVIDIA) **or** a local Ollama instance
- For VM-based operations: Docker, Proxmox VE, or libvirt/KVM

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
# Copy environment template
cp .env.example .env

# Set at least one LLM provider key
export OPENROUTER_API_KEY="your-key-here"
# export OPENAI_API_KEY="..."
# export ANTHROPIC_API_KEY="..."
# export AZURE_OPENAI_API_KEY="..."

# Edit config.yaml to select your provider and safety settings
```

### Run a Threat Simulation

```bash
vorsyghta --help
vorsyghta templates validate-all
vorsyghta simulate -s templates/sanctioned_targets/juice_shop_web_pentest.yaml --dry-run
vorsyghta simulate -s templates/executive_phishing.yaml
```

### Run the Sanctioned Target Pipeline (OWASP Juice Shop)

To validate the simulation engine against a target with known ground truth:

```bash
# 1. Bring up Juice Shop target
bash scripts/run_sanctioned_target.sh --target juice-shop --keep

# 2. Run the simulation against it
vorsyghta simulate \
  -s templates/sanctioned_targets/juice_shop_web_pentest.yaml \
  -t http://localhost:3000 \
  -o juice_shop_findings.json

# 3. Tear down when done
bash scripts/run_sanctioned_target.sh --down
```

> **Caveat:** Juice Shop has known, intentional vulnerabilities. It validates the simulation pipeline — it is **not** zero-day research. Genuine zero-day work targets real software in a sanctioned engagement scope.

---

## Template System

Threat scenarios are defined as version-controllable YAML — readable by humans, diffable in git, and validated by the CLI:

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

---

## Discovery Toolchain Details

### Fuzzing Tools

| Tool | Use Case |
|------|----------|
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

---

## Security, Safety & Responsible Use

Vorsyghta is a **defensive** security platform, and the stargate is fail-closed: the gate only opens for authorized work.

- **Safety framework** — content filtering, unsafe-keyword blocking, PII masking, command safety gate, rate limiting, scenario approval for destructive operations, full audit logging.
- **Authorized use cases** — security awareness training, authorized red/purple team exercises, control validation, compliance evidence, vulnerability research under authorized scope, research and education.
- **Prohibited use cases** — actual attacks, unauthorized access, harassment, bypassing security controls, any illegal activity.
- **Compliance mappings** — GDPR, PCI-DSS, SOC 2, ISO 27001.

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting.

---

## Technology Stack

- **Language:** Python 3.11+
- **CLI:** Click, Rich
- **LLM providers:** OpenAI, Anthropic, OpenRouter, Azure OpenAI, NVIDIA, Ollama (local/offline)
- **Async:** asyncio, aiohttp, httpx
- **Configuration:** Pydantic v2, YAML schemas
- **Validation & config:** Pydantic v2, YAML schemas
- **Observability:** structlog, Prometheus client
- **Security:** python-jose, passlib/bcrypt, cryptography, Bandit
- **Deployment:** Docker, Docker Compose
- **Code quality:** black, isort, flake8, mypy, pre-commit, pytest

---

## Documentation

| Topic | Link |
|-------|------|
| User guide | [`docs/community/CONTRIBUTING.md`](docs/community/CONTRIBUTING.md) |
| Security guide | [`SECURITY.md`](SECURITY.md) |
| Licensing & component matrix | [`docs/licensing/COMPONENT_MATRIX.md`](docs/licensing/COMPONENT_MATRIX.md) |

---

## Contributing

We welcome contributions to the open-source core. The commercial modules are not accepting external contributions at this time.

- **Contributing guide:** [`docs/community/CONTRIBUTING.md`](docs/community/CONTRIBUTING.md)
- **Code of Conduct:** [`docs/community/CODE_OF_CONDUCT.md`](docs/community/CODE_OF_CONDUCT.md)
- **Security policy:** [`SECURITY.md`](SECURITY.md)
- **Issues & feature requests:** [GitHub Issues](https://github.com/vorsyghta/Vorsyghta/issues)
- **Discussions:** [GitHub Discussions](https://github.com/vorsyghta/Vorsyghta/discussions)

```bash
# Dev setup
git clone https://github.com/vorsyghta/Vorsyghta.git && cd Vorsyghta
python -m venv .venv && source .venv/bin/activate
pip install -e .
pre-commit install
pytest
```

---

## Licensing

Vorsyghta Community Edition is **open-source** under the **Apache License 2.0**.

- **Open source core** — see [`LICENSE`](LICENSE) (Apache 2.0). Free to use, modify, and distribute, including commercially.
- **Commercial modules** — see [`docs/licensing/COMPONENT_MATRIX.md`](docs/licensing/COMPONENT_MATRIX.md) for the full component-by-component breakdown and commercial terms. Commercial modules are available in the Vorsyghta-Master repository under a separate commercial license agreement. Contact **commercial@vorsyghta.io** for licensing.

The open-source core is licensed under **Apache 2.0**. Commercial modules are separately licensed. See [`LICENSE`](LICENSE) and [`docs/licensing/COMPONENT_MATRIX.md`](docs/licensing/COMPONENT_MATRIX.md) for details.

---

*Vorsyghta — open the stargate: guide your security teams from simulation to resilience to discovery.*
