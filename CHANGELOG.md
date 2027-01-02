# Changelog

All notable changes to the Vorsyghta Community Edition will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-30

### 🎉 Initial Community Release

First open-source release of Vorsyghta under the Apache 2.0 license — the
community edition of the AI-powered threat simulation platform.

### Added

#### Core Simulation Engine
- LLM-driven threat scenario generation and execution pipeline
- YAML template system with schema validation
- Simulation output models with provenance (measured · simulated · AI-generated · fallback)

#### Colour Teams (Community Scope)
- **White team** — rules of engagement, scope enforcement, risk governance
- **Red team tooling** — threat hunting CLI (CVE/KEV lookups, hunt hypotheses), zero-day research operations
- **Blue team primitives** — content safety filtering, responsible-use guardrails
- **Yellow team** — scenario template validation, sanctioned-target provisioning

#### Research Toolchain
- Fuzzing methods (stateful session, race condition, Java deserialization, SpEL injection, IDOR)
- Finding classification and scoring
- Vulnerability reporting (CWE, CVSS, reproduction steps)
- Engagement management (rules of engagement, target inventories, authorization)
- Disclosure workflow (CVE coordination, vendor notification, embargo tracking)
- LLM-guided mutation (grammar-aware, protocol-aware, boundary, injection, semantic, crash-guided)

#### LLM Provider Abstraction
- OpenAI, Anthropic, OpenRouter, Azure OpenAI, NVIDIA, Ollama (local/offline),
  Hugging Face, llama.cpp, pydantic-ai providers
- Provider manager with placeholder-credential detection

#### Safety Framework
- Content filtering with blocklist patterns and risk-level scoring
- PII detection (SSN, credit cards, etc.)
- Authorization token validation
- Rate limiting

#### Sanctioned Target Pipeline
- OWASP Juice Shop compose fragment (`docker/targets/juice-shop.yml`)
- Juice Shop web pentest scenario template with known ground truth

#### Command Center (CLI)
- `simulate`, `validate`, `safety`, `status`, `hunt`, `research` commands

### Documentation
- User guide, developer guide, security guide
- Configuration reference
- Contributing guide and Contributor Covenant code of conduct
- Compliance documentation (GDPR, audit logging)

[Unreleased]: https://github.com/vorsyghta/Vorsyghta/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/vorsyghta/Vorsyghta/releases/tag/v0.1.0
