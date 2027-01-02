# Vorsyghta Community Edition — Documentation

> **Start here.** Vorsyghta Community Edition is the open-source (Apache 2.0)
> core of the Vorsyghta platform: a template-driven threat simulation engine,
> four colour teams (Red, Blue, White, Yellow), a zero-day research toolchain,
> and a safety-first CLI command center.
>
> Vorsyghta is powered by [QuantumindSSI Innovation Labs](https://www.quantumindssi.com)
> — a product of its AI & Cyber Security research team.

## Documentation Map

| Topic | Document |
|-------|----------|
| User guide (install, configure, run) | [`guides/USER_GUIDE.md`](guides/USER_GUIDE.md) |
| Developer guide (architecture, contributing) | [`guides/DEVELOPER_GUIDE.md`](guides/DEVELOPER_GUIDE.md) |
| Security guide (safe deployment & use) | [`guides/SECURITY_GUIDE.md`](guides/SECURITY_GUIDE.md) |
| Configuration reference | [`reference/CONFIGURATION_REFERENCE.md`](reference/CONFIGURATION_REFERENCE.md) |
| Development setup | [`dev-setup.md`](dev-setup.md) |
| Contributing | [`community/CONTRIBUTING.md`](community/CONTRIBUTING.md) |
| Code of Conduct | [`community/CODE_OF_CONDUCT.md`](community/CODE_OF_CONDUCT.md) |
| Security policy (vulnerability reporting) | [`../SECURITY.md`](../SECURITY.md) |
| Compliance documentation (GDPR, audit) | [`compliance/`](compliance/) |

## Community Scope

The community edition ships:

- **Core simulation engine** — LLM-driven scenario generation and execution
- **Four colour teams** — Red (offense tooling), Blue (safety guardrails),
  White (governance), Yellow (templates & provisioning)
- **Research toolchain** — fuzzing methods, finding classification,
  vulnerability reporting, engagement management, disclosure workflow
- **Threat hunting CLI** — CVE lookups (NVD) and CISA KEV checks
- **Safety framework** — content filtering, PII detection, rate limiting,
  authorization validation
- **Template system** — version-controllable YAML threat scenarios
- **Sanctioned target pipeline** — OWASP Juice Shop for measurable validation

Advanced platform capabilities (multi-team orchestration, event sourcing,
enterprise integrations, and managed services) are available under a separate
commercial license. See [`LICENSE`](../LICENSE) for details.
