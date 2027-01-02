# Vorsyghta Free Security Reviews — Web3 Projects

> **Maintained by the Vorsyghta team.** This document is the canonical description of
> the free security review channel. The Vorsyghta team reviews every request that
> arrives through it.
>
> Vorsyghta is powered by [QuantumindSSI Innovation Labs](https://www.quantumindssi.com)
> — a product of its AI & Cyber Security research team.

**Public page:** https://vorsyghta.github.io/Vorsyghta/
**Request a review:** [open a Security Review Request issue](https://github.com/vorsyghta/Vorsyghta/issues/new?template=security_review_request.yml&labels=security-review)

---

## What this is

A free security review channel for **crypto and web3 founders and project teams**.
Tell us what to look at, what its limits are, and who can authorize it.

**Submitting a request does not start any testing. Scope and written approval come
first.** No asset is touched until the Vorsyghta team and the requester agree the
scope in writing.

## How the channel works

| Step | What happens |
|------|--------------|
| **1. Like / Fork / Watch** | Star the repo and fork it — the kit is Apache 2.0, build on it. Reactions on this channel's issues and discussions are how the community shows support. |
| **2. Request** | Open a [Security Review Request](https://github.com/vorsyghta/Vorsyghta/issues/new?template=security_review_request.yml&labels=security-review) issue using the structured template: your project, chains, repositories, scope, limits, and authorizer. |
| **3. Triage** | The Vorsyghta team reviews the request, clarifies scope, and confirms authorization. |
| **4. Written approval** | Scope and written approval are agreed **before any testing**. No approval, no testing — the stargate stays closed. |
| **5. Review** | Authorized review runs on the agreed scope using the Vorsyghta toolchain (SAST, fuzzing, finding classification, structured reporting). |
| **6. Findings** | You receive structured findings — CWE-mapped, CVSS-scored, with reproduction steps — plus remediation guidance. |

## What we review

- **Smart contracts** — Solidity and related languages; verified contract links help
- **Repositories** — public GitHub repositories; private repositories reviewed via
  arranged read-only access
- **Services & infrastructure** — web3 services, APIs, and deployment surfaces in scope
- **Chains** — Ethereum, Solana, Base, and other EVM/SVM ecosystems (state your chains
  in the request)

## Ground rules (non-negotiable)

1. **Never send private keys, seed phrases, passwords, or API tokens.** Vorsyghta
   does not need them for this application — and no legitimate reviewer ever does at
   intake.
2. **Authorization is required.** The requester must be authorized to request a review
   of the listed assets (the request template enforces this with a confirmation).
3. **No testing without written approval.** Submitting a request is an enquiry, not a
   permission slip.
4. **Scope is scope.** Findings stay within the agreed scope and limits.
5. **Public issues stay secret-free.** Requests are public GitHub issues — describe
   assets and scope, never credentials. Contact details should be ones you are
   comfortable publishing (e.g., your GitHub profile).

## Who reviews

Requests are triaged and reviewed by the **Vorsyghta team** (QuantumindSSI Innovation
Labs — AI & Cyber Security research team). Reviews follow the same fail-closed,
authorized-work discipline as the Vorsyghta platform itself.

## Related

- Repository: https://github.com/vorsyghta/Vorsyghta
- Discussions (community channel): https://github.com/vorsyghta/Vorsyghta/discussions
- Security policy (reporting vulnerabilities *in Vorsyghta itself*):
  [`SECURITY.md`](../../SECURITY.md)
- Research toolchain behind the reviews:
  [`vorsyghta/research/`](../../vorsyghta/research/)

---

*Vorsyghta — open the stargate: guide your security teams from simulation to
resilience to discovery.*

*A QuantumindSSI Innovation Labs product — [www.quantumindssi.com](https://www.quantumindssi.com)*
