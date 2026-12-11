# Vorsyghta — Press Kit

**Product:** Vorsyghta — smart-contract security research with verified proofs of concept
**Company:** Vorsyghta
**Launch date:** 2026-12-10
**Contacts:** commercial@vorsyghta.io (licensing, pilots) · security@vorsyghta.io (disclosure, coordinated reporting)

---

## 1. Boilerplate (short)

Vorsyghta is an agentic cyber operations platform for authorized security validation. Its Web3 research capability, Vorsyghta, builds verifiable, reproducible proofs of concept for smart-contract vulnerability classes — reentrancy, oracle manipulation, access control, delegatecall hijack — executed entirely on a local chain, with impact measured from chain state and an evidence bundle a reviewer can replay. Every result is measured or explicitly flagged simulated. Live-network impact is out of scope by design.

## 2. Boilerplate (long)

Vorsyghta runs authorized security validation as one closed loop: scope → authorize → execute → observe → improve. Eight colour teams (White, Yellow, Red, Blue, Purple, Green, Orange, Black) operate over one typed event bus and an immutable, replayable audit trail; a discovery toolchain covers coverage-guided fuzzing, SAST, binary analysis, LLM-guided mutation, and crash triage; and every result carries a provenance state — Measured, Simulated, Generated, Validated, Unavailable.

Vorsyghta brings the same evidence contract to smart contracts. A vulnerability class, or a client's own deployed contract source, is compiled, deployed onto a local Anvil chain, and exploited with a declarative proof of concept. The runner records the chain profile, every contract, every transaction hash in execution order, and the measured pre/post balance deltas into an evidence bundle — then renders a structured report with CWE and CVSS 3.1 that feeds the platform's existing responsible-disclosure workflow (vendor notification, CVE request, embargo, publication).

Safety is a product boundary, not a policy document: the web3 safety controller is fail-closed, refuses any non-loopback RPC endpoint by name, requires an active engagement from the platform's engagement manager for every research run, and audit-logs each allow/deny decision. The built-in fixtures run against contracts the runner deploys itself; a real target requires an authorized engagement and still never broadcasts to a live network.

## 3. Positioning

**One line:** Prove the exploit. Keep the evidence.

**Elevator (30 seconds):** Most Web3 security reports tell you a scanner flagged a line. Vorsyghta tells you whether the bug is exploitable and what it costs — by running the exploit on a local copy of the contract, measuring the actual balance delta, and handing you a bundle you can replay on any machine. It never touches a live network.

**For protocol teams and auditors:** proof that survives review — same steps, same numbers, on a fresh fork.
**For red teams:** an engagement-gated Web3 capability inside the platform you already run, with the same safety and audit posture as your infrastructure work.
**For researchers:** a declarative PoC format and a disclosure pipeline, not a script dump.

## 4. Proof points (all measured)

| # | Claim | Evidence |
|---|---|---|
| 1 | 4/4 vulnerability-class PoCs verified with measured impact on a local chain | Evidence bundles per PoC, replayable via `vorsyghta web3 poc run-all --allow-no-engagement` |
| 2 | Reentrancy drained 9.0 ETH-equivalent from a vulnerable vault in 4 transactions | Bundle: `web3-reentrancy-vault` — native loss 9,000,000,000,000,000,000 wei, attacker gain recorded |
| 3 | Oracle manipulation over-borrowed 170 ETH-equivalent + 8,000 token units against a spot-price oracle in 8 transactions | Bundle: `web3-oracle-lending` |
| 4 | Unprotected `setOwner()` yielded 1,000 minted token units to a non-owner | Bundle: `web3-accesscontrol-owner` |
| 5 | Unchecked `updateImplementation()` + `delegatecall` drained ~10,005 ETH-equivalent in 4 transactions | Bundle: `web3-delegatecall-hijack` |
| 6 | 121-protocol BNB Smart Chain DeFi registry evaluated: 5 with retrievable source analyzed by two independent static analyzers (forge/Solar and slither 0.11.6), 2,223 located finding sites mapped to CWE (533 Solar + 1,690 slither), 7 high-severity CWE groups, 116 declared no-source-available | `bsc_cwe_assessment.json` |
| 7 | Three registry protocols carry high-severity CWE groups — AutoShark and Narwhalswap (CWE-841 reentrancy class, CWE-252 unchecked return), Stoxes.fun (CWE-284 arbitrary ETH send, CWE-400 resource exhaustion, CWE-347 signature verification) | `bsc_cwe_assessment.json` |
| 8 | Zero CVEs exist across the registry — verified against NVD, GitHub Security Advisories, and OSV, and reported as an absence rather than an implied clean bill | Same artefact, `cve_lookup_result` |

Every number above came from a named tool run in this repository. Where the work could not reach a finding, the report states the limit rather than implying a clean result: 116 of 121 registry protocols had no retrievable source, so no CWE was inferred for them.

## 5. Quotes

**On evidence:** "A scan tells you where to look. Vorsyghta tells you what it costs, with the transaction list to prove it."

**On safety:** "The RPC endpoint must be loopback. If you point it anywhere else, it refuses — before any request is made. That check is code, not policy."

**On scope:** "Vorsyghta runs your contract on a local chain. Broadcasting to mainnet is out of scope by design and needs its own authorization."

*(Quotes are drafted launch copy for review; attribute to named company spokespeople before external use.)*

## 6. Suggested headlines

- "Vorsyghta adds smart-contract proofs of concept that survive an auditor"
- "Local chain, measured impact, replayable evidence: Vorsyghta's take on Web3 security"
- "Vorsyghta: prove the exploit, keep the evidence — never touch the live network"

## 7. Product facts

| Fact | Value |
|---|---|
| Vulnerability classes covered | reentrancy, oracle manipulation, access control, delegatecall hijack, business logic |
| Execution environment | local Anvil chain, chain id 31337, JSON-RPC on 127.0.0.1 |
| Build toolchain | Foundry (`anvil`, `cast`, `forge`); fixtures pin solc 0.8.24 |
| Report taxonomy | CWE + CVSS 3.1 vector, severity, reproduction steps, remediation |
| Interfaces | CLI (`vorsyghta web3 …`) and MCP tools (`web3_chain_start`, `web3_chain_status`, `web3_target_bind`, `web3_poc_list`, `web3_poc_run`, `web3_report`, `web3_engagement_check`) |
| Authorization gate | platform engagement manager — active engagement, in-scope target, allowed research method; otherwise `ABORTED` |
| Public RPC endpoints denied by name | Infura, Alchemy, BscDataSeed, Ankr, Cloudflare, Coinbase, publicnode, llamarpc |
| Licensing | open-core; Apache-2.0 core, commercial enterprise modules |

## 8. Media assets

Visual assets (hero stills, capability diagrams, brand palette) live on device per the repo's media convention (`docs/visual-brand-identity.md` codifies the palette: midnight #0b0f14, lime #ff7a1a, signal cyan #2bbfd7, steel #2c3e50, warm paper #f5f3f0). Request current assets from commercial@vorsyghta.io.

## 9. Do / Don't for press

| Do | Don't |
|---|---|
| Say "verified proof of concept on a local chain" | Say "exploited the protocol" — no live network is ever touched |
| Cite CWE + CVSS 3.1 and the measured impact | Imply coverage the evidence does not carry |
| State that 116 of 121 registry protocols had no retrievable source | Call the absence of CVEs a clean bill |
| Frame agents as assistants under human approval | Say automation replaces security judgment |