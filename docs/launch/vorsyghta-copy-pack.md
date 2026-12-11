# Vorsyghta — Launch Copy Pack

Source-of-truth copy for launch announcements across LinkedIn, X, Dev.to, and GitHub. Governance follows `docs/content-bible.md` §5 and `docs/content-calendar.md` §1: every substantive claim carries a provenance tag, offensive capability is always framed with authorization and human approval, and no superlatives appear without measured backing.

**Provenance tag convention:** `[Measured]` = a named tool or data source produced the record · `[Simulated]` = deterministic scenario · `[Generated]` = model produced it.

---

## 1. Announcement — LinkedIn (launch day)

**Hook:** Most Web3 security reports tell you a scanner flagged a line. We built the thing that tells you whether the bug is real and what it costs.

**Body:**

Vorsyghta runs your contract on a local Anvil chain — never a live network — exploits the vulnerability class with a declarative proof of concept, and measures the impact from chain state.

What that produced, measured:

- reentrancy: 9.0 ETH-equivalent drained from a vulnerable vault in 4 transactions [Measured]
- oracle manipulation: 170 ETH-equivalent plus 8,000 token units over-borrowed against a spot-price oracle in 8 transactions [Measured]
- access control: 1,000 token units minted by a non-owner after an unprotected `setOwner()` [Measured]
- delegatecall hijack: ~10,005 ETH-equivalent drained through an unchecked `updateImplementation()` [Measured]

Every run writes an evidence bundle — chain profile, every contract, every transaction hash in execution order, measured balance deltas — that a reviewer replays on a fresh local fork and gets the same numbers. CVE scans across NVD, GitHub Advisories, and OSV are recorded, zero hits and all, rather than implied. [Measured]

At registry scale: 121 BNB Smart Chain DeFi protocols evaluated, 5 with retrievable source analyzed by two independent static analyzers (forge/Solar and slither 0.11.6), 2,223 located finding sites mapped to CWE, 7 high-severity CWE groups — and 116 protocols declared no-source-available rather than called clean. [Measured]

Authorized use only: sanctioned targets, active engagement, loopback only. Human approval remains explicit.

CTA: Request a demo → commercial@vorsyghta.io

#AppSec #DevSecOps #Web3 #ZeroDay

---

## 2. Announcement — X thread (launch day)

**T1/6** Vorsyghta: smart-contract proofs of concept that survive an auditor.

**T2/6** Your contract is compiled, deployed on a local Anvil chain, and exploited. The runner measures the balance delta before and after. That number is the report. [Measured]

**T3/6** Reentrancy drained 9.0 ETH-equivalent in 4 transactions. Oracle manipulation over-borrowed 170 ETH-equivalent plus 8,000 token units. Delegatecall hijack took ~10,005 ETH-equivalent through an unchecked `updateImplementation()`. [Measured]

**T4/6** Every run writes an evidence bundle: chain profile, contracts, every tx hash in order, measured impact. Replay it on a fresh fork — same steps, same numbers.

**T5/6** Safety is code, not policy. Non-loopback RPC endpoints are refused by name — Infura, Alchemy, BscDataSeed, Ankr, publicnode — before any request is made. No active engagement → the run aborts. [Measured]

**T6/6** We never broadcast to a live network. That step needs its own authorization. Docs: vorsyghta.com/docs · Demo: commercial@vorsyghta.io

---

## 3. Dev.to — technical walkthrough

**Title:** "Verified smart-contract exploits on a local chain: how Vorsyghta measures impact instead of estimating it"

**Outline:**

1. **The gap.** A SAST finding is a location. A proof of concept is a cost. Most toolchains stop at the first.
2. **Declarative PoCs.** Each exploit is a list of typed steps — `deploy`, `fund`, `approve`, `call`, `borrow`, `drain`, `mint`, `manipulate`, `verify` — resolvable by contract name and account alias, with calldata produced by `cast` so selectors always match the toolchain.
3. **Measured impact.** Native and token balances are read from chain state before and after the run. The delta is the finding. No estimates.
4. **The evidence bundle.** Network profile, deployed contracts, transaction hashes in execution order, measured deltas, `simulation: true`. `vorsyghta web3 report` maps the bundle to CWE + CVSS 3.1 on the platform's existing finding schema.
5. **Binding a real contract.** Provide a local `.sol` file or Foundry project and the in-scope address; the runner records sha256 of the code as built against sha256 of the code at the address. `matches: true` proves the code path.
6. **Safety posture.** Fail-closed controller: loopback RPC or none, active engagement required, in-scope target, allowed research method, audit-logged decisions either way.
7. **Reproduction.** `vorsyghta web3 check-env` → `poc run-all --allow-no-engagement` → `web3 report`. Paste the bundle replay.

Provenance note: all numbers in the walkthrough come from runs against local Anvil chains and are tagged `[Measured]`.

---

## 4. GitHub release note

**Release:** Vorsyghta — web3 security research module

**What's in:**

- `vorsyghta/web3/` — safety controller (fail-closed, loopback-only, engagement-gated), Anvil fork manager, declarative PoC runner, `cast`-backed ABI encoder, contract binding from local source, evidence bundle and report renderer on the existing finding schema.
- CLI: `vorsyghta web3 check-env|chain|poc|target|report`.
- MCP: `web3_chain_start`, `web3_chain_status`, `web3_target_bind`, `web3_poc_list`, `web3_poc_run`, `web3_report`, `web3_engagement_check` — same safety and engagement rules as the CLI.
- Sanctioned target registry: 121 BNB Smart Chain DeFi protocols (88 contract addresses, 33 protocol surfaces) in `templates/sanctioned_targets/bsc_defi_protocols.yaml`.
- Verified PoC suite: 4 classes, 4/4 verified with measured impact on local chains. [Measured]
- Registry evaluation artefact: `bsc_cwe_assessment.json` — 121 protocols evaluated; 5 with retrievable source analyzed by forge/Solar (Solidity ≥0.8) and slither 0.11.6 (102 detectors, all versions); 2,223 located finding sites mapped to CWE (533 Solar + 1,690 slither); 7 high-severity CWE groups across AutoShark, Narwhalswap, Stoxes.fun; 116 protocols declared no-source-available (no CWE inferred); zero CVEs recorded across NVD, GitHub Advisories, and OSV. [Measured]

**Safety note:** no code path broadcasts to a live network. Non-loopback RPC endpoints are refused before any request. Runs without an active engagement abort.

**Reproduce:** `vorsyghta web3 check-env && vorsyghta web3 poc run-all --allow-no-engagement && vorsyghta web3 report`.

---

## 5. Sales one-liners (email / call openers)

- "We run the exploit on a local copy of the contract and hand you the transaction list with the measured loss." 
- "Every finding ships with CWE, CVSS 3.1, reproduction steps, and a bundle you can replay — or it doesn't ship at all."
- "No live network transaction. Ever. That check is enforced in code, before any request is made."
- "116 of 121 protocols in our evaluated registry had no retrievable source, so we declared them — we did not call them clean."

## 6. Reusable claim blocks (with provenance)

| Claim | Provenance | Source artefact |
|---|---|---|
| 4/4 PoC classes verified with measured impact on local chains | [Measured] | evidence bundles per PoC id |
| 2,223 finding sites located (file:line) across 5 source-available protocols — 533 by forge/Solar (Solidity ≥0.8), 1,690 by slither 0.11.6 | [Measured] | `bsc_cwe_assessment.json` |
| 7 high-severity CWE groups located across AutoShark, Narwhalswap, and Stoxes.fun (CWE-841, CWE-252, CWE-284, CWE-400, CWE-347) | [Measured] | `bsc_cwe_assessment.json` |
| 121 protocols evaluated; 116 declared no-source-available with no CWE inferred | [Measured] | `bsc_cwe_assessment.json` |
| Zero CVE records across NVD, GitHub Security Advisories, OSV for every registry protocol | [Measured] | `bsc_cwe_assessment.json` → `cve_lookup_result` |
| Public RPC endpoints denied by name; non-loopback `cast --rpc-url` blocked in the shell gate | [Measured] | `vorsyghta/web3/safety.py` |
| Runs without an active engagement are aborted before execution | [Measured] | `vorsyghta/web3/safety.py`, `vorsyghta/research/engagement.py` |