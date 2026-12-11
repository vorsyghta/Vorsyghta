# Web3 Security Assessment — Vorsyghta Web3 Research Module

**Report type:** Smart-contract security research record
**Prepared by:** Vorsyghta Security Team
**Report date:** 2026-12-10
**Provenance:** every finding below is **[Measured]** — produced by a named tool, with an evidence artefact on disk. Nothing in this report is simulated, estimated, or generated.

---

## 1. Scope and authorization

| Field | Value |
|---|---|
| Capability under test | `vorsyghta/web3/` — local-chain proof-of-concept runner for smart-contract vulnerability classes |
| Chains touched | Local Anvil chains, chain id 31337, JSON-RPC on `127.0.0.1` only |
| Live networks touched | **None.** The safety controller refuses a non-loopback RPC endpoint before any request is made (`vorsyghta/web3/safety.py`) |
| Sanctioned target registry | `templates/sanctioned_targets/bsc_defi_protocols.yaml` — 121 BNB Smart Chain DeFi protocols (88 contract addresses, 33 protocol surfaces), aggregate TVL $17,245,423 USD as captured in the registry snapshot |
| Authorization model | Active engagement via the platform's existing engagement manager (`vorsyghta/research/engagement.py`); PoC runs without an active engagement are `ABORTED` |

### Safety gate (enforced, not documented)

`Web3SafetyController` is fail-closed and validates before execution:

| Check | Behaviour |
|---|---|
| RPC endpoint | Loopback or private-lab only; public RPC endpoints (Infura, Alchemy, BscDataSeed, Ankr, Cloudflare, Coinbase, publicnode, llamarpc) are denied by name |
| Chain id | 31337 (local) only |
| Engagement | Required and must be `ACTIVE`; target address must be inside engagement scope; research method must be allowed by the rules of engagement |
| Shell commands | Only `cast`, `anvil`, `forge`, `curl`, `jq`, `python3`, `python`; `rm -rf`, `curl`, `wget`, `ssh`, `nc`, `pip install` and `cast --rpc-url <non-loopback>` are blocked |
| Decision log | Every allow/deny decision is audit-logged either way |

---

## 2. What was executed

Two classes of work were run, both recorded with on-disk evidence.

### 2.1 Verified proof-of-concept suite (local chain)

Four vulnerability classes were modelled on fixture contracts deployed to a local Anvil chain and exploited with attacker contracts. Impact was measured as pre/post balance deltas from chain state.

| PoC id | Class | CWE | CVSS 3.1 | Transactions | Measured impact |
|---|---|---|---|---|---|
| `web3-reentrancy-vault` | reentrancy | CWE-841 | 8.6 (high) | 4 on-chain txs | 9.0 ETH-equivalent (9,000,000,000,000,000,000 wei) drained from `VulnerableVault` to `ReentrancyAttacker` |
| `web3-oracle-lending` | oracle_manipulation | CWE-345 | 7.0 (high) | 8 on-chain txs | 170 ETH-equivalent (170,000,000,000,000,000,000 wei) + 8,000 token units over-borrowed against a spot-reserve price oracle |
| `web3-accesscontrol-owner` | access_control | CWE-284 | 8.4 (high) | 3 on-chain txs | 1,000 token units minted to a non-owner after an unprotected `setOwner()` call |
| `web3-delegatecall-hijack` | delegatecall | CWE-829 | 8.8 (critical) | 4 on-chain txs | 10,004,999,958,772,830,907,632 wei (~10,005 ETH-equivalent) drained from `DelegatingVault` after an unchecked `updateImplementation()` |

Reproduce (requires Foundry on PATH):

```bash
export PATH="$HOME/.foundry/bin:$PATH"
vorsyghta web3 check-env
vorsyghta web3 poc run-all --allow-no-engagement     # built-in fixtures only
vorsyghta web3 report --evidence-dir /tmp/vorsyghta-web3-evidence
```

Each run writes `/tmp/vorsyghta-web3-evidence/<poc-id>/evidence.json` containing the network profile, every deployed contract, every transaction hash in execution order, and the measured balance deltas. Every bundle carries `"simulation": true` — by definition nothing here touched a live chain.

### 2.2 BSC DeFi protocol registry — CWE evaluation

The sanctioned registry of 121 BNB Smart Chain DeFi protocols was evaluated for source availability, then analyzed with **two independent static analyzers** across all Solidity versions: `forge`/Solar (Solidity ≥0.8.0) and `slither-analyzer` 0.11.6 (102 detectors, all versions). Findings carry CWE ids and file:line locations, and the results feed the platform's existing SAST report path (`vorsyghta.research.vuln_report.ReportGenerator.generate_from_sast`). Full machine-readable output: `bsc_cwe_assessment.json`.

| Outcome | Count |
|---|---|
| Protocols evaluated | 121 |
| Source retrievable, compiled, and analyzed | 5 |
| No source available — declared, no CWE inferred | 116 |
| Distinct located finding sites (file:line) | 2,223 — 533 from forge/Solar, 1,690 from slither |
| CWE groups by severity | 7 high · 32 medium · 14 low · 6 informational |
| Protocols with at least one high-severity CWE group | 3 (AutoShark, Narwhalswap, Stoxes.fun) |
| Protocol with CVSS-scored findings | Stoxes.fun (solc 0.8.26 source analyzed by both analyzers) |
| CVEs found (NVD, GitHub advisories, OSV) | **0** for every protocol in the registry |

CWE mix across all located sites:

| CWE | Sites | Meaning |
|---|---|---|
| CWE-1059 | 705 | insufficient documentation (informational) |
| CWE-834 | 508 | uncontrolled recursion / calls in loops |
| CWE-841 | 333 | improper enforcement of behavioral workflow (reentrancy class) |
| CWE-252 | 166 | unchecked return value |
| CWE-681 | 107 | incorrect numeric type conversion |
| CWE-1284 | 92 | improper validation of specified quantity |
| CWE-367 | 55 | TOCTOU race condition |
| CWE-778 | 48 | insufficient audit logging |
| CWE-457 | 46 | use of uninitialized data |
| CWE-480 | 35 | incorrect operator |
| CWE-1104 / CWE-1188 / CWE-710 / CWE-1339 / CWE-628 | 29 / 30 / 10 / 46 / 5 | unused pragma / insecure default / improper verification / precision / operator order |
| CWE-284 / CWE-400 / CWE-570 / CWE-347 / CWE-1295 | 2 / 2 / 2 / 1 / 1 | access control · unbounded resource use · always-false expression · signature verification · locked ether |

#### Per-protocol results

| Protocol | Registry address | Toolchain | Finding sites | High-severity CWE groups |
|---|---|---|---|---|
| BurgerSwap | `0xae9269f27437f0fcbc232d39ec814844a51d6b8f` | per-file 0.5.16–0.6.12 | 1,124 | 0 |
| AutoShark | `0xdd97ab35e3c0820215bc85a395e13671d84ccba2` | solc 0.6.12, OZ v3.3.0 pinned | 471 | 2 (CWE-841, CWE-252) |
| Stoxes.fun | `0x95c7bd108fd67ae14705577ead2361c3abfb9999` | solc 0.8.26 | 438 | 3 (CWE-284, CWE-400, CWE-347) |
| Narwhalswap | `0xa1303e6199b319a891b79685f0537d289af1fc83` | solc 0.6.12 | 95 | 2 (CWE-841, CWE-252) |
| BorB | `0xfcc9b8a55f63b1fec16622f02c64d85cc53d38a6` | solc 0.8.19 | 95 | 0 |

#### High-severity located findings

| Protocol | CWE | Sites | Detector kinds / top locations |
|---|---|---|---|
| Stoxes.fun | CWE-284 (CVSS 8.4, high) | 2 | `arbitrary-send-eth` — `src/bnb/StoxesBnbNativeRouter.sol:297`, `src/bnb/vaults/StoxesBnbAdminFloorReserveVault.sol:72` |
| Stoxes.fun | CWE-400 (CVSS 7.5, high) | 2 | `return-bomb` — `src/bnb/candidates/StoxesBnbAuditedTaxToken.sol:40`, `src/bnb/libraries/BnbQuotePayout.sol:20` |
| Stoxes.fun | CWE-347 (CVSS 7.4, high) | 1 | `ecrecover` — `src/bnb/vaults/StoxesBnbGiftVault.sol:115` |
| AutoShark | CWE-841 (high) | 49 | `contracts/pool/SharkPool.sol:211,292,320`; `contracts/strategy/PantherFlipVault.sol:187,212,235,268,273,375,415`; `StrategyCompoundFlip.sol:209,243,338`; `PantherVault.sol:161` |
| AutoShark | CWE-252 (high) | 47 | `contracts/pool/SharkPool.sol:229`; `PantherFlipVault.sol:66`; `StrategyCompoundFlip.sol:130,243,284,301` |
| Narwhalswap | CWE-841 (high) | 17 | `contracts/NarwhalswapFactory.sol:29`; `NarwhalswapPair.sol:135,160,45`; `NarwhalswapRouter.sol:341,358`; `libraries/TransferHelper.sol:7,13,19,25` |
| Narwhalswap | CWE-252 (high) | 7 | `contracts/NarwhalswapRouter.sol:35,105,214,323`; `libraries/NarwhalswapLibrary.sol:31` |

Stoxes.fun additionally carries CVSS-scored medium groups (CWE-841 at 6.8 with 145 sites; CWE-681 at 5.9 with 100 sites; CWE-1339, CWE-628, CWE-1295 at 5.9; CWE-1284, CWE-570 at 5.3; CWE-252 at 4.8 with 42 sites; CWE-778, CWE-834, CWE-367 at 4.2), plus low-severity CWE-457 and CWE-480. BorB carries medium groups CWE-834 (26), CWE-841 (18), CWE-681 (7), CWE-1284 (3), CWE-252 (22), CWE-367 (2), CWE-778 (13), CWE-570 (2) and low CWE-457 (2). Full per-site lists are in `bsc_cwe_assessment.json`.

#### Compile and build defects located in source-available protocols

| Protocol | Site | Defect | CWE |
|---|---|---|---|
| AutoShark | `contracts/strategy/SharkBNBPool.sol:73:46` | `setBoostRate(uint16)` declared `override` while `IStrategy` declares `setBoostRate(uint256)` — the override does not override anything, so the declared interface is never satisfied and the contract cannot be deployed | CWE-243 |
| AutoShark | `contracts/strategy/StrategyCompoundCake.sol:73:46` | same defect | CWE-243 |
| BurgerSwap | `contracts/demaxConfig.sol` vs `contracts/test/DemaxConfigTest.sol` | case-sensitivity mismatch: `DemaxConfig` is defined in `demaxConfig.sol` but imported as `DemaxConfig.sol` — fails on case-sensitive filesystems (Linux/CI), passes on macOS/Windows | CWE-710 |

---

## 3. Methodology

1. **Environment check** — `vorsyghta web3 check-env` verifies `anvil`, `cast`, `forge`, the ABI encoder (calldata must match `cast`), and the PoC runner importability.
2. **Local chain** — a fresh Anvil chain is launched on 127.0.0.1, chain id 31337, 10 deterministic accounts. No fork of any public network was used for the fixture suite.
3. **Declarative PoCs** — each proof of concept is a list of typed steps (`deploy`, `fund`, `approve`, `call`, `borrow`, `drain`, `mint`, `manipulate`, `verify`) resolved by name, with calldata produced by `cast` so selectors always match the toolchain.
4. **Measured impact** — native and token balances are read before and after the run from chain state; impact is the measured delta, not an estimate.
5. **Evidence bundle** — network profile, contracts, transaction hashes in execution order, measured deltas, `simulation: true` — the same schema the report renderer consumes.
6. **Registry static analysis** — protocols with retrievable source are compiled with their own pinned toolchain, then analyzed by forge/Solar (Solidity ≥0.8) and slither 0.11.6 (102 detectors). Findings carry CWE ids and file:line locations; per-protocol sites and per-CWE aggregation are preserved in `bsc_cwe_assessment.json`, and the results feed `vorsyghta.research.vuln_report`'s SAST path.
7. **Report** — `vorsyghta web3 report` maps bundles onto the platform's existing `VulnerabilityFinding`/`VulnerabilityReport` (CWE, CVSS 3.1 vector, severity, reproduction steps, remediation); disclosure then goes through `vorsyghta research disclosure`.

### Status vocabulary

| Status | Meaning |
|---|---|
| `VERIFIED` | impact measured from chain state; evidence captured |
| `NEGATIVE` | ran clean; no measurable impact |
| `FAILED` | a step errored; per-step output says which |
| `ABORTED` | safety or engagement scope refused the run; nothing executed |

---

## 4. Client delivery and disclosure

- **Report formats:** `vorsyghta web3 report --output report.md --format markdown` or `--format json`, with `--client`, `--engagement`, and `--title`.
- **Discovery workflow:** structured findings feed `vorsyghta research disclosure create` → `notify-vendor` → `vendor-response` → `request-cve` → `assign-cve` → `extend-embargo` → `publish`.
- **What a target run proves:** the exploit executed against the code and address recorded in the evidence bundle, on a local chain, with measured impact. Broadcasting to a live network is deliberately outside Vorsyghta and needs its own authorization.

---

## 5. Limits (stated, not hidden)

- The fixture suite demonstrates vulnerability **classes** on contracts the runner deploys itself. It is not a crawler, not a scanner, and not a live-chain tool.
- Registry analysis is **static**. Located sites are detector findings, not demonstrated exploitation; a CWE-rated finding means "the analyzer flagged this site", not "this is exploitable on mainnet". Slither covers all Solidity versions, so pre-0.8 sources (AutoShark, BurgerSwap, Narwhalswap) were analyzed too.
- All 121 registry protocols were evaluated for source availability; only 5 had retrievable source. For the 116 without source, no CWE is inferred — that absence is reported as "no-source-available", not as "clean".
- Zero CVEs exist for every protocol in this registry (NVD keyword searches, GitHub advisories, OSV). Absence of a CVE is not evidence of absence of defect.

---

## 6. Evidence artefacts

| Artefact | Location |
|---|---|
| Measured PoC evidence bundles | `/tmp/vorsyghta-web3-evidence/<poc-id>/evidence.json` (regenerated per run; not committed) |
| Registry CWE evaluation | `bsc_cwe_assessment.json` |
| Sanctioned target registry | `templates/sanctioned_targets/bsc_defi_protocols.yaml` |
| Module code | `vorsyghta/web3/` (safety, fork, poc, abi, targets, evidence, models) |
| CLI | `vorsyghta web3 …`, `vorsyghta web3 target …` |
| MCP tools | `vorsyghta/mcp/tools/web3_tools.py` — `web3_chain_start`, `web3_chain_status`, `web3_target_bind`, `web3_poc_list`, `web3_poc_run`, `web3_report`, `web3_engagement_check` |