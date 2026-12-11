# Vorsyghta — Launch One-Pager

**Tagline:** "Prove the exploit. Keep the evidence. Ship only the proof you can defend."

**What it is:** a smart-contract security research capability that turns a DeFi vulnerability class, or a client's own deployed contract source, into a verified, reproducible proof of concept — executed entirely on a local chain, with measured impact from chain state, and an evidence bundle a reviewer can replay.

**What it proves:** that the bug is real and how much it costs. It does not broadcast anything to a live network; the safety controller refuses a non-loopback RPC endpoint before any request is made.

## Why it exists

Most Web3 security work stops at "a scanner flagged line 214." Vorsyghta answers the question a board, an auditor, or a protocol's insurer actually asks: **can this be exploited, and for how much — shown, not claimed?**

Every PoC run produces a bundle containing the chain profile, every deployed contract, every transaction hash in execution order, the measured pre/post balance deltas, and an explicit `simulation: true` flag. A client, a reviewer, or a bug-bounty triager replays the same steps on a fresh local fork and gets the same numbers. When the finding goes out, it goes out through a structured disclosure workflow with CVE request, embargo, and vendor-response tracking.

## The measured record

| Action | Result | Provenance |
|---|---|---|
| Verified PoC suite, 4 vulnerability classes | 4/4 verified on a local Anvil chain (chain id 31337) with measured impact | [Measured] |
| Reentrancy PoC | 9.0 ETH-equivalent drained from a vulnerable vault in 4 transactions | [Measured] |
| Oracle manipulation PoC | 170 ETH-equivalent + 8,000 token units over-borrowed against a spot-price oracle in 8 transactions | [Measured] |
| Access-control PoC | 1,000 token units minted by a non-owner after an unprotected `setOwner()` | [Measured] |
| Delegatecall PoC | ~10,005 ETH-equivalent drained via an unchecked `updateImplementation()` + `delegatecall` path | [Measured] |
| BSC DeFi registry evaluated (121 protocols) | 5 with retrievable source compiled and analyzed by two independent static analyzers; 2,223 located finding sites (file:line) mapped to CWE — 533 from forge/Solar, 1,690 from slither — with 7 high-severity CWE groups; 116 declared no-source-available with no CWE inferred | [Measured] |
| CVE existence scan (NVD, GitHub Advisories, OSV) | zero CVE records for every protocol in the registry — reported as an absence, never as "clean" | [Measured] |

Full detail: [`docs/research/web3-security-assessment.md`](../research/web3-security-assessment.md).

## Capabilities

- **Four PoC classes, declarative:** reentrancy, oracle manipulation, access control, delegatecall hijack — plus business logic. Each PoC is a readable list of typed steps (`deploy`, `fund`, `approve`, `call`, `borrow`, `drain`, `mint`, `manipulate`, `verify`), not imperative exploit code.
- **Bind a real contract:** hand the runner a local `.sol` file or a Foundry project and the in-scope address; it builds with the pinned solc, deploys at that address on the local chain, and records the sha256 of the code as built against the sha256 of the code at the address. `matches: true` proves the PoC ran against your code, not a look-alike.
- **Reproducible by construction:** selector calldata is produced by `cast`, so encodings always match the toolchain; fixtures pin solc 0.8.24.
- **Registry-scale static evaluation:** source-available protocols compiled with each project's own pinned toolchain, then analyzed for CWE/CVSS-located findings; protocols without source are declared, not assumed clean.
- **Engagement-gated:** reuses the platform's existing engagement manager. No active engagement → `ABORTED`. Target outside scope → `ABORTED`. Method not allowed by the rules of engagement → `ABORTED`.
- **Loopback-only:** public RPC endpoints are denied by name (Infura, Alchemy, BscDataSeed, Ankr, Cloudflare, Coinbase, publicnode, llamarpc); non-loopback `cast --rpc-url` invocations are blocked in the shell gate.
- **Disclosure, not dumps:** structured findings feed the existing research disclosure workflow — vendor notify, vendor response, CVE request and assignment, embargo extension, publish, withdraw.
- **Two interfaces:** CLI (`vorsyghta web3 …`) and the same capability as MCP tools (`web3_chain_start`, `web3_target_bind`, `web3_poc_run`, `web3_report`, `web3_engagement_check`) for AI agents — with identical safety and engagement rules.

## How a client runs it

```bash
vorsyghta research engagement create --client Acme --name q4-web3
vorsyghta research engagement add-target <id> --value 0x<contract> --type ip_address
vorsyghta research engagement approve <id>
vorsyghta web3 target add --name TargetVault --address 0x<contract> --source ./TargetVault.sol
vorsyghta web3 target build TargetVault
vorsyghta web3 target run TargetVault web3-reentrancy-vault --engagement <id>
vorsyghta web3 report --output web3-report.md --format markdown
```

## Honesty statement

Every number above is measured from chain state by a named tool, with an evidence bundle on disk. Where a tool could not produce a finding — pre-0.8 Solidity source the static linter does not cover, or a protocol whose source is not retrievable — that limit is printed in the report rather than papered over. No live network transaction is ever sent by this capability; that step stays outside Vorsyghta and needs its own authorization.