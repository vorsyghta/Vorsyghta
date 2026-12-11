# Vorsyghta Web3 Research Module

Smart contract / DeFi security research inside the existing platform: a
**local-chain PoC runner** that builds verifiable, reproducible proof of
concept for the token-drainage classes — reentrancy, oracle manipulation,
access control, and delegatecall hijack.

Everything here runs against a **local Anvil chain on 127.0.0.1**. No
transaction is ever broadcast to a live network; the safety controller refuses
a non-loopback endpoint before any request is made.

## Scope of this module

It models vulnerability *classes* on deployed fixture contracts and measures
impact from chain state. It is not a crawler, not a scanner, and not a
live-chain tool. Pointing it at a real contract requires an authorized
engagement, and even then it runs against the *local* copy of that code.

## Quick start

```bash
# Environment check (Foundry, artifacts, PoC runner)
vorsyghta web3 check-env

# List the built-in PoC bundles
vorsyghta web3 poc list

# Run one, or the whole suite, against a local chain
vorsyghta web3 poc run web3-reentrancy-vault --allow-no-engagement
vorsyghta web3 poc run-all --allow-no-engagement

# Render the platform vulnerability report from the evidence bundles
vorsyghta web3 report --output web3-report.md
```

`--allow-no-engagement` is only valid for the built-in fixtures, which are
deployed by the runner itself and touch nothing on any live chain. For a real
target, pass `--engagement <id>`.

## Authorization gate

The PoC runner reuses the platform's existing engagement manager
(`vorsyghta.research.engagement`) — the same gatekeeper the VM and discovery
toolchains use:

- **No engagement id** → run is `ABORTED`. Nothing starts.
- **Engagement not active** (draft/paused/completed/expired) → `ABORTED`.
- **Target address outside engagement scope** → `ABORTED`.
- **Research method not allowed by the rules of engagement** → `ABORTED`.
- Active engagement covering the address → runs, on the local chain.

Built-in fixtures skip the address check (there is no live-chain address to
check yet) but still require an active engagement unless the engagement check
is explicitly disabled, which only works for the fixtures.

Commands:

```bash
vorsyghta research engagement create --client Acme --name q4-web3
vorsyghta research engagement add-target <id> --value 0x<contract> --type ip_address
vorsyghta research engagement approve <id>
vorsyghta web3 poc run <poc-id> --engagement <id> --target 0x<contract>
```

## Fetching verified source from block explorers

Vorsyghta can fetch a contract's **verified public source** and metadata from
Etherscan or Blockscout, so you do not have to paste source in by hand.

```bash
# Blockscout (no API key)
vorsyghta web3 target fetch --address 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 \
    --explorer blockscout --chain ethereum

# Etherscan v2 (one key, every chain; ETHERSCAN_API_KEY)
export ETHERSCAN_API_KEY=...
vorsyghta web3 target fetch --address 0xC02aaA39... --explorer etherscan

# Then build / run against the fetched source
vorsyghta web3 target build WETH9
vorsyghta web3 target run WETH9 web3-reentrancy-vault --engagement <id>
```

The fetch registers the contract as a **bound target** immediately, so
`target build` / `target run` work right away. You can inspect the downloaded
files under `~/.vorsyghta/web3-targets/fetched/<Contract>/` before building.

What it returns: source files, the ABI (as function signatures), compiler
version, optimizer settings, license, proxy status, and the sha256 of the
fetched source.

### Limits you should know about

- **Read-only metadata.** These calls cannot sign, broadcast, or observe chain
  state. Execution still only ever happens against the local chain, and every
  PoC run stays engagement-gated.
- **A verified badge is not proof of what is deployed.** Proxies, `delegatecall`,
  and upgradeable patterns mean the code at an address may not be the verified
  code. The authoritative check stays `web3_target_bind` / `verify_code`, which
  hashes the code it actually installs. When the explorer reports a proxy,
  Vorsyghta flags it and names the implementation address.
- **Only allowlisted hosts.** `api.etherscan.io`, Blockscout instances, and the
  common scans are reachable; anything else is refused, so this cannot be turned
  into a general HTTP fetcher aimed at internal services. A private Blockscout
  deployment can be allowlisted with
  `vorsyghta.web3.explorers.extra_allowed_hosts(...)`.
- **Incomplete source is reported, not faked.** Blockscout often publishes only
  the indexed compile unit, so a multi-file contract cannot be rebuilt from what
  it returns. Vorsyghta says exactly which imports are missing instead of
  letting `forge` fail with "File not found" later; you supply the dependencies
  with `web3 target add --project-dir`.
- **Nothing is fetched silently.** A fetch happens only when you run the command
  or the tool.

## Real targets (your contract's source + address)

The built-in PoCs model vulnerability classes on fixture contracts. A **bound
target** runs the same PoCs against *your* contract's code, installed at the
in-scope address on the local chain.

```bash
# 1. Register the target: LOCAL source + the in-scope address
vorsyghta web3 target add \
    --name TargetVault \
    --address 0x<contract> \
    --source /path/to/TargetVault.sol \
    --seed-slot 0=0x<newOwner>          # optional storage pre-seed

# 2. Build it and see the code fingerprint
vorsyghta web3 target build TargetVault

# 3. Run a PoC against it (engagement-gated, see above)
vorsyghta web3 target run TargetVault web3-reentrancy-vault --engagement <id>
```

What the evidence records, so a reviewer can prove which code was exploited:

- the bytecode size and sha256 of the code **as built** from your source
- the sha256 of the code **actually present** at the address on the local chain
- `matches: true` only when those two hashes are identical — the PoC ran
  against your code, not a look-alike fixture
- the full transaction list and the measured impact

Where source can come from:

- `--source <file.sol>` — one or more local `.sol` files; Vorsyghta builds them
  in a generated project with the pinned solc version.
- `--project-dir <dir>` — a local foundry project containing `src/`.

Vorsyghta never fetches source from a network: no Etherscan, no RPC archive, no
git clone. You hand it the code; nothing is pulled in silently. Constructor
arguments do not run on the local chain, so `--seed-slot` pre-seeds the state a
real deployment would already have (owner, rates, implementation).

### What a target run proves

The exploit executes against the code and address in the evidence bundle, on a
local chain, with measured impact. That is the standard form of proof for a
real engagement: it demonstrates the bug and quantifies the loss. It does not
broadcast anything to a live network — that step stays outside Vorsyghta and
needs its own authorization.

## PoC suites

Built-in bundles (`vorsyghta web3 poc list`):

| PoC ID | Class | Modeled vulnerability |
|--------|-------|------------------------|
| `web3-reentrancy-vault` | reentrancy | ETH payout before the share/total update; attacker re-enters `withdrawAll()` |
| `web3-oracle-lending` | oracle_manipulation | collateral priced from on-chain spot reserves; attacker moves the price and over-borrows |
| `web3-accesscontrol-owner` | access_control | unprotected `setOwner()` yields token minting |
| `web3-delegatecall-hijack` | delegatecall | unguarded `updateImplementation()` + `delegatecall execute()` → attacker code runs in the vault's storage |

Each PoC is **declarative**: a list of typed steps (`deploy`, `fund`,
`approve`, `call`, `borrow`, `drain`, `mint`, `manipulate`, `verify`) that a
reviewer can read without reading imperative exploit code. A PoC step can
reference contracts by name (`"SimpleToken"`) and local accounts by alias
(`"anvil-1"`); the runner resolves them before ABI encoding, and calldata is
produced by `cast` so selectors always match the toolchain.

## Evidence

Every run writes a bundle to `--evidence-dir/<poc-id>/evidence.json`:

- the local network it ran on, chain id, and block height
- every deployed contract and address
- every transaction hash, in execution order
- **measured** impact: native (ETH) balances and per-token balance deltas
  before vs after the run
- `"simulation": true` — by definition, nothing here touched a live chain

`vorsyghta web3 report` maps those bundles onto the platform's existing
`VulnerabilityFinding`/`VulnerabilityReport` (CWE, CVSS vector, severity,
reproduction steps, remediation) and renders markdown or JSON. Disclosure then
goes through the existing `vorsyghta research disclosure` workflow.

## Status vocabulary

| Status | Meaning |
|--------|---------|
| `VERIFIED` | impact was measured from chain state; evidence captured |
| `NEGATIVE` | ran clean; no measurable impact |
| `FAILED` | a step errored; per-step output says which |
| `ABORTED` | safety/engagement scope refused the run; nothing executed |

## Requirements

- Foundry (`anvil`, `cast`, `forge`) — `vorsyghta web3 check-env` verifies.
- Contracts are built with `vorsyghta/web3/fixtures/foundry.toml` (solc 0.8.24)
  and load from `vorsyghta/web3/fixtures/out/`. Rebuild with
  `cd vorsyghta/web3/fixtures && forge build`.
- No `web3.py`, `eth-account`, or RPC-client dependency is required: the local
  node is driven over plain JSON-RPC on loopback, and selectors/calldata come
  from `cast`.

## MCP

The same capability is exposed as MCP tools (`web3_chain_start`,
`web3_chain_status`, `web3_target_bind`, `web3_explorer_fetch`, `web3_poc_list`,
`web3_poc_run`, `web3_report`, `web3_engagement_check`) with the identical
safety and engagement rules. `web3_poc_run` accepts `target_source` /
`target_project_dir` so one call can bind and run.