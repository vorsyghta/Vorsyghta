We found 8 reentrancy bugs in a live BSC router. Then we ran one of them on a fork of mainnet. 🧵

**1/** Slither flagged 8 functions in BurgerSwap's `DemaxPlatform.sol`.

Not 8 warnings. 8 entrypoints where an attacker-controlled ERC-20 token can re-enter the router mid-swap and get paid twice.

All 8 are `reentrancy` / CWE-841. All 8 scored critical by impact class.

**2/** The bug pattern, in one picture:

```
swapExactTokensForTokens(...)
  ├─ _getAmountsOut(...)     ← reserves read HERE
  ├─ _innerTransferFrom(…)   ← attacker token re-enters HERE
  └─ _swap(amounts, ...)     ← stale amounts paid out HERE
```

Compute → external call → execute on stale data. Textbook.

**3/** Then we proved it instead of arguing about it.

Forked BSC at block 7,781,159 — the exact attack block, real archive node.

```
forge test --fork-url bsc --fork-block-number 7781159
[PASS] testExploit() (gas: 7319541)
  BURGER exploited: 110564
  WBNB exploited: 2398
```

That's the same bug class that cost $7.2M, replayed in about 17 seconds.

**4/** The detail the write-ups leave out:

`git log -S nonReentrant` on that file returns exactly one commit — dated **117 days after** the money left.

The fix existed. It shipped in September. The drain was in May.

**5/** We also asked: is it still exploitable today?

Re-ran the PoC against current chain head. Failed.

Not because they fixed the code. Because they deployed a *new* router and rotated the pointer to it.

The old router is still there. Byte-identical. Still holding 115,969 BURGER.

**6/** That distinction is the whole point.

"Patched" and "no longer the route in" are different. One closes the hole. The other moves the signpost.

If your scanner reports a green checkmark on that contract, you'd call it fixed.

**7/** How the analysis actually ran:

- New `sol_slither_analyze` MCP tool in Vorsyghta
- FindingClassifier: 8 detector hits → 8 findings (per-location dedup, not per-CWE)
- ReportGenerator rendered the deliverable
- EngagementManager + VMSafetyController gated every step

The PoC itself is public (DeFiHackLabs). We ran it rather than writing one — the work was in the tooling, not the exploit.

Two packaging conflicts surfaced on the way (`pkg_resources`, `crytic-compile` on py3.12). Both fixed in-tree. slither now declared in `pyproject.toml` dev extras.

**8/** The honest bit: we didn't have slither installed when we started this. We installed it, fought the dependency conflicts, and shipped the wrapper that makes it usable from the platform.

Build-in-public includes the parts where the tooling needed building first.

**9/** The deliverable is open-core: the analysis tool, the findings, and the report that came out of an execution trace rather than an analyst's estimate.

#Solidity #Reentrancy #SmartContracts #AppSec #SAST #Vorsyghta