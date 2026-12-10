We found 8 reentrancy bugs in a live BSC router. Then we ran one of them on a fork of mainnet.

We replayed a public proof-of-concept against a mainnet fork and measured what it extracts: 110,564 BURGER and 2,398 WBNB, from a 6,047 WBNB flash loan. No CVE was ever assigned to this bug.

We did not write the PoC — DeFiHackLabs published it. We ran it, verified it, and then checked the one thing it does not tell you.

**What happened**

BurgerSwap's DemaxPlatform router computed swap amounts from a reserve snapshot, then called an attacker-controlled ERC-20 `transferFrom`, then paid out the stale amount. Classic reentrancy. But the detail that matters:

```
swapExactTokensForTokens(...)  values were computed here
  └─ _innerTransferFrom(path[0], ...)  ← attacker token re-enters here
       └─ nested swap drains the pair
  └─ _swap(amounts, ...)  ← stale amounts paid out again
```

Slither flagged 8 functions on that router. `git log` showed the guard landed 117 days AFTER the money left.

**Why we can say this with a straight face**

We didn't read a blog post about it. We replayed it:

- Forked BSC at block 7,781,159 — the exact attack block, on a real archive node
- Ran the DeFiHackLabs PoC with Foundry `forge test --fork-url bsc`
- Accepted: 7,319,541 gas. BURGER exploited: 110,564. WBNB exploited: 2,398.

Every number in the report came out of an execution trace, not an analyst's estimate.

**The part that should worry you**

We re-ran the same PoC against today's chain head. It failed — not because the code was fixed, but because the team rotated to a new router. The old router is still deployed, byte-for-byte identical to the day it was drained, still holding 115,969 BURGER + 0.08 WBNB.

The vulnerability is still on-chain. It's just no longer reachable by that path.

**How Vorsyghta ran this**

No analyst drove this by hand. The analysis ran through Vorsyghta's own MCP tool surface:

- `sol_slither_analyze` — new tool, runs slither and returns structured findings
- FindingClassifier turned 8 detector hits into 8 report findings (each source location is its own bug)
- ReportGenerator rendered the client deliverable
- EngagementManager authorised every step; VMSafetyController validated every command before it ran

One gate blocked `/etc/passwd`. One blocked `rm -rf /`. One blocked the un-allowlisted RPC host. That's the platform doing its job — the bugs it finds stay inside the rules of engagement.

**Honest about what we didn't do:** slither wasn't installed when we started, so we installed it, declared it in `pyproject.toml`, and hit two real packaging conflicts on the way (`pkg_resources` missing, `crytic-compile` unresolvable on 3.12) before it ran. That work is in the repo now, not in a slide deck.

To be precise about what our tooling does and does not do: slither flagged all 8 functions. It did not tell us which one was exploited — that took git archaeology on the repo and replaying the PoC against the frozen chain state. That combination, detector output plus history plus execution, is the gap we're closing.

`sol_slither_analyze` is open-core. The BurgerSwap review it produced is too.

#Solidity #SmartContracts #Reentrancy #SAST #AppSec #ZeroDayResearch #Vorsyghta