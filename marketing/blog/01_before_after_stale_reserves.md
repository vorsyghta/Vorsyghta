# The $7.2M Bug That Was Still On-Chain When We Started

**How we found 8 reentrancy bugs in a live router, replayed the attack on a mainnet fork, and discovered the contract everyone calls "fixed" was never patched — just retired.**

---

BurgerSwap lost roughly $7.2 million on May 28, 2021. Reentrancy. Textbook.

We did not discover this bug — the DeFiHackLabs proof-of-concept already existed. What we did was run it ourselves, on a fork of BSC pinned to the exact attack block, measure what the attacker contract actually ended up holding, and then ask a follow-up question the write-ups did not answer: whether the deployed contract is still exposed.

We are not claiming this analysis is novel. Multiple public post-mortems describe the same bug. The value here is that every figure below came out of a transaction we executed and read, rather than being quoted from a secondary source.

**Is it still exploitable?**

The answer is the interesting part, and it is not "no."

## The bug

BurgerSwap's `DemaxPlatform` router accepted an arbitrary token path. The sequence in `swapExactTokensForTokens` was:

```
swapExactTokensForTokens(...)
  ├─ _getAmountsOut(...)     ← reserves read HERE
  ├─ _innerTransferFrom(…)   ← attacker token re-enters HERE
  └─ _swap(amounts, ...)     ← stale amounts paid out HERE
```

Compute the amounts from a reserve snapshot. Then make an external call to a contract the *caller chose*. Then execute the swap using amounts that were computed before that external call.

Point `path[0]` at an ERC-20 you wrote yourself, and the `transferFrom` hook re-enters the router mid-flight. The nested swap changes the pair's reserves. When control returns, the outer call pays out using the amounts it computed before the reserves moved.

Slither's reentrancy detector flagged **8 entrypoints** on that router. Not one path — eight, across the swap and addLiquidity surfaces.

## The economics, measured

The DeFiHackLabs proof-of-concept was written against a fork at block 7,781,159. We ran it:

```
forge test --fork-url bsc --fork-block-number 7781159

[PASS] testExploit() (gas: 7319541)
  BURGER exploited: 110564
  WBNB exploited: 2398
```

That is not a projection. That is what the attacker contract ended the transaction holding.

**What the executed transaction actually did:**

| Step | Amount |
|---|---|
| Flash loan received | 6,047.13 WBNB |
| Swapped into BURGER (price pump) | 6,047.13 WBNB → 92,677 BURGER |
| FAKE/BURGER pair seeded | 100 FAKE + 45,452 BURGER (of attacker's own BURGER) |
| Reentrant swap drained pair | attacker ends with 110,564 BURGER + 2,398 WBNB |
| Flash loan repaid | 6,065.33 WBNB (0.3% fee) |

**Capital the attacker actually had to put up:** roughly 18 WBNB spent on the price-pump swap, plus 45,452 BURGER of their own holdings to seed the FAKE pair. The FAKE token itself cost nothing — the attacker minted 100 of it to themselves (`totalSupply = 100 ether`, 99 allocated to the deployer) and priced it into their own pool.

So this was not a zero-capital attack. It required real BURGER and WBNB at risk. What it did not require was any privilege, any access, or any trust — the entry point was an unauthenticated `external` function that accepted an attacker-supplied token path.

The FAKE token was free to mint; the BURGER and WBNB to seed the pool with were not. This distinction matters, because "anyone can drain this for $0" is a different risk story from "anyone with 45k BURGER and 18 WBNB can drain this," and only the second one is true.

The rest was manipulation: pump the BURGER price up with the flash loan, add a FAKE/BURGER pair at the inflated price, and re-enter during the transferFrom.

## The 117 days

This is the detail that should bother anyone reading a security report.

`git log -S nonReentrant` on `demaxPlatform.sol` returns exactly one commit. It is dated **September 22, 2021**.

The drain was May 28, 2021.

The fix existed. It shipped 117 days later.

## Then we asked the wrong question twice

First we asked whether the current source was vulnerable. It isn't — the guard is there now.

Then we asked whether the deployed contract was vulnerable. We checked the bytecode: it is identical at the attack block and at the chain head today — md5 `315e20c8adecc411bf9eb8c7553d8795` both times. The pair it pointed at still holds 115,969 BURGER and 0.08 WBNB as of the head block we queried. So we started writing "still exploitable."

**We were wrong, and the way we were wrong is the whole point.**

We re-ran the PoC against the current chain head. It failed. Not with a reentrancy guard revert — with:

```
[FAIL: DEMAX TRANSFER LISTENER: PERMISSION] testExploit()
```

The team had deployed a **new router** and rotated the pointer to it.

- `DemaxTransferListener(0x3becd052...).PLATFORM()` moved from `0xBf65...ec0` (old router) to `0xb099...ce12` (new router)
- `DemaxConfig.platform()` now also returns the new router
- So the old router can no longer `createPair` or `addToken`
- The new router contains all three fix markers. The old one contains none.

The vulnerability is still on-chain, in bytecode identical to the day it was drained. It is simply no longer the route in.

**"Patched" and "no longer the route in" are not the same claim.** One closes the hole. The other moves the signpost. A scanner reporting a green checkmark on that contract is reporting the signpost.

## Why we could say any of this

Because the analysis ran through Vorsyghta's own tool surface rather than around it.

The work ran under an engagement authorised by `EngagementManager`, with every command validated by `VMSafetyController` before it executed. `sol_slither_analyze` — a tool we built for this — returned structured findings. `FindingClassifier` turned 8 detector hits into 8 report findings, keyed on source location rather than CWE, because a file with eleven reentrancy hits is not one bug. `ReportGenerator` rendered the deliverable.

We should also say what we did *not* do.

slither was not installed when we started this. It was a missing dependency in the repo's `.venv`, and installing it surfaced two real packaging conflicts: slither 0.10.0 imports `pkg_resources`, which was absent entirely, and its transitive dependency `crytic-compile` refuses to resolve on Python 3.12.0, which our `requires-python` allowed.

We fixed both. slither 0.11.2 is now declared in `pyproject.toml` dev extras and usable from the platform. That work is in the repository, not in a slide.

## What this actually demonstrates

Not that we can run slither. You can run slither.

That the platform can move from "8 detectors fired" to "here is the entrypoint that already cost someone $7.2 million, here is a transaction we executed that reproduces the extraction, here is the gap between what a scanner reports and what is actually true" — with every number traceable either to our execution trace or to a read-only chain query.

One clarification, because it matters: the $7.2M loss figure is reported loss from public incident coverage, not something we measured. What we measured is that the PoC extracts 110,564 BURGER and 2,398 WBNB under the same block conditions. Those are separate facts and the article treats them separately.

Most SAST tells you where a bug *might* be. This told us which one *was*, and then told us the fix story was more complicated than the headline said.

`sol_slither_analyze` is open-core. So is the review it produced.

---

*All figures in this article are measured from a local fork execution against BSC block 7,781,159 and from read-only `eth_getCode`/`eth_call` queries against mainnet block 138,391,748. No transaction was ever sent to mainnet.*
