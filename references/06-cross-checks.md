> **Part of the `smart-contract-security-audit` skill (SKILL.md).**
> Cross-contract reasoning (the six graphs), economic exploit analysis, context & budget discipline.
> Load this file when you reach that stage. Section numbers (§N) are global
> across this skill.

## 25. Cross-contract reasoning

The highest-impact bugs are frequently the ones no single file reveals. Build
all six graphs, then look for asymmetries:

1. **Call graph** — who calls whom, with what arguments, in what order.
2. **Authority graph** — which contract decides that another is trusted, and is
   that decision revocable by the trusted party?
3. **Asset graph** — where the tokens actually sit at every step, including
   inside the external protocol.
4. **State-dependency graph** — which variable in A gates security in B. Then
   ask what happens if A is upgraded or paused.
5. **Upgrade graph** — can A replace B, can B affect A, and is the cycle
   reachable from a permissionless path?
6. **Initialization graph** — can a partially initialized component be used?
   Can component A be initialized twice, or skipped, by going through B?

**Failure-mode sweep.** For every downstream call, enumerate what happens when
it: reverts; returns zero; returns malformed data; returns stale data; consumes
partial state; or mutates state before calling back. The code that handles "it
reverts" is often absent, and the code that assumes "it returns valid data" is
where the extraction is.

**Asymmetry check.** For each pair (A trusts B): does B validate everything A
assumes? Any assumption A makes that B does not enforce is a finding.

## 26. Economic exploit analysis

Required for every candidate, and the difference between a report and a
speculation. Compute and state:

- **Capital required** — the attacker's own funds, flash-borrowed funds, or
  victim liquidity. Zero-capital extraction is Critical regardless of size.
- **Gas** — and whether it exceeds the profit.
- **Profit, in the asset, net** — after gas, slippage, and fees.
- **Repeatability** — once, N times, or unbounded. A one-shot extraction of the
  whole pool is more severe than a repeatable drip of 1 wei — **but 1 wei × 10⁶
  swaps is not a drip, it is Balancer V2** (~$128M, Nov 2025): a rounding
  direction error worth microseconds per batchSwap, weaponized across thousands
  of swaps and flash-loan-amplified. Quantify the *compound*, not the unit, and
  test it at the lowest legal TVL/liquidity the configuration allows (expired
  pause windows, wei-level reserves, fee tier extremes), not at current TVL.
  Trail of Bits' guidance from the post-mortem: "rounding must favour the
  protocol" is no longer a sufficient invariant — it must be *proven by fuzzing
  across configurations*, with the rounding guide's power-rounding rules as the
  checklist.
- **Atomicity** — one transaction, or does it need a sandwich, a victim
  transaction, a price move, or a specific block?
- **Prerequisites** — victim liquidity, a specific oracle update, a state that
  occurs naturally (vs one the attacker must create), a seedable market.
- **Detection and reversibility** — does the protocol notice? is the loss
  recoverable? is there a social recovery or an upgrade that reverses it?
- **Attacker position** — can the attacker profit *without* the victim, by
  manipulating the accounting rather than the assets?

If profit is negative, or only positive under implausible capital, or only in a
market that does not yet exist: say so, and downgrade. If the effect is a
protocol insolvency or a permanent freeze rather than a theft, state that
separately — insolvency is often the *worse* outcome and is rated separately
from "attacker profit".

## 27. Context and budget discipline

A long audit that runs out of context reports the easy half. Budget explicitly.

- **Batch, don't skim.** ~10 files per reading pass, ledger updated between
  passes. Never read a file you have not already committed to the ledger.
- **Reuse.** When subagents are available, dispatch per-lens (§9) — a lens that
  returns only candidates, not full file transcripts, is what keeps the main
  context free.
- **Escalate by rank.** Finish §5.2 rank 1-2 completely before starting rank 4.
  Rank 1 has produced the large majority of historical losses.
- **Stop conditions** — stop and report when: the coverage ledger has no
  `unread` rows in the top two ranks; the marginal return on a new lens is
  candidates that all die at §12; the build cannot be made runnable and
  reasoning-only evidence is all that remains; or you are being asked for
  depth you cannot deliver in the remaining budget.
- **Report limitations honestly.** "Read 42 of 61 contracts; the escrow
  subsystem was not analyzed because `EscrowFactory.sol` was not provided" is a
  professional deliverable. Silence is not.
- **Never let the report imply coverage you did not achieve** (§8 funnel, §16.2).
