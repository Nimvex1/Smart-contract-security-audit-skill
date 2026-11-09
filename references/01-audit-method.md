> **Part of the `smart-contract-security-audit` skill (SKILL.md).**
> Audit method — Phases 0–10: recon, trust model, invariant ledger, coverage ledger, multi-lens fan-out, hypothesis generation, validation & PoC, false-positive gate, self-adversarial review, fix & negative control, severity & confidence, reporting.
> Load this file when you reach that stage. Section numbers (§N) are global
> across this skill.

## 5. Phase 0 — Recon and baseline

### 5.1 Establish what you are looking at

```bash
# identity + scope
git rev-parse HEAD; git status --short; git log --oneline -20
find . -name '*.sol' -not -path './lib/*' -not -path './test/*' | wc -l

# toolchain
cat foundry.toml 2>/dev/null; cat hardhat.config.* 2>/dev/null | head -60
cat package.json | jq '.dependencies,.devDependencies,.scripts'
cat Move.toml 2>/dev/null

# exact dependency versions (never trust semver ranges for security)
jq -r '.dependencies["@openzeppelin/contracts"]' package.json
git submodule status; cat soldeer.lock 2>/dev/null
```

Record and report: languages, compiler versions per file (`pragma solidity`),
framework, dependency versions, upgrade/deploy scripts, CI config, generated
code, external interfaces, and any off-chain component that influences on-chain
security (relayers, keepers, signers, sequencer, orderer, off-chain signer
services).

**A CI profile with no matching `[profile.<name>]` in `foundry.toml` means tests
run unoptimized while production ships optimized. Re-measure any gas-dependent
claim under the production profile before reporting it.**

**Then verify the toolchain itself.** Correct source compiled by a buggy compiler
is still a vulnerable contract, and this check is missing from most audit scopes.
Collect the exact compiler build, the `evm_version`/`evmVersion` target, the
optimizer and `viaIR` flags, and the lockfile dependency SHAs — then check them
against the advisory tables in §24.6 before you trust code that merely *looks*
correct:

```bash
rg -oN 'pragma solidity\s+[^;]+' -g '*.sol' --glob '!lib/**' | sort -u   # range, not version
rg -n 'evm_version|evmVersion|optimizer|via_ir|viaIR' foundry.toml hardhat.config.* 2>/dev/null
```

Four questions, all mandatory: which compiler build is pinned, does it carry a
known bug, does the EVM target match the chain that will actually run the code,
and does the deployed bytecode recompile from the source you are reviewing?
(§24.6.)

**Then map the non-code attack surface — this is where 2025–2026 losses lived.**
If the protocol holds value across a bridge, a multisig, or a signing service,
record the configuration itself, not just the contracts: cross-chain verifier/
DVN sets and thresholds (§21.15), multisig signer composition, threshold,
enabled modules, guards, and the signing UX path (§21.16), and any KMS/HSM or
off-chain signer that can authorize asset movement (§24.7). A 1-of-1 verifier
or a blind-signed delegatecall is a Critical finding even when every line of
Solidity is clean.

### 5.2 Triage: find the money before reading the math

Rank every in-scope contract by blast radius, highest first:

1. Anything that holds or moves assets (vault, escrow, bridge, pool, treasury).
2. Anything that mints, burns, or sets supply.
3. Upgrade / admin / role / pause authority.
4. Signature, permit, message validation.
5. Accounting (shares, rewards, debt, collateral, balances).
6. Oracle, pricing, TWAP, decimal conversion.
7. Arbitrary-call, delegatecall, batch, multicall, callback surfaces.
8. Governance, timelock, voting.
9. Pure view/helper code.

Audit rank 1 completely before reading rank 8. Most audits die of context
exhaustion spent on the wrong files; this ordering prevents it.

### 5.3 Get a runnable baseline

```bash
forge build
forge test --no-match-test "invariant" --summary     # unit baseline; record counts
forge test --match-path "test/invariant/*" -vv      # fuzz baseline; record run count
sui move test; cargo test -p sui-core                # Sui / node
```

Record exact pass/fail counts. A **committed failing test is an objective,
reproducible fact and one of the highest-value inputs you will get** — read
what it asserts before deciding it is stale.

If the build will not run, do not silently switch to reasoning-only. Say the
audit is degraded, and either fix the environment (see
see the companion skill `foundry-invariant-gap-audit` for the four common bootstrap failures) or
pivot to Mode B diff review, which needs no build.

### 5.4 Mine the test suite for what it does *not* cover

The single cheapest high-yield step in this skill. Grep the tests:

```bash
rg -n '@skip|it.skip|describe.skip|test.skip|vm\.assume' test/ | head -50
rg -n '^\s*return;' -A2 test/ | rg -n 'assume|skip'        # early-return guards
rg -n 'assert(True|False)\(true\)|assert\(true\)|vm\.assume\(false\)' test/
rg -n 'deal\(|mintTo\(|vm\.prank' test/ | wc -l            # mock-heavy tests hide real flows
```

Then read the invariant **handlers** — the contract of allowed actions. Every
function the handlers never call is untested by construction, and untested
regions are where survivors live. Enumerate handler surface, compare against
the real entry-point census (§8), and write PoCs in the delta.

Also check whether the tests test the *real* token or a mock that behaves
differently (no fee-on-transfer, no rebasing, always returns true, 18 decimals).
A mock that always returns true silently invalidates every accounting assertion
that depends on transfer success.

### 5.5 Historical-bug mining

```bash
rg -ril 'audit|security|postmortem|vulnerability' --glob '!lib/**' --glob '*.md'
git log --oneline --all | rg -i 'fix|revert|sec|patch|audit|vuln'
rg -n 'TODO|FIXME|HACK|XXX|@audit|do not remove|for review' -g '*.sol'
rg -n 'disabled|reverted|bypass|legacy|old_|_v1|deprecated' -g '*.sol'
```

Three signals to chase: (a) a security fix in history tells you the class of
bug this codebase attracts — audit its siblings; (b) reviewer breadcrumbs
(`TODO`, commented-out checks) are near-bug locations; (c) a `lib/` fork that
differs from upstream is a deliberate modification and must be diffed
(§24.4). Check the repo's own published audits if present, and the protocol's
public incident history, before claiming novelty.

## 6. Phase 1 — Trust model

Produce these four artifacts before any hunting. If you cannot fill a table,
you do not yet understand the system.

### 6.1 Trust boundaries

List every boundary that code crosses: on-chain/off-chain, proxy/implementation,
vault/strategy, strategy/external protocol, bridge source/destination, factory
/instance, user-supplied address / hardcoded address, calldata / storage,
module / shared state, relayer / protocol, keeper / contract, RPC/CDN/frontend
serving the signers (§21.16), KMS/HSM authorizing the signer (§24.7).

**Cross-chain boundaries deserve their own enumeration.** For each bridge or
messaging integration, record: verifier/DVN count and threshold, verifier
operator independence, what data source the verifier reads (RPC set), failover
order under outage, who can add/remove/replace a verifier, whether the set is
behind a timelock, and whether the receiver validates source chain + source
address + endpoint (§21.15). KelpDAO lost ~$292M in 46 minutes because a
1-of-1 DVN plus poisoned RPC sources was treated as "configuration", not attack
surface. It is attack surface.

### 6.2 Asset and liability map

| Asset | Held by | Moved by | Backing invariant |
|---|---|---|---|
| e.g. USDC | `Vault` | deposit/withdraw/`Strategy.withdraw` | `sum(claims) <= redeemable` |

For every asset: who can move it, under what authorization, and which accounting
variable represents the claim against it.

### 6.3 Privilege matrix

For every privileged action, record the check *and* how the authority is
resolved:

| Action | Check | Authority resolved from | Can it escalate? | Timelock |
|---|---|---|---|---|
| `upgradeTo` | `onlyUpgrader` | `AccessControl` role, admin is `DEFAULT_ADMIN_ROLE` | yes, see §24.3 | none |

Never accept a role name as evidence. Resolve it: who holds it, who can grant
it, and who administers the role that grants it. Recurse until you reach an
account or a timelock. A role graph with a cycle or an unadministered root is
itself a finding.

### 6.4 State machines and call graph

For each subsystem write the lifecycle explicitly, e.g.

```
lock -> checkpoint -> slope/bias -> epoch -> transfer -> attach/vote -> detach -> withdraw
```

Then the call graph. State machines are where bugs hide: illegal transitions,
transitions reachable from an unintended state, and time/epoch boundaries.
Enumerate, for each edge, the precondition that guards it and whether that
precondition is *re-checked* on every path that reaches it.

### 6.5 Security assumptions

List each assumption and mark it tested / unverified / contradicted. Common
ones worth challenging every time: oracle honest and fresh; admin trusted; token
is a standard ERC20 (no fee-on-transfer, no rebasing, no callbacks, no
surprising `decimals`); strategy cannot reenter; validator set honest; keeper
is not adversarial; off-chain signer is not malicious or replayable; the code
being audited is the code that is deployed; **cross-chain verifier set is
honest, redundant (never 1-of-1), and independent of the relayer it checks**;
**the multisig signing path cannot be subverted by UI/CDN compromise**;
**dependencies carry lockfile SHAs and the vendored source matches upstream**.
Treat any assumption you cannot test as unverified, and say so in the report —
"trusted admin" is not an assumption you can ship to users without naming the
blast radius (§15.1).

## 7. Phase 2 — Invariant ledger

Write invariants **before** hunting. For each: the expression, the state
variables it spans, and every transition that could break it. The ledger is
what makes the audit auditable — and it is the input to the PoC.

A useful invariant is *quantitative* and *falsifiable*. `onlyOwner` is not an
invariant. `mint(amount)` is callable only by a role that cannot be granted to
an arbitrary address is.

Catalog: §28.1. Domain-specific ones: §21.

Procedure:

1. For each subsystem, write 2-5 invariants. Prefer conservation laws.
2. For each invariant, list the transitions that could violate it (every
   external function that touches any variable in the expression, plus every
   callback and hook).
3. That pairing `(invariant, violating transition)` is your task list for §10.
   Do not skip to generic bug-class scanning before this list exists.

## 8. Phase 3 — Coverage ledger

This is the recall engine. Skipping it is why audits miss the obvious.

Enumerate the surface mechanically, then force a verdict per function.

```bash
# surface census
forge inspect <Contract> methods
forge inspect <Contract> storage-layout
slither . --print human-summary 2>/dev/null
rg -n '^\s*(function|public|external)' -g '*.sol' --glob '!lib/**' --glob '!test/**'
```

Build one row per external/public function:

| # | Location | Caller | Asset/state effect | Invariant touched | Status | Verdict |
|---|---|---|---|---|---|---|
| 1 | `Vault.sol:withdraw:212` | any | −assets(user) −shares(user) | I1 solvency | analyzed | candidate V-1 |

Allowed statuses, and **only** these:

- `analyzed-safe` — you traced it and it holds
- `analyzed-candidate` — feeds a candidate (§5, §10)
- `out-of-scope` — with a reason
- `unread` — **not acceptable for a finished audit**

Rules:

- The ledger is append-only evidence, not a mental note. Write it as a table in
  your working output.
- `unread` rows at delivery time ⇒ the report must be titled *partial audit*
  and must name what was not read.
- Reconcile the census against the invariant ledger: every invariant in §7 must
  have at least one function row referencing it, and every `analyzed-candidate`
  must reference a candidate id.
- Report the funnel in the summary: functions in scope / analyzed / candidates /
  confirmed / observations. This is how the user judges coverage, and it is
  falsifiable in a way "we found nothing" is not.

For large repos, batch the census: one file per row group, never more than ~10
files per reading pass, and never read a file you have not already entered in
the ledger.

## 9. Phase 4 — Multi-lens fan-out

Single-pass reading has a blind spot that is structural: once you form a model
of a function, you stop seeing new things in it. Independent passes with
*different questions* recover most of that loss. Use subagents when the host
provides them; otherwise simulate the passes sequentially with an explicit
"reset your model of this function" step between lenses.

### 9.1 The lenses

Dispatch each lens over the same file set, with a fresh context:

| Lens | Sole question | Typical yield |
|---|---|---|
| L1 Authority | who can reach this, and can any role escalate? | init/upgrade/role/allowlist bugs |
| L2 Accounting | does this preserve the conservation law, at every rounding? | share/reward/debt/fee bugs |
| L3 Control flow | what state is live during external calls and callbacks? | reentrancy, read-only reentrancy, ordering |
| L4 Messages | what exactly is signed, by whom, valid where, how many times? | permit/EIP-712/replay/cross-chain |
| L5 Economics | can a rational actor profit, and how much does it cost to try? | MEV, sandwich, oracle, rounding profit |
| L6 Lifecycle | is this transition legal from *every* reachable state and time? | epoch/timestamp/state-machine bugs |
| L7 Domain | which subsystem playbook (§21/§22/§23) applies, and what is its known bug list? | domain-specific |
| L8 Configuration & supply chain | is the *deployment* authorized correctly — DVN/verifier thresholds, multisig modules/guards, signing path, vendored deps vs upstream? | KelpDAO/Bybit/Resolv-class failures |

Give each lens the coverage ledger rows for its files so it knows the surface,
but tell it to form its **own** model — do not hand it other lenses'
conclusions, or you have just serialized the pass you were trying to
parallelize.

### 9.2 Candidate return schema (mandatory)

```
id:            L1-3
location:      src/Vault.sol:withdraw:212
invariant:     I1  sum(user claims) <= redeemable assets
attacker:      arbitrary caller / privileged role / keeper / relayer / contract callback
preconditions: vault has >= 1 strategy; strategy paused=false; ...
call_path:     user -> Vault.withdraw -> Splitter._withdrawFromStrategy -> Strategy.withdraw
effect:        totalAssets() unchanged while shares burned   [state delta]
impact:        extract up to N of asset; repeatable; capital C
proof:         poc | trace | reasoning-only        <-- 'reasoning-only' caps confidence at Low
why_checks_fail: lossTolerance is checked against invested value, not against
                 realized withdrawal, and never after the transfer
confidence:    high | medium | low
```

`proof: reasoning-only` is not a finding. It is an observation. Enforce this.

### 9.3 Merge and dedup

1. Cluster candidates by `(invariant, primary location)`. Same bug found by
   three lenses is one finding with three confirmations.
2. Rank within a cluster: `poc` > `trace` > `reasoning-only`; then by
   quantified impact.
3. Count **every call site** of the same broken pattern before assigning
   severity. One vulnerable `withdraw` in a vault reachable by all users is a
   different severity from one in a test-only helper.
4. Feed the merged set into §12. A cluster whose members disagree about
   reachability is a `Question`, not a finding.
5. Report the funnel: raw candidates -> after merge -> after gate -> confirmed.

## 10. Phase 5 — Hypothesis generation

For each `(invariant, violating transition)` pair from §7, ask in this order.
Stop at the first "no".

1. **Reachability** — can an attacker actually invoke this path? Who is the
   caller, and can they be that caller? If it needs a role, can they obtain it
   (§6.3)?
2. **Attacker control** — which inputs are attacker-chosen? If every relevant
   input is validated and bound to storage, there is no bug here.
3. **Minimal precondition** — the smallest state that makes the path live.
   "A strategy must be registered and paused" is a precondition; "the protocol
   must be used as designed" is a hope.
4. **The delta** — exactly which variable moves by how much, in which direction,
   and who ends up holding the value.
5. **The profit or damage** — in the asset, not in "impact". If you cannot name
   a number, it is an observation.
6. **Repeatability and cost** — §26.

Then run the generic sweep (§17) and the tool sweep (§18) as a *separate* pass.
Generic sweeps find what your model does not expect; the model finds what
sweeps cannot see. Both are required; neither substitutes for the other.

## 11. Phase 6 — Validation and PoC

Build the smallest thing that fails if the vulnerability is real — on a local
fork or in unit tests, never on a live network (Operating rule 1). Order of
preference:

1. **Executable Foundry test** (Solidity) — `test_exploit()` asserting an
   economic or state delta.
2. **Invariant/fuzz test with a handler** — best when the bug is a class, and
   when you want the search rather than the instance.
3. **Move unit test / Rust test** for Sui, node, and execution code.
4. **State-delta trace** — a numbered transaction sequence with before/after
   storage values, when execution is impossible. Acceptable, but `proof:
   trace` and it caps confidence at Medium unless every step is directly
   readable from the code.

A PoC is only strong if it asserts a *quantity*, not a revert. See §19 for
templates. A PoC that merely shows "the call does not revert" proves nothing.

**Before building a PoC from scratch, check whether someone already built it.**
For every bug class you suspect, find a real exploit of that class and adapt its
harness — you inherit the fork setup, the interfaces, and the assertion style,
and you stop guessing at the attack sequence. [DeFiHackLabs] (§30) holds thousands
of them, indexed by date and root cause:

```bash
forge test --contracts src/test/<YYYY-MM>/<NAME>_exp.sol -vvv   # reproduce a known class
# root-cause index: DeFiHackLabs-Incident-Explorer/rootcause_data.json
```

The taxonomy in that index is a recall aid — and so are the verified 2024–2026
case studies in §29, which are the classes that actually paid out this era.
Use both: *Logic Flaw, Business Logic
Flaw, Bad Reflection, Access Control, Unsafe Math, Faulty Oracle, Incorrect
dividends calculation, Arbitrary External Call, unverified external call, lack
of input validation, slippage protection, unsafecast, storage-slot collision,
invalid-signature-verification, weak randomness, unprotected function.* Walk it
against your invariants (§7) — each label is a hypothesis you have not yet
considered. Replicating a historical exploit is `proof: poc` for the *class*;
you still owe the instance-specific delta for this repo.

## 12. Phase 7 — False-positive gate

One gate. Answer all twelve. Any **no** in the hard set forces a downgrade.

| # | Question | Fail means |
|---|---|---|
| 1 | Is the vulnerable path actually reachable by the claimed actor? | discard |
| 2 | Is every precondition permissionless or realistically obtainable? | downgrade |
| 3 | Does the bad state survive every check on the path? | discard |
| 4 | Does an invariant, cap, timelock, pause, cooldown, or trusted role already prevent it? | discard |
| 5 | Does another contract absorb, correct, or cap the effect? | discard |
| 6 | Is the claimed effect *quantified* in an asset or a state delta? | observation |
| 7 | Is the result only theoretical (no execution, no trace, no number)? | observation |
| 8 | Does it work on the deployed execution model, not just isolated code? | discard |
| 9 | Can I reproduce it here, now, in this repo? | observation |
| 10 | Is the attacker economically motivated and able (§26)? | downgrade severity |
| 11 | Is the affected code actually deployed and reachable, not a test helper or orphan? | discard |
| 12 | Does the fix already exist in another layer? | discard |

Hard set: **1, 3, 8, 9, 11**. Any *no* ⇒ not a finding.

Never report:

- style, naming, or missing comments
- gas inefficiency, or gas as a vulnerability in itself
- centralization without a concrete escalation or asset path
- "could be dangerous" scenarios with no execution path
- third-party issues that cannot reach this system's state
- tool or compiler warnings with no demonstrated impact
- unreachable code paths
- assumptions that contradict the actual code
- a missing check whose absence you cannot tie to a state an attacker controls

## 13. Phase 8 — Self-adversarial review

Before a candidate becomes a finding, actively try to kill it. Write the
attempt down — a candidate you could not attack is usually a candidate you did
not understand.

- Which existing check did I read past? Re-read the modifier, the `require`,
  the override, the library function.
- Whose cooperation does my attack need? If it needs an honest admin, an honest
  keeper, or a non-compromised dependency, it is an observation.
- Is the attack atomic, or does it need a sandwich, a flash loan, a victim, a
  specific block, a specific oracle update, or a specific epoch boundary?
- Is it economically viable after gas, fees, and slippage?
- Is there a cap, a timelock, a delay, a nonce, a rate limit, or a pause that
  makes the window too small?
- Does the "vulnerability" only manifest if the protocol is used in a way its
  own docs forbid?
- Would a well-known firm have already found this? If the code is
  battle-tested, that is prior evidence against — raise your bar and look for
  the *new* thing: the diff, the integration, the novel composition.
- Does the impact survive the *real* numbers — with real TVL, real liquidity,
  real thresholds?

If you cannot attack it, the honest classification is `Likely` or `Likely
(observation)`. Say which.

## 14. Phase 9 — Fix and negative control

Every recommended fix must come with a **negative control**: the same PoC, run
against the patched code, must fail. State this explicitly.

```
PoC on unpatched: PASS (attacker profit 12.4e18)
PoC on patched:   FAIL (reverts: "insufficient assets"; profit 0)
```

Without the negative control, a fix is a suggestion, not a remediation. It also
catches the two most common bad fixes: a fix that stops the exploit but bricks
legitimate use, and a fix that moves the check without actually binding the
value.

Fix guidance:

- The smallest change that closes the invariant violation, in the place where
  the value is bound — not at every call site.
- Bind checks to the *economic* value, not to a re-derived or recomputed copy
  of it.
- Prefer `nonReentrant`/pull over push for external calls, but only if it does
  not break the accounting; a reentrancy guard bolted onto a vault that was
  already read-only-reentrant needs the read fixed too.
- When proposing an architectural change, say so explicitly and give the
  smallest version of it that is safe.
- Check the fix against every other call site of the same pattern (§9.3).

## 15. Phase 10 — Severity and confidence

### 15.1 Capital at risk (required before assigning severity)

State, per finding: the asset, the amount reachable in the deployed state, the
fraction of protocol TVL or of the affected pool, who bears the loss, and
whether the loss is recoverable. A finding without this is an observation.

### 15.2 Severity

| Severity | Criteria |
|---|---|
| Critical | Direct, permissionless, protocol-wide loss of funds; unrestricted upgrade or initialization takeover; forged mint/release; arbitrary asset extraction with no capital at risk. |
| High | Large or meaningful loss of user/protocol funds; privilege escalation to a fund-moving role; permanent takeover of a critical component; broken accounting that yields reliable profit; permanent or protocol-wide freeze. |
| Medium | Constrained loss; griefing with a bounded cost; partial freeze; a broken invariant that needs a non-trivial precondition. |
| Low | Limited impact; a hard-to-reach edge case; a missing defense-in-depth check with no current exploit. |
| Info | No security impact. Observation, hardening, or documentation. |

Adjust by exploitability: permissionless and cheap ⇒ as stated. Requires a
privileged or compromised role ⇒ cap at High unless the role is
plausibly reachable. Requires enormous capital ⇒ cap one level and say why.
Not profitable after gas ⇒ do not report above Low.

**Configuration is a code path.** A deployment or configuration choice that
permits unauthorized mint/release is Critical even with zero buggy lines: a
1-of-1 verifier/DVN on a bridge (KelpDAO ~$292M), a multisig whose signers can
be blind-signed into an implementation swap (Bybit ~$1.5B), a verifier key held
by one party with no anomaly checks (Resolv ~$25M), or anything with `chainId:
0` semantics in a high-value signature. Rate the path, not the artifact it
lives in. Conversely, if the protocol's only defense is "the admin is honest",
say that explicitly and rate the admin's blast radius — do not launder it into
an Info.

**HIGH+ mode** (when the user asks for Critical/High only): report only those
two, and route everything else to an explicit "below the requested threshold"
list so nothing is silently dropped.

### 15.3 Confidence

| Level | Criteria |
|---|---|
| High | Executed PoC in this repo, or a mechanically proven chain with all values traced. |
| Medium | Complete code path, but the PoC is partial, or exactly one assumption is unverified. |
| Low | Plausible path, missing key evidence, privileged actor required, or economic viability unclear. |

`Low` items are observations, not findings, unless the user explicitly asked for
a hypothesis list. Any unverified assumption caps at Medium. `proof:
reasoning-only` caps at Low.

### 15.4 Classification — OWASP Smart Contract Top 10:2026

Tag every reported finding with its OWASP SC category (§30). It gives the report
a citable, current vocabulary and it corrects a weighting error older audit
methodologies carry: **reentrancy is not the main event any more.**

The 2026 edition is forward-looking, derived from 2025 incident data:
**122 deduplicated smart-contract incidents, ≈$905.4M in losses** (OWASP SC
Security project). For scale, the largest single incidents now live one layer
below the code: Bybit ~$1.5B (Feb 2025, signing supply chain) and KelpDAO
~$292M (Apr 2026, bridge configuration) — both access-control-class failures,
which is why §21.15/§21.16 exist.

| # | Category | 2025 signal (verified) |
|---|---|---|
| SC01 | Access Control | #1 by loss. Cork Protocol ~$12M (v4-hook callback missing `msg.sender` auth + stale dependency); upgrade/init takeovers; one layer down, Bybit ~$1.5B blind-signed delegatecall |
| SC02 | Business Logic | #2, highest *incident count* — design rules broken with clean code. Solv BRO reentrant double-mint ~$2.7M; 1inch Fusion v1 calldata underflow ~$5M; GMX $42M |
| SC03 | Price Oracle Manipulation | Makina ~$5.1M (flash-loaded Curve DUSD/USDC oracle); YieldBlox ~$10.97M (VWAP); Moonwell ~$1.8M (cbETH config) |
| SC04 | Flash Loan–Facilitated | an amplifier, not a root cause — Balancer V2, Cetus, Makina all rode it; name the root cause too |
| SC05 | Lack of Input Validation | bounds, casting, unvalidated callback/cross-chain inputs; Cork's attacker-crafted callback data; YO Protocol ~$3.71M (Jan 2026) |
| SC06 | Unchecked External Calls | GMX `_transferOutETH` low-level call (the re-entry vector); CrossCurve ~$3M Axelar receiver w/o gateway check; 1inch settlement suffix assembly |
| SC07 | Arithmetic Errors | **not** overflow: rounding direction and precision. Balancer V2 ~$128M (`_upscaleArray`, EXACT_OUT batchSwaps); Bunni $8.4M (v4-hook withdrawal rounding). Checked arithmetic does nothing here |
| SC08 | Reentrancy | **demoted to #8.** GMX $42M (cross-contract, bypassing per-contract `nonReentrant`); Solv BRO $2.7M double-mint |
| SC09 | Integer Overflow/Underflow | TrueBit ~$26.4M (Solidity 0.6.10, price wrapped to ~0); Cetus ~$223M (Move silent `<<` truncation) — overwhelmingly **non-EVM**; Solidity 0.8 closed the EVM half |
| SC10 | Proxy & Upgradeability | newer category; uninitialized implementations, layout breaks — and the implementation-swap-by-signed-delegatecall class (Bybit) |

Honourable mentions (not ranked, stay in your sweep): **permit front-running &
nonce DoS**; **front-running/MEV**; **cross-chain MEV** (Symbiosis, Aug–Oct
2025, ~$5.27M, source-chain leakage → destination-chain sandwich); **DoS via
unbounded loops/state bloat**; **governance-specific vectors** (rushed proposals,
flash-loan voting power, timelock bypass); **cryptographic/signature-scheme
misuse** (ambiguous signing, replayable cross-domain auth).

Ordering consequence for your sweep: **access control** and **business logic**
outrank reentrancy, which is why §9 already runs Authority (L1) and Accounting
(L2) before Control flow (L3). Keep that order, and add SC07 rounding as an
explicit pass over every share/debt/reward formula — it is the category
Solidity's checked arithmetic does *nothing* to prevent. SC07 and SC09 were
split apart in 2026 precisely because both produced large 2025 losses with
different root causes.

Where a finding spans two, tag the root cause, not the amplifier.

## 16. Reporting

### 16.1 Structure

```
[SEVERITY] Title that states the consequence, not the category
  "Unrestricted upgrade via uninitialized implementation drains all vault funds"
  not "Reentrancy in withdraw"

Location
  src/Vault.sol:withdraw:212-247
  (list every call site of the same pattern)

Severity: High          Confidence: High
OWASP: SC01:2026 (Access Control)
Capital at risk: 1,240,000 USDC (62% of vault TVL at commit <sha>)

Summary
  One paragraph: what an attacker does and what they get.

Root cause
  The specific invariant or authorization failure. Name the invariant id from §7.

Attack path
  1. attacker calls Vault.withdraw(0, ...) with strategy paused
  2. Splitter routes to Strategy.withdraw which transfers to msg.sender
  3. totalAssets() is not reduced, so the share price rises
  4. attacker redeems the inflated shares
  Net: +X assets, repeatable, atomic, capital 0

Proof of concept
  test/test_VaultExploit.t.sol:test_withdraw_drains_via_stale_totalAssets
  forge test --mt test_withdraw_drains_via_stale_totalAssets -vvv
  [output showing the balance delta]
  Negative control: same test on the patched Vault reverts at line 88.

Why existing checks fail
  Name the checks that look protective and show precisely why they do not
  stop this. Do not skip this section; it is the reader's fastest route to
  trusting the finding.

Fix
  Smallest change, in the place the value is bound, plus the negative control.

Assumptions / unknowns
  Every assumption, marked verified or not.
```

### 16.2 Discipline

- No hedged non-claims. Never write "this may allow theft", "an attacker could
  potentially", or "likely exploitable" without immediately following with the
  exact condition and the evidence.
- Prefer: *"An unprivileged caller can invoke `X` with `Y`. Because `Z` is not
  bound to `owner`, the caller moves `N` from `A` to `B`. The included test
  reproduces the delta."*
- Keep the report in five separate buckets: **Confirmed findings** /
  **Observations** / **Questions for the team** / **Below threshold** (with a
  one-line reason each) / **Coverage & limitations** (the §8 funnel, plus
  anything unread, missing, or unverifiable).
- Never bury a Medium under a High, and never let an unproven candidate inflate
  the count. If you have three confirmed and forty killed candidates, say so —
  it is evidence of rigor.
- If you found nothing, deliver the coverage table and the invariants. "No
  issues found" is a weak deliverable; "these 42 functions were analyzed against
  these 9 invariants, here is the table" is a defensible one.
