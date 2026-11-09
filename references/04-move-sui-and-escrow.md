> **Part of the `smart-contract-security-audit` skill (SKILL.md).**
> Sui/Move playbooks (capability model, entry points, Move Prover, node/execution, verifier, bridge, DeepBook DEX, key server, hand-rolled arithmetic incl. Cetus checked_shlw) and escrow/factory/quest multi-token payout auditing.
> Load this file when you reach that stage. Section numbers (§N) are global
> across this skill.

## 22. Move / Sui playbooks

Do not import EVM mental models. Sui is object-centric: authority is *possession
of an object*, not a storage check. The whole model is the threat model.

### 22.1 Capability and resource analysis

Enumerate every capability, admin cap, witness, and `key`/`seal` authority. For
each: who creates it, who can copy it (a `copy` on a capability is a critical
finding), who destroys it, whether it can be wrapped or unwrapped, and whether
it can be transferred to an untrusted address. Then ask: can an attacker
manufacture a *structurally identical* type via a different module, satisfy a
generic function with an unintended capability, or obtain a second authority
object from a constructor.

`public struct` with a public field is not an authority unless a signature
consumes it. `public(friend)` widens the authority set to a module list — audit
that list like an allowlist.

### 22.2 Object rules

For every mutable object: owner, who may mutate, can it become `shared`, can it
be transferred while logically attached or while borrowed, can the same object
appear twice in one transaction, and are object-id/version assumptions enforced
(the runtime gives you versioned reads — using a stale or mismatched version is
a real bug class). Check `object::delete` reachability, `receive` on shared
objects, dynamic-field key collisions, and wrapping/unwrapping that changes the
type identity of an asset.

### 22.3 Entry-point analysis

For every `entry` and `public` function, list: sender-controlled values, mutable
objects, shared objects, type parameters, capabilities, clock/epoch reads, and
container sizes. Trace each input to a privileged state change. Watch for:
`public` non-entry functions that a non-entry function can call (visibility
rules differ from EVM), missing `Signer` checks, `ctx.sender()` vs the
transaction sender, and vector/map iteration that a caller can grow.

### 22.4 Move Prover and conservation

For coin/payment logic, prove `inputs + authorized minting = outputs +
authorized burning + fees` and treat any mismatch as a prime candidate. Use
`sui move test`, the Move Prover, and `##[test]` abort-code assertions; assert
the resulting object set, not just that it did not abort.

### 22.5 Node, execution, and consensus

Audit the boundary between transaction construction, signature validation,
authority checks, object locking, consensus ordering, execution, effects,
certificates, checkpoints, epochs, and state sync. Look for: signature
bypass; identity confusion; stale-epoch acceptance; replay across epochs;
object-lock bypass; inconsistent validation between transaction and effects;
inconsistency between fast and fallback validation paths; malformed object
state accepted after deserialization; `unwrap`/`panic` reachable from
network-controlled input; state divergence; double execution; incorrect
committee membership; and expensive validation as a liveness attack.

A node-layer issue is High/Critical only with a demonstrated
consistency, liveness, or asset-security consequence. Say which.

### 22.6 Verifier and framework

Audit every rule that turns bytecode or transaction data into accepted
execution: type safety, ability constraints, bytecode validity, visibility
rules, entry-function restrictions, upgrade compatibility, signer checks,
reference safety, object safety, and the ordering of invariant enforcement.

The prime exploit pattern is a **verifier/runtime mismatch**:

```
verifier accepts X  ->  runtime interprets X as Y  ->  authority gained or state corrupted
```

Cross-check the fast path against the fallback path; divergent validation
between them is the bug. When testing a framework primitive, audit its
downstream consequences, not the primitive.

### 22.7 Bridge

`source event -> proof -> message -> quorum -> destination mint/release`.
Audit: replay protection; domain separation (chain id, bridge id, deploy
epoch); nonce and message-id uniqueness; validator-set and epoch transitions;
threshold and signature aggregation; source/destination binding; token mapping
and decimal conversion; mint/burn conservation; message ordering; duplicate
delivery; partial execution and retry semantics; upgrade authority; and
emergency pause plus recovery. Quantify: forged mint, double release,
unauthorized withdrawal, stuck funds, validator takeover, replay.

### 22.8 DEX (DeepBook-style orderbook)

State machine `place -> match -> cancel -> settle -> withdraw`, with
`free balance + locked balance = user balance`.

Check order-id uniqueness and reuse; owner authorization; reservation
accounting vs free balance; partial fill accounting; price-time priority;
self-trade rules; cancel/match races; maker/taker fee application and rounding;
tick and lot size; min quantity; quote/base decimal mismatch; market-order
sweep edge cases; oracle and liquidation interactions; and stale orders after
an object/capability change.

Adversarial sequences to actually test:
`place -> partial fill -> cancel`; `place -> cancel -> reuse id`;
`place A -> place B -> match -> withdraw`; `many small orders -> rounding
accumulation`; `crossed orders -> exact boundary price`.

### 22.9 Key server / cryptographic services

Authorization to request keys; policy evaluation; identity binding;
capability leakage; anti-replay; nonce and session handling; domain separation;
policy bypass; threshold assumptions; secret exposure; downgrade paths;
malformed requests; cross-tenant isolation; audit-log integrity; and
availability attacks that block key release. Never claim a primitive is broken —
claim the exact misuse.

### 22.10 Hand-rolled arithmetic and shift bounds

Move aborts on overflowing `+` and `*`, but **left shift `<<` truncates
silently**. Every hand-rolled checked-shift wrapper is therefore a boundary
you must re-derive by hand, and it is the single most expensive bug class in
the Move ecosystem.

**Cetus, 22 May 2025, ~$223M — largest DeFi loss of 2025.** The shared
`integer-mate` library's guard used

```move
// VULNERABLE
if (n > (0xFFFFFFFFFFFFFFFF << 192)) { (0, true) } else { ((n << 64), false) }
// correct: reject any n >= 1 << 192
```

A single wrong constant let values `>= 2^192` through a `<< 64` that truncated;
`get_delta_a` then priced enormous liquidity at ~1 token. The code had been
live since October 2023 and **passed three professional audits** — the bug was
in a dependency, not in the protocol's own files.

Rules extracted:

- Re-derive every shift/width bound from the *type width*, never from a mask
  someone wrote. A mask of the wrong width is indistinguishable from a correct
  one in review.
- In Move, `x << k` where the high bits do not fit is **silent**, not an abort.
  Treat `<<` as an unchecked operation regardless of what `+`/`*` do.
- **Audit third-party libraries with your own budget.** Cetus's failure was a
  `lib/` dependency, which is where auditors relax. Diff it against upstream
  (§24.4) and read its math, not just your call sites.
- Audits passing is not evidence of absence for boundary arithmetic — it is
  evidence that three reviewers did not find this one instance.

## 23. Escrow, factory, and quest payouts

Lifecycle: `factory init -> escrow create -> token whitelist -> activity ->
reward distribution -> completion -> admin withdrawal`.

Audit these separately from generic access control; the interesting bugs live in
the *combination*.

- **Factory trust boundaries** — factory admin vs per-quest escrow admin vs the
  quest/CUBE contract vs the escrow instance vs treasury vs whitelisted tokens
  vs payout recipient. For every privileged path, decide whether authority is
  global or scoped to one quest, and test the exact precedence of
  `per-quest admin OR global admin`.
- **CREATE2 / deterministic deployment** — salt-namespace uniqueness (is the
  quest id in the salt? is the deployer in the salt?); whether
  `questId -> escrow` can be replaced; constructor arguments correct and
  immutable where intended; whether an attacker can predict, pre-deploy, or
  collide; and whether factory state is written consistently with the address
  actually deployed. Never treat deterministic deployment as a security
  guarantee by itself.
- **Per-quest admin** — can an unauthorized account set the admin; can it be
  `address(0)`; can an admin reassign or upgrade itself; do stale privileges
  survive quest replacement or migration; does the global admin create an
  intended or an accidental escape hatch.
- **Token whitelist** — correct escrow selected; zero-address handling; token
  contract validation; removal cannot strand funds or open an unintended
  withdrawal path; whitelist state consistent between factory and escrow; and
  an attacker cannot substitute a token address.
- **Activity gating** — if withdrawals are blocked while a quest is active,
  prove the factory and the authoritative quest contract agree on quest
  identity, active/inactive state, completion, pause/cancel, and reactivation.
  A local `isQuestActive(questId)` is meaningful only if the underlying state
  cannot be spoofed.
- **Multi-token payout routing** — audit every branch independently: native,
  ERC20, ERC721, ERC1155. Check recipient authorization, amount authorization,
  `token/tokenId` binding, type confusion, zero-value behavior, reserve
  tracking, and payout-vs-withdrawal separation. For ERC721 prove the selected
  token id is owned by the intended escrow. For ERC1155 prove
  `(token, id, amount)` stay bound across the whole path.
- **Fees (`rakeBps` and friends)** — denominator and maximum, who controls it,
  no double application, receiver gets the intended net amount, destination not
  attacker-controlled; test `0`, `1`, `max`, `MAX+1`. Trace the arithmetic into
  the escrow, not just the factory parameter.
- **CUBE-only distribution** — if only the canonical quest contract may
  distribute: is the immutable really the intended instance, can a proxy
  silently replace the trust root, can quest ids be confused across
  environments, and — the important one — can a caller *inside* that trust
  boundary be induced to authorize an attacker-chosen asset transfer? A caller
  check is not a payout authorization.
- **Admin withdrawal** — treat as a high-risk custody primitive. Only the
  intended authority; active quests cannot be drained; recipient authorized;
  every token branch safe; withdrawing token A cannot affect token B's reserve;
  ERC721/1155 ids cannot be redirected; and the documented threat model matches
  the actual global-admin power.

Reserve invariants per asset, which the transitions above must be searched
against:

```
nativeReserve   >= committedNativePayouts   + authorizedExcess
erc20Reserve[t] >= committedErc20Payouts[t] + authorizedExcess
erc1155Reserve[t][id] >= committed1155Payouts[t][id] + authorizedExcess
for every committed ERC721 id: owned by escrow until a valid payout/withdrawal
```

Always compare `factory.escrows[questId]` and `factory.escrowAdmin[questId]`
against the deployed instance's real authorization model. Any desynchronization
between the two is a priority finding.
