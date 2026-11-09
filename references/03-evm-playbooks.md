> **Part of the `smart-contract-security-audit` skill (SKILL.md).**
> EVM/Solidity domain playbooks — initialization & roles, ERC-4626, strategies/splitter/insurance, staking/rewards, AMMs, lending, permits/Permit2/EIP-712, token edge cases, oracles, governance, 4337/multicall, NFTs/ve-NFT, Uniswap v4 hooks, EIP-7702, cross-chain messaging, multisig & signing supply chain.
> Load this file when you reach that stage. Section numbers (§N) are global
> across this skill.

## 21. EVM domain playbooks

### 21.1 Initialization and roles

- Can the implementation be initialized directly? (See §20.4.)
- Can proxy initialization be front-run? Who deploys the proxy — a factory, a
  script, a deployer EOA?
- Is `init` idempotent? Can a second `init` be reached through a different
  function that writes the same slot?
- `DEFAULT_ADMIN_ROLE` is the admin of every role unless `_setRoleAdmin` says
  otherwise. Trace the full chain `DEFAULT_ADMIN_ROLE -> X -> Y` and confirm no
  node can escalate upward. A factory that passes `msg.sender` as
  `DEFAULT_ADMIN_ROLE` hands every creator a path to `UPGRADER_ROLE`.
- Role `admin` can be `address(0)`, which freezes administration permanently —
  a liveness finding.
- `renounceRole` / `renounceOwnership` with no two-step transfer strands
  ownership; with a two-step transfer, verify the pending owner cannot be
  griefed and the nomination cannot be overwritten by a third party.
- Custom `access control` (OZ v5 `AccessManager` / `AccessControlDefaultAdminRules`)
  behaves differently from v4 `AccessControl`. Check the major version and read
  the actual source, not the doc for the version you remember.

### 21.2 ERC-4626 vaults

Invariants: `sum(user economic claims) <= redeemable assets + authorized
liabilities`; `convertToAssets(convertToShares(x)) <= x` (protocol-favouring
rounding); `totalAssets() == idle + invested - recognized losses - fees`.

Check all of: `deposit/mint/withdraw/redeem`, all four `preview*` functions,
all four `max*` functions, and that `preview*` agrees with execution.

Attack classes, in rough order of historical yield:

- **Inflation / first-depositor** — empty or near-empty vault, attacker seeds a
  minimal amount, donates to move the price, victim rounds to zero. Check
  whether `_decimalsOffset` / virtual shares are actually set, and whether the
  vault can ever be emptied to zero supply. A *donation* attack is different
  from a *share-price* attack; check both.
- **Stale `totalAssets`** — `totalAssets()` reads a cached value, or ignores
  idle balance, or double-counts a strategy's reported value against its
  on-chain balance.
- **Fee double counting** — the same performance fee charged in `preview*` and
  again in the settlement path, or charged on assets that were never withdrawn.
- **Withdrawal caps / queue bypass** — `maxWithdraw`/`maxRedeem` are advisory;
  find the path that ignores them, or the second withdrawal of the same request.
- **Receiver/owner mismatch** — the `receiver` argument is validated but the
  `owner` is spent from, or `caller` is confused with `owner`.
- **Zero-share / zero-asset calls** — `deposit(0)`, `redeem(0)`, `mint(0)`;
  guards that `return` early instead of reverting can leave accounting
  half-applied.
- **Unusual `decimals`**, fee-on-transfer assets, rebasing assets: an ERC-4626
  vault that assumes 18 decimals or exact transfers.

### 21.3 Strategy, splitter, insurance, loss

Flow: `vault -> splitter -> strategy -> pool -> rewards -> strategy ->
splitter -> vault`.

- **Registration** — asset equality, splitter equality, controller equality,
  proxy validity, uniqueness, timelock, capacity, paused state, and whether
  "registered" matches the strategy's *actual* state. A registered strategy
  that was upgraded into something else is a trust break.
- **Fund flow** — can a strategy keep funds it should have returned? Can it send
  them anywhere but the splitter? Can the operator make arbitrary external
  calls? Are reward tokens trusted, and can a reward token be confused with the
  underlying?
- **Accounting** — compare, per asset: on-chain balance, reported invested
  value, expected withdrawal, actual withdrawal, reported USD, price used.
  For every conversion check decimals, staleness, zero price, multiply-before-
  divide, precision loss, and denominator consistency.
- **Loss control** — for any `lossTolerance`: what exactly is the denominator,
  what is the reference balance, which direction is the comparison, what is the
  attacker's maximum influence on the baseline, and can the same loss be claimed
  more than once? A loss tolerance measured against *invested* value while the
  attacker can move assets out first is a drain, not a tolerance.
- **Rebalance** — the `lowest APR -> withdraw -> compute loss -> claim insurance
  -> highest APR -> invest` sequence. Attacker influence over APR, stale APR
  history, sort instability, zero-capacity or paused strategies being selected,
  partial withdrawals, tolerance amplification, and reentrancy across strategy
  callbacks.
- **Insurance as a subsystem** — who initializes it; are the vault and asset
  bindings immutable in practice; can the vault move arbitrary amounts; can
  compensation exceed measured loss; can loss be manufactured; can one loss be
  claimed repeatedly; can a strategy cause loss and later recover while
  insurance stays drained; are fees and compensation double-counted; can
  insurance be swapped or detached.
- **Emergency exit** — deserves the same authorization analysis as a normal
  path. Prove the intended operator, the destination, that the destination is
  not attacker-controlled, that loss checks are not bypassed in a way that
  triggers unjustified payouts, and that "emergency" cannot become a permanent
  theft primitive.

### 21.4 Staking, rewards, and emissions

Invariants: `total rewards paid == sum(accounted) + unclaimed`; `rewardPerToken`
is monotone non-decreasing; `unclaimed(a) == earned(a) - claimed(a)`; a user
can never claim twice for the same period.

Check: `rewardPerToken` update ordering (it must be written *before* the
balance change, or the staker loses a block of rewards); `rewardPerTokenStored`
vs last-update-time bookkeeping; division-before-multiplication truncation
that systematically favours the protocol and is *amplified* by small stakes;
`rewardDebt`/`userRewardPerTokenPaid` reset on stake/unstake; cliff handling;
boost/boosted-ratio math; fee-on-transfer of the reward token on claim;
`earned()` vs the actual `getReward()` amount (they must agree); emergency
withdrawal skipping the accounting update; multiple staking entry points
updating the same accumulator; and a `notifyRewardAmount` that raises
`rewardRate` without correcting for the elapsed-but-unaccounted period.

### 21.5 AMMs and concentrated liquidity

Check: constant-product `getAmountOut` rounding direction and its use of
`reserve0/reserve1` ordering; fee application order (fee on input before the
curve, not after); `k` monotonicity; spot price vs execution price; TWAP
manipulability inside a single transaction; liquidity add/remove at
non-current ticks; `slot0`/tick bitmap boundary errors; swap crossing
multiple ticks with a wrong cumulative-fee delta; `liquidityNet` sign
convention; fee growth rounding (`feeGrowthGlobal` truncating so that LPs
lose dust forever, and whether the residual is recoverable); limit-order /
partial-fill settlement; oracle `observe` over a manipulated range; and
protocol-fee accrual that can be claimed twice.

### 21.6 Lending and liquidation

Check: collateral factor and liquidation threshold monotonicity; health factor
at the exact boundary (rounding decides who gets liquidated); liquidation
close-factor and reserve factor; whether `liquidate` can be front-run into a
bad state; seize-token decimals; bad-debt socialization and who absorbs it;
interest accrual and index rounding; oracle staleness vs liquidation delay;
`repayBorrow` / `borrow` with a stale-but-updated index; borrow caps per
collateral; and whether a paused market still allows repayment.

### 21.7 Permits, signatures, and EIP-712

For every signature-accepting path, answer all six:

1. **What** is hashed — is it the full domain separator plus the struct hash,
   including nonce and deadline?
2. **Who** signed it — is the recovered address compared to a *storage* owner,
   and is the zero address rejected (`ecrecover` returns `0` on failure, and
   `address(0)` must never be a valid owner)?
3. **Where** it is valid — `chainId` in the domain, or a contract address that
   can be replayed on a fork/chain-clone with the same signer?
4. **How many times** — nonce consumption before the external call, and nonce
   consumed on *failure* paths (which strands funds or re-enables replay).
5. **Which form** — 65-byte vs 64-byte EIP-2098 compact; malleability matters
   if replay protection marks the *signature* as used instead of the message or
   nonce (CVE-2022-35961, §24).
6. **What else can be swapped** — permit for an arbitrary `spender`, a
   `value`/`deadline` that is not in the signed struct, `v/r/s` reuse across
   different function selectors, and `permit` on a token whose
   `nonces` mapping is not incremented (DAI-style permit requires a separate
   `permit(holder, spender, nonce, expiry, allowed, v, r, s)` with an
   off-by-one nonce domain — an off-by-one there is a replay).

Also: gasless approvals (`permit2`/universal router), signature verification in a
loop (see the ERC-165 DoS in §24), and whether the relayer is trusted with the
spender choice.

**Permit2 specifically.** Permit2 is two contracts with two *different* nonce
models, and conflating them is the common finding. Establish which path an
integrator uses:

- `AllowanceTransfer` — a **standing** per `(owner, token, spender)` allowance
  with its own packed amount/expiration/incrementing nonce, sitting inside the
  Permit2 contract. It survives the transaction. Check the expiration is actually
  set, that `lockdown`/revoke paths exist, and that a stale allowance does not
  outlive its purpose. Note the token-approval prerequisite: users must give
  Permit2 itself an ERC-20 approval, usually infinite — so a Permit2 exposure is
  at least as wide as that approval.
- `SignatureTransfer` — a **one-shot**, unordered bitmap nonce bound to a single
  recipient and amount; permission dies with the transaction.

Common bugs: the EIP-712 **witness** (or any extra signed field) not bound into
the struct, so a signature can be re-pointed at a different action; a deadline
checked outside the hashed struct; nonce consumed only on the success path; and
the classic permit front-running race between `approve` and `permit`.

### 21.8 Tokens and non-standard ERC-20s

Assume nothing about a token. Verify: `decimals()` is what the accounting
assumes; `transfer` returns a bool (or use SafeERC20); no fee-on-transfer
(the code that credits the nominal amount instead of the received amount is
wrong); no rebasing (both positive and negative); no callback hooks
(`ERC777` `tokensToSend`/`tokensReceived`, `ERC1363`); `approve` race (does the
code require zero-first?); no transfer restrictions (blacklists, pausable
transfers, `onlyWhitelisted`); no balance limits; no `permit` surprises. For
ERC-721/1155: `onERC721Received` reentrancy in `safeTransferFrom` loops,
`_beforeTokenTransfer` hooks, ERC1155 `ids` array length vs `amounts` length
mismatch, and `ERC721Consecutive` batch-balance accounting.

### 21.9 Oracles

Check: staleness bound actually enforced against `updatedAt`, not just
`block.timestamp`; the sequencer-uptime feed is consulted on L2 (a stale L1
answer after a sequencer outage is the classic post-incident finding); chainlink
`answerRoundId` / round completeness; decimals and sign conventions between
feeds; whether the same price source is used for both the action and the
valuation (a pool reading its own spot price is not an oracle); TWAP window and
whether it can be moved inside one transaction; a spot price that a flash loan
can move; zero or negative price handling; and whether a revert in the oracle
call bricks withdrawals (a liveness finding that is usually High).

### 21.10 Governance and timelock

For each privileged action, verify the `propose -> delay -> execute` chain:
the delay cannot be shortened; the operation hash cannot be swapped; a stale or
overwritten announcement cannot be replayed; a cancelled operation is really
cancelled; two different operation types cannot be confused; the timestamp
cannot be misused; and a proposer cannot be its own executor when the protocol
requires separation. Check `quorum` changes against already-defeated proposals
(§24), and whether `GovernorSettings`/`GovernorCountingSimple` overrides were
preserved.

### 21.11 Multicall, batch, and account abstraction

`multicall`/`batch` re-enters the same contract with `msg.sender` unchanged,
which defeats per-call intent checks, reentrancy guards keyed on a per-call
flag, and nonce-per-call schemes. Check ERC-4337: `validateUserOp` reentrancy
(entry point reentry), missing `sender` checks, `signature` malleability in the
userOp, dead-gas / no-op operations to grief the bundler, storage collision
across the account and its modules, and paymaster-validity windows.

**EIP-7702 is not this.** For delegated-EOA audits use §21.14 — replay/nonce
and storage-namespacing semantics differ fundamentally from 4337 modules.

### 21.12 NFTs and vote-escrow NFTs

Flow: `lock -> checkpoint -> slope/bias -> epoch -> transfer -> attach/vote ->
detach -> withdraw`.

Check: lock-time monotonicity (extending a lock must not reset decay); maximum
lock enforcement; checkpoint correctness at `block.timestamp` boundaries; slope
change propagation to every lock; `merge`/`split` conservation (assert the
equations explicitly in a test); approval semantics vs attachment restrictions;
transfer whitelists (a whitelisted contract that can move another user's NFT,
bypass attachment, create temporary ownership, or swing voting power inside one
transaction); flash-transfer; and delegated operator scope. For `veNFT`,
supply conservation across mint/burn/split/merge and the decay integral.

### 21.13 Uniswap v4 and hook-based AMMs

v4 changes the substrate: a singleton `PoolManager`, **flash accounting**
(deltas accrue in transient storage and settle only at the end of the
transaction, which makes every intra-tx flash loan free), ERC-6909 claim
balances, and **hooks** — arbitrary code invoked at `before/afterSwap`,
`before/afterAddLiquidity`, `before/afterRemoveLiquidity`,
`before/afterDonate`, `before/afterInitialize`.

Invariants: `settled balances == zero at end of transaction`;
`sum of claims <= assets held`; every value a hook returns is *accounted*,
not merely observed.

Attack classes:

- **Permission bitmap is the hook's address.** The `PoolManager` derives
  permissions from the low bits of the deployed hook address, so the address is
  the capability. A deployment whose actual address encodes *different* flags
  than the code assumes gives you a hook with the wrong powers — including
  unwanted `*ReturnDelta` rights. Recompute the expected bitmap from the
  deployed address and diff it against `getHookPermissions()`; treat salt
  grinding as a deployment-pipeline check, not a code review detail.
- **Hook return data overruns the scratch space.** `beforeSwap` returns
  `(bytes4, BeforeSwapDelta, uint24)` — 96 bytes ABI-encoded, past the 64-byte
  scratch region. A hook (or a hand-rolled dispatcher) that writes there corrupts
  the free-memory pointer. Verify any assembly near a hook return.
- **Delta returns as extraction.** `beforeSwapReturnDelta` / `afterSwapReturnDelta`
  let a hook take or give value. An unbalanced return is a direct fund-movement
  path; check that every delta the hook returns is backed by a transfer it made.
- **Reentrancy in three directions.** Any external call from a hook reopens the
  whole environment: back into the *same* pool, into a *different* pool routed
  through the *same* hook (shared storage, shared assumptions), and — because v4
  supports native ETH — straight back into the `PoolManager` or the hook itself
  during a transfer. NonReentrant guards keyed to one pool do not cover the
  other two.
- **Flash accounting confusion.** Balances read mid-transaction are unsettled
  and may be *negative*. Code that reads pool state between `unlock` and settle
  and treats it as final will misprice. Never assume an intermediate read is an
  end-of-tx truth.
- **Custom-curve math.** Hooks that zero out or replace the pool's amount
  (`BaseCustomAccounting`-style) must bound their own curve; accounting drift
  here is the Bunni-class failure.
- **Hook mutability after init.** The pool records its hook at initialization,
  but the hook contract may itself be upgradeable — so the pool's behavior can
  change under existing LPs. Ask which contracts in the chain are upgradeable
  and whether hook upgrades are timelocked and observable.
- **Non-standard tokens.** Fee-on-transfer, rebasing, ERC-777 callbacks,
  pausable/blacklist, and unusual decimals all break the assumptions the standard
  hook examples are written against. Re-check accounting under each.
- **ERC-6909 allowances.** Standing claims inside the `PoolManager carry their
  own allowance/infinite-flag semantics — audit them like ERC-20 approvals.

### 21.14 Account abstraction and EIP-7702

EIP-7702 (Pectra, live on mainnet May 2025) lets an EOA *delegate its code* to a
contract by signing an authorization tuple `(chain_id, address, nonce)`. The
delegated account then executes the delegate's code **in the EOA's context** —
same storage, same balance, same `msg.sender` semantics for outgoing calls. One
signature can therefore redefine what the account *is*, not just move one asset.

What the live record shows (as of late 2026):

- **>600,000 accounts delegated to on-chain sweeper contracts**; >78% of
  sampled delegations were malicious, averaging ~12 authorizations per
  batched transaction, driven largely by automated exploitation of leaked
  private keys ([arXiv 2610.41153](https://arxiv.org/html/2610.41153)).
- **EERA — EIP-7702 Ether Redirection Attack**: delegate to an ETH sweeper, and
  *every subsequent ETH transfer to the victim is auto-redirected* passively —
  no further victim interaction needed. `chain_id: 0` authorizations are valid
  on every chain, and a delegated contract can bump its own nonce to
  invalidate in-flight revocations.
- **63% of sampled 7702 authorization transactions** were tied to malicious
  contracts; >$2.3M confirmed thefts (USENIX Security 2026 research, reported
  [Aug 2026](https://www.tradingview.com/news/newsbtc:db38b61bf094b:0-eip-7702-wallet-delegation-faces-scrutiny-after-phishing-research/)).
- **Oct 2026 (reported)**: an exchange hot-wallet incident in which a signing
  service was induced to sign 50 EIP-7702 authorization "messages that are not
  transactions" for the wallet, installing an attacker sweeper that persisted
  on-chain independently of any withdrawal halt; the MPC quorum had no usable
  revocation path ([Halborn](https://www.halborn.com/blog/post/binance-hack-report-signing-service-eip-7702-mpc)).
  Treat any high-value MPC/KMS that can be induced to sign authorization tuples
  as having that exact failure mode.

Audit checklist for any 7702-delegate implementation (or an EOA-delegation
flow in an AA wallet):

1. **Storage is namespaced.** A 7702 delegate shares the EOA's storage with
   every *other* delegate that account may ever sign for. Require ERC-7201
   namespaced layout (`@openzeppelin/contracts/utils/structs/EnumerableSet`-
   style or `ERC1967Utils`), never bare slots. Two delegates that disagree on
   slot meaning is silent corruption.
2. **Entry points authenticated.** Because code runs in the EOA's context, any
   externally callable function in the delegate is a function on the *account*.
   Sweep/withdraw/upgrade functions gated by nothing (or by `msg.sender ==
   owner` where `owner` is a stale slot from the EOA's prior state) are direct
   theft paths for anyone who can reach the delegated account.
3. **Revocation semantics defined.** Delegation nonce is per-account;
   revocation = new tuple `(chain_id, address(0), nonce)`. Check whether your
   flow can bump the nonce between revocation signing and inclusion (CREATE in
   delegated code does). A high-value deployment must document revocation, or
   the signer must accept that it may never be un-delegated cleanly.
4. **`chain_id` discipline.** `chainId: 0` means "valid everywhere" — fine for
   portable convenience code, unacceptable for value-moving delegations.
   Flag any high-value authorization that permits 0.
5. **4337 interaction.** If the same contract serves as an ERC-4337 account
   implementation, audit `validateUserOp` for reentrancy through the EntryPoint,
   handleOps/validation-scope violations, opcode-based reputation checks, and
   paymaster validity windows. The EntryPoint can call back into the account
   *before* the user's ops are settled — treat it as a callback surface.
6. **Batching ≠ an excuse.** 7702 + multicall batches approvals, transfers, and
   the delegation itself into one confirmation. Review the *combined* effect of
   the worst-case batch the delegate enables; a delegate that is individually
   safe but composable into "approve-max + transfer-all" is a drain tool.
7. **4337 EntryPoint version.** Confirm which EntryPoint (0.7 vs 0.8), the
   sender/nonce assumptions it makes, and that your delegation does not assume
   a different nonce domain than the EntryPoint enforces.

For EOA delegation *targets* you are not auditing (user-facing wallet code),
the auditable surface is your dApp's signing UX: flag any request that signs a
7702 tuple bundled with token approvals, and any flow that hides a delegation
behind a batch of innocuous-looking calls.

### 21.15 Cross-chain messaging and bridge configuration

The single largest DeFi loss of 2026 was not a smart-contract bug. **KelpDAO
(18 Apr 2026, ~$292M, 116,500 rsETH, 46 minutes, likely Lazarus/TraderTraitor)**:
a 1-of-1 LayerZero DVN was the sole verifier for inbound bridge messages; the
attacker compromised/poisoned the RPC sources that DVN read, launched a DDoS to
knock out the honest RPCs, and the failover was to attacker-controlled nodes.
The verifier approved a forged "deposit confirmed" message; the OFT
contract complied, minting 116,500 rsETH; **Aave, SparkLend and Fluid froze
rsETH markets within hours; >$13B of TVL left the sector in two days**
([Halborn](https://www.halborn.com/blog/post/explained-the-kelp-dao-hack-april-2026),
[LayerZero/Cryptonews](https://cryptonews.com/news/layerzero-lazarus-kelp-dao-exploit/)).

Separately, **CrossCurve/EYWA (Feb 2026, ~$2.8–3M)** drained funds on multiple
chains because its Axelar receiver never verified the gateway/source chain —
forged cross-chain messages passed validation and released funds
([CCN](https://www.ccn.com/education/crypto/defi-hacks-exploits-causes-crypto-stolen-2026/)).
And the canonical earlier class: **Wormhole (Feb 2022, ~$326M)** — a spoofed
sysvar verification let one "guardian" attestation stand in for the full set.

**Verifier/DVN configuration audit (mandatory for any cross-chain integration):**

1. **Count and threshold.** Is the verifier set 1-of-1? That is a Critical
   finding by itself, regardless of how good the code is — KelpDAO had been
   told repeatedly by LayerZero to move to multi-DVN and did not. Record the
   exact M-of-N, the operator identities, and whether any operator is the
   protocol team itself (defeats independence).
2. **What the verifier reads.** Enumerate the RPC/data sources, their failover
   order, and what happens when *all* primary sources are unavailable. If
   failover reaches an attacker-reachable or single-operator node, the
   threshold is fiction. Ask for the incident-runbook for "source disagreement".
3. **Who can change the set.** `setDVNs`, `setConfig`, `setEnforcedOptions`,
   verifier-add/remove — which role, which timelock, which multisig, and can a
   *single signer* shrink the threshold? An admin path that can reduce M-of-N
   to 1 is a takeover path, not configuration.
4. **Receiver-side authentication.** For every `lzReceive` / `_lzReceive` /
   `AxelarExecutable.execute` / `CCIPReceiver._ccipReceive` / Wormhole
   `verifyMessage` implementation, prove: (a) the endpoint/gateway is the
   hardcoded expected one; (b) the **source chain id** and **source address**
   are validated (not merely "some valid message arrived"); (c) the payload's
   domain separation binds chain, bridge id, and deploy epoch; (d) replay
   protection — each message consumed at most once, with unordered nonce
   domains handled correctly; (e) failure semantics — can a message be
   retried and double-processed? is there a skip/skip/replay path?
5. **Mint/burn conservation.** `destinationRelease <= validSourceLock`, each
   message ≤ once (§28.1). Decimal conversion, token mapping table
   governance, and what backs the minted side. A forged or replayed message
   must be unable to mint more than was locked on the source.
6. **Upgrade and pause authority for the bridge path.** Who can upgrade the
   receiver, the OFT adapter, or the messaging endpoint behind it? Is a pause
   real (stops in-flight messages) or cosmetic? Can messages *already in the
   queue* still mint after a pause is enacted?
7. **Cross-chain MEV.** Source-chain event leakage can front-run destination
   execution before the mempool sees it (Symbiosis, Aug–Oct 2025, ~$5.27M).
   For cross-chain settlement/arb flows, check whether commit–reveal, private
   relays, or batching is used, and price the leakage into §26.
8. **Liveness.** A halted verifier set = permanently stuck bridge funds. If
   the protocol cannot both verify and recover (or timelock-upgrade), that is
   a High liveness finding even without a theft path.

Report verifier/config failures as findings with concrete attack paths:
"*Party X (single DVN key, no timelock, insider of the relayer) can forge
message M to mint/release N of asset A.*" — not as "operational risk".

### 21.16 Multisig, signing supply chain, and blind signing

**Bybit (21 Feb 2025, ~$1.5B, ~401k ETH — largest crypto theft ever)**: a Safe{Wallet} developer machine was compromised; malicious JavaScript was injected
into `app.safe.global`; Bybit's signers approved what the UI showed as a
routine cold→warm transfer, but the bytes they actually signed executed a
delegatecall swapping the Safe's implementation for an attacker-controlled
contract. The 3-of-X threshold was met; the signatures were valid; every
signer was "authorized". FBI attributed it to Lazarus/TraderTraitor
([BleepingComputer](https://www.bleepingcomputer.com/news/security/lazarus-hacked-bybit-via-a-breached-safe-wallet-developer-machine/),
[The Hacker News](https://thehackernews.com/2025/02/bybit-hack-traced-to-safewallet-supply.html)).

**WazirX (Jul 2024, ~$235M)** was the same vector. **Radiant Capital (Oct
2024, ~$53M)**: signers' devices were compromised via malware that presented a
*different* transaction simulation than the one that executed — blind signing
again, hardware wallets included. **Resolv (Mar 2026, ~$23–25M)**: compromised
AWS KMS key authorized an unauthorized USR mint. **Step Finance (Jan 2026,
~$27.3M)**: treasury private-key compromise.

The shared lesson: **the signature is not the security boundary; the path
from intent to bytes is.** For any protocol in scope whose authority lives
behind a multisig/Safe/MPC/KMS, audit:

1. **On-chain configuration.** Threshold vs signer count; signers are EOAs vs
   contracts (which contracts, and what can *they* do?); enabled Safe modules
   (`enableModule` allows calling **any** address with **any** calldata —
   enumerate them; a module is a permanent backdoor until disabled); guards
   (the guard sees every transaction and can allow anything — audit the guard
   code like an implementation); fallback handlers; `DELEGATECALL` reachability
   from the Safe; 4337 modules.
2. **What a blind-signed quorum transaction can authorize.** Enumerate every
   delegatecall target reachable through modules/guards/fallback; the union is
   "everything". Any protocol whose pause/upgrade/treasury flow requires
   blind signing without an independent simulation/verification step is
   Bybit-shaped. Report as a finding with the concrete calldata an
   attacker-injected UI would produce — this is SC01/SC10 territory, and it is
   how the largest single loss in history happened.
3. **Signer set drift.** Who added/removed signers, when, with what tooling?
   A signer added by a single other signer weeks before a compromise is the
   Bybit/Radiant pattern. Diff the signer set against its own history where
   available.
4. **MPC/KMS policy.** For hot wallets: which transaction classes can the
   KMS sign without human approval (fee sweeps are usually fine; raw
   `eth_sign`/authorization tuples are not)? Resolv and the Oct-2026 exchange
   incident both trace to a signer that could be induced to sign outside its
   intended class. Check usage logging, anomaly alerts, and the *actual*
   authorization policy, not the marketing one.
5. **Frontend/CDN/build integrity.** If the signing UI is served over a CDN,
   who controls the CDN credential; is the bundle signed/hash-pinned (SRI);
   is there sub-resource integrity on the wallet connector; are npm
   dependencies lockfile-pinned with provenance (`npm audit`, provenance
   attestations, or a lockfile diff review in CI)? The Sept-2025 `chalk`/
   npm supply-chain incident (18 packages, >2B weekly downloads hooking
   `window.ethereum`) shows the drainer path is now one maintainer phish away.
6. **Revocation runbooks.** For anything delegable (Safe modules, 7702
   tuples, 4337 session keys, KMS grants): can the protocol stop a malicious
   signer/delegate *faster than* the attacker acts? Bybit could not — the
   delegation (or in their case the swapped implementation) was already
   executing on-chain. If the answer is "no", rate the worst case, not the
   average case.

None of this is "out of scope — operational". If it authorizes asset
movement, it is in scope, and the Bybit number is the calibration.
