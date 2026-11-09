> **Part of the `smart-contract-security-audit` skill (SKILL.md).**
> Appendices (invariant catalog, exploit-primitive catalog, severity calibration, final checklist), verified 2024–2026 incident case studies, references & live sources.
> Load this file when you reach that stage. Section numbers (§N) are global
> across this skill.

## 28. Appendices

### 28.1 Invariant catalog

| Domain | Invariant |
|---|---|
| Custody | user funds move only to authorized recipients under authorized conditions |
| Mint/burn | `mintedSupply <= authorizedMint + priorSupply - burnedSupply` |
| Shares | `sum(userClaims) <= redeemableAssets + authorizedLiabilities` |
| Vault | `totalAssets == idle + invested - recognizedLosses - fees` |
| Strategy | `reportedAssets ~= idle + invested`, within declared tolerance |
| Loss/insurance | `coveredLoss <= independentlyMeasuredLoss`; each loss claimed at most once |
| Rewards | `sum(paid) + sum(unclaimed) == totalRewards`; `rewardPerToken` monotone non-decreasing |
| Staking | `staked[a] == balanceOf(a) - unstaked[a]`; `unclaimed == earned - claimed` |
| Bridge | `destinationRelease <= validSourceLock`, and each message consumed at most once |
| Oracle | every price used in a value-bearing decision is within its declared staleness bound |
| Governance | no role can escalate to a more privileged role without explicit authorization |
| Timelock | no privileged action is executable before its delay, and the delay is not reducible by a non-admin |
| Initialization | the implementation cannot be initialized directly; only the proxy initializes, exactly once |
| Orderbook | `freeBalance + lockedBalance == userBalance` |
| Escrow | `reserve[asset] >= committedPayouts[asset] + authorizedExcess` |
| Lending | a position is liquidatable **iff** its health factor is below the threshold, and only then |
| AMM | the invariant `k` (or `L`) is monotone except in the fee direction the pool charges |
| Signature | a signed message is accepted at most once, from the intended signer, on the intended chain, before its deadline |
| Move capability | a privileged transition requires possession of the specific authority object; no two authorities exist |
| Move object | a value can be consumed at most once; type identity is preserved across wrap/unwrap |
| Consensus/execution | effects are exactly the deterministic function of the ordered, validated transactions |

### 28.2 Exploit primitive catalog

Unauthorized initialization · upgrade takeover · role/admin escalation · storage
collision · storage-layout reinterpretation · signature replay · compact-signature
malleability · nonce reuse or off-by-one nonce · missing domain/chain separation
· stale-nonce acceptance · oracle manipulation · stale oracle acceptance ·
TWAP manipulation inside one transaction · rounding extraction · first-depositor
inflation · donation-driven share-price move · read-only reentrancy ·
cross-function reentrancy · callback state confusion · arbitrary external call ·
`delegatecall` misuse · `tx.origin` auth · unchecked low-level call return ·
fee-on-transfer miscrediting · rebasing misaccounting · decimal mismatch ·
precision loss / multiply-before-divide · truncate-in-favour-of-caller
amplification · unchecked arithmetic · unbounded loop DoS · forced ETH /
deposit accounting · `CREATE2` address confusion · missing salt namespace ·
signature loop DoS · permit-to-arbitrary-spender · EIP-712 struct omission ·
reentrancy via ERC-777/721/1155 hooks · liquidation rounding at the boundary ·
TWAP/spot as an oracle · vesting/cliff bypass · queue/withdrawal-cap bypass ·
emergency-path privilege abuse · guardian/pause capture · missing
`_disableInitializers` · `DEFAULT_ADMIN_ROLE` escalation · timelock executor
escalation · quorum retroactivity · capability forgery · object version misuse ·
shared-object ordering dependence · epoch replay · verifier/runtime mismatch ·
double execution · bridge message replay · bridge validator takeover ·
orderbook reservation mismatch · escrow reserve drain · multi-token payout
type confusion · creator-residual-admin in factories · compiler known-bug in the
pinned build · `PUSH0`/EVM target unsupported on the deployment chain · verified
source not matching deployed bytecode · hook permission-bitmap mismatch · hook
return-data free-memory-pointer corruption · read of unsettled flash-accounting
state · Move silent left-shift truncation in a hand-rolled bound check ·
verifier/DVN threshold at 1-of-1 on a value-carrying bridge · forged cross-chain
message via poisoned RPC failover · cross-chain destination release without
source+gateway validation · blind-signed delegatecall implementation swap
(Safe/multisig UI injection) · EIP-7702 malicious delegation / EERA sweeper EOA
· delegated-EOA nonce invalidation of in-flight revocation · Safe module/guard
backdoor · KMS/MPC policy escape signing authorization tuples · unauthorized
mint via compromised signer key · cross-contract reentrancy bypassing
per-contract `nonReentrant` (GMX GLP path) · rounding-direction drain in
batchSwap/upscale composition (Balancer) · expired-pause-window pool exploitation
· reentrant double-mint through callback-bearing token hooks (ERC-3525 class) ·
ZK verifier key misconfiguration admitting forged proofs · oracle reading its
own spot price under flash-loan influence (machine-share/Curve pattern).

### 28.3 Severity calibration

**Critical** — permissionless upgrade or init takeover; forged bridge mint;
permissionless full-pool extraction; capability forgeable to mint; an
implementation directly initializable into a role that moves funds.

**High** — large or meaningful fund loss; escalation to a fund-moving role;
reliable profit from broken accounting; a governance timelock that can be
bypassed; a protocol-wide or permanent freeze; a bridge that accepts a replayed
message for a large amount.

**Medium** — constrained or bounded loss; griefing that blocks a subset of
users' withdrawals at a cost; partial freeze; a broken invariant needing a
non-trivial precondition; a signature-accepting loop with unbounded input.

**Low** — a defense-in-depth gap with no current exploit; a hard-to-reach edge
case; a minor integrity issue requiring a trusted actor; a library-version
advisory with no reachable call path.

**Info** — no security impact. Hardening, documentation, or a design note.

### 28.4 Final delivery checklist

```
[ ] No transaction was broadcast to any live network without explicit user
    approval; every PoC ran locally or on a fork (Operating rule 1)
[ ] Mode and scope stated, with the file list in and out of scope
[ ] If guided scope was used: scope card shown, user's choice recorded, all
    skips user-approved and named (§2.1)
[ ] Coverage ledger complete; funnel reported; no `unread` in the top ranks
[ ] Trust model, asset map, and privilege matrix produced
[ ] Signing/authority surface inventoried: multisig thresholds, modules, guards,
    fallback handlers, 7702 delegation policy, KMS/MPC authorization classes (§21.16, §24.7)
[ ] Cross-chain verifier/DVN sets, thresholds, failover order, and change-control
    audited — 1-of-1 or self-verified ⇒ Critical candidate (§21.15)
[ ] Invariant ledger written BEFORE hunting, and every finding cites one
[ ] Every external function in scope has a status
[ ] Multi-lens pass done (subagents or explicit sequential reset)
[ ] Grep sweep and tool sweep run as separate passes
[ ] Test-suite-mining pass done (skips, assumptions, vacuous asserts, mocks)
[ ] Historical mining done (git log for security fixes, breadcrumbs, prior audits)
[ ] Rounding direction fuzzed at lowest legal TVL/liquidity (not current TVL) (§26)
[ ] Every finding has: location, attacker, preconditions, call path, violated
    invariant, quantified impact, PoC or trace, why-checks-fail, fix,
    confidence, assumptions
[ ] Every finding has a negative control, or says why it cannot have one
[ ] Capital at risk stated per finding
[ ] False-positive gate (§12) applied; hard-set items all pass
[ ] Self-adversarial review attempted and written down per finding
[ ] Confirmed / Observations / Questions / Below-threshold separated
[ ] Severity not inflated; confidence not inflated
[ ] No style, gas, or centralization reported as a security issue
[ ] OpenZeppelin versions resolved from the lockfile and checked against advisories
[ ] Compiler build, EVM target, and optimizer/viaIR flags recorded and checked
    against the known-bugs list; bytecode recompiles to what is deployed (§24.6)
[ ] Every finding tagged with its OWASP SC category (§15.4)
[ ] Storage layout diffed if the diff touches a proxy or implementation
[ ] Limitations stated: what was unread, missing, or unverifiable
```

## 29. Incident case studies 2024–2026 (verified)

These are the incidents to steal from. Each entry states date, loss, root
cause, what prior review missed, and the rule this skill extracted from it.
When you suspect a bug class, walk this table against your invariant ledger —
every row is a hypothesis you should explicitly reject before claiming it
does not apply. Loss figures are the commonly reported values as of Nov 2026;
where sources disagree, the range is shown.

### I-1. Bybit — Feb 2025 — ~$1.5B (~401k ETH) — largest theft ever

Safe{Wallet} developer machine compromised → malicious JavaScript injected
into the signing UI → Bybit signers blind-signed what they saw as a cold→warm
transfer; the bytes executed a delegatecall swapping the Safe's implementation
for an attacker contract. 3-of-X threshold met; signatures valid; cold wallet
drained. FBI: Lazarus/TraderTraitor. Audits meaningless here — the failure was
*outside* the contract, in the intent→bytes path.
**Rule:** enumerate every signing path that can authorize value, and what a
blind-signed quorum transaction can do (§21.16, §24.7). SC01/SC10.

### I-2. Cetus Protocol (Sui) — May 2025 — ~$223M — largest smart-contract loss of 2025

`integer-mate` library's `checked_shlw` validated `n` against a 256-bit-ish
bound instead of the 192-bit bound required for a `<< 64` shift. Move aborts
on `+`/`*` overflow but **silently truncates `<<`**. One deposited token was
credited with effectively unlimited liquidity; spoof-token pool + narrow tick
range + flash swap did the rest. Passed **three professional audits**; the bug
was in a vendored *dependency*, not the protocol's own files. Sui validators
froze ~$162M; ~$60M bridged out.
**Rule:** re-derive every shift/width bound from type width; audit `lib/` math
with your own budget (§22.10, §24.4). SC09/SC07.

### I-3. Balancer V2 — Nov 2025 — ~$116–128M across nine chains — rounding direction

`_upscaleArray` (EXACT_OUT batchSwaps) rounded scaling factors down instead of
up in the Composable Stable Pools. The error existed for 4+ years (a 2021
Trail of Bits review had flagged rounding, TOB-BALANCER-004); it was
inexploitable until low-liquidity pools, expired pause windows, and flash
loans made 1-wei-per-op compounding profitable across thousands of swaps.
~11 audits, none caught it. Trail of Bits' post-mortem guidance: invariant
documentation + fuzzing of rounding direction across configurations; "favor the
protocol" is not a proof. Balancer proposed sunsetting; v2 frozen in withdrawals.
**Rule:** fuzz rounding at lowest legal TVL, all fee tiers, batch/scale paths;
quantify the *compound* (§26, SC07).

### I-4. KelpDAO — Apr 2026 — ~$292M — largest DeFi loss of 2026 — bridge configuration

1-of-1 LayerZero DVN verifying all inbound messages; attacker compromised/
poisoned the RPC sources the DVN read; DDoS forced failover to attacker-controlled nodes; forged "deposit confirmed" message → OFT minted 116,500
rsETH (~18% of supply) in 46 minutes. Aave, SparkLend, Fluid froze rsETH
markets; >$13B TVL fled sector-wide in 2 days. Attributed (probabilistically)
to Lazarus/TraderTraitor. Kelp had been told repeatedly to move to multi-DVN.
**Rule:** verifier threshold and RPC failover are audit scope, not config
trivia — 1-of-1 on a value bridge is a Critical finding (§21.15, L8 lens).
Class: access control (SC01), not "operational risk".

### I-5. GMX V1 (Arbitrum) — Jul 2025 — ~$42M — cross-contract reentrancy

`OrderBook.executeDecreaseOrder` carried `nonReentrant` — but only for the
OrderBook contract. The `_transferOutETH` low-level call hit the attacker's
fallback, which called `Vault.increasePosition` **directly**, bypassing
PositionRouter/PositionManager and ShortTracker. Un-tracked shorts drove
`globalShortAveragePrice` from $109,505 → $1,913.70; GLP minted at $1.45,
redeemed at $27+. Most funds returned ($37.5M) after a 10% bounty.
**Rule:** reentrancy guards are contract-local — enumerate the *cross-contract*
call graph and re-check invariants across the boundary; a global shared
accumulator updated on one path but bypassable on another is the bug (§21.4,
L3 lens). SC08/SC06.

### I-6. Bunni — Sep 2025 — ~$8.4M — Uniswap v4 hook rounding — protocol shut down

Rounding error in the v4-hook withdrawal math (compounding rounding against
LPs in edge reserve states) let the attacker drain pools; project wound down.
**Rule:** hook math must be fuzzed at wei-level reserves and boundary ticks —
the standard AMM fuzz corpus does not reach those states (§21.13). SC07.

### I-7. Wormhole (Feb 2022) / CrossCurve (Feb 2026) — $326M / ~$3M — message spoofing

Wormhole: sysvar verification spoofed — one forged guardian attestation
accepted as the full set. CrossCurve: Axelar receiver released funds without
checking the gateway/source — forged cross-chain messages passed. Same class:
the receiver did not bind (endpoint, source chain, source address, replay).
**Rule:** every cross-chain receiver must prove all four bindings, plus
consumed-once semantics, before any state change (§21.15 step 4). SC05/SC06.

### I-8. TrueBit — Jan 2026 — ~$26.4M — integer overflow in a five-year-old contract

Solidity 0.6.10 (pre-0.8 checked arithmetic); an enormous input to the
TRU-purchase pricing function wrapped the computed price to ~zero; 8,535 ETH
extracted via buy/sell loops. The contract had been live ~5 years with no
re-audit.
**Rule:** legacy bytecode is live attack surface — audit abandoned/expensive
contracts before they're exploited, not just new deployments (Mode A §2;
SC09).

### I-9. Solv BRO Vault — Jan 2026 — ~$2.7M — reentrant double-mint

Reentrancy/double-mint in a Bitcoin Reserve Offering vault (ERC-3525 callback
path; unaudited, no bug bounty). 22 transactions: 135 legitimate BRO → 567M
counterfeit BRO → redeemed for ~38 SolvBTC.
**Rule:** mint paths need the same re-entrancy analysis as withdraw paths;
ERC-3525/721/1155 callbacks are re-entry vectors (§21.4, §21.8). SC08/SC02.

### I-10. Makina Finance — Jan 2026 — ~$5.1M — flash-loan oracle manipulation

$280M USDC flash loan → manipulate Curve DUSD/USDC pool → drain the
machineShareOracle-mispriced pool. ~$4.14M went to an MEV builder.
**Rule:** never value against a manipulable spot/Curve pool within your own
atomically-composable transaction (§21.9, §26). SC03/SC04 (root cause: SC03).

### I-11. 1inch Fusion v1 resolvers — Mar 2025 — ~$5M — calldata underflow

Third-party resolver implicitly trusted suffix/interaction data forwarded by
Settlement on `msg.sender` alone; an attacker-controlled interaction length
triggered a pointer underflow during suffix assembly, injecting forged
settlement data. Deprecated v1 code still wired to live resolvers. Most
returned via bounty.
**Rule:** pointer/length arithmetic on calldata is SC05/SC06; deprecated code
still in the live path is a finding (§21.7, Mode B diff §2).

### I-12. Cork Protocol — May 2025 — ~$12M — v4 hook missing auth + economic amplifier

Permissionless market creation let the attacker deploy a fake market;
`CorkHook.beforeSwap` lacked `msg.sender` authentication (stale Uniswap
dependency missing Feb-2025 checks) and processed attacker callback data
unvalidated; late-maturity HIYA exponential pricing amplified the underpricing.
Pair of "individually not catastrophic" flaws → $12M.
**Rule:** cross-module assumption mismatches (economic design × access
control) are single-lens blind spots — the L7/domain lens must check *hook
callbacks* explicitly, and stale-dependency diffs are findings (§21.13,
§24.4). SC01/SC02/SC05.

### I-13. Resolv — Mar 2026 — ~$23–25M — compromised signer key, unauthorized mint

AWS KMS signing key compromise → attacker authorized a massive unauthorized
USR (stablecoin) mint; peg collapsed; ~$25M extractable. Not a contract bug —
a signer-policy failure.
**Rule:** KMS/MPC is in the asset path; audit authorization classes, anomaly
alerts, and revocation drills (§24.7). SC01.

### I-14. Binance (reported) — Oct 2026 — signing service induced to authorize EIP-7702 delegations

Per Halborn's write-up: a signing service was induced to submit 50 EIP-7702
authorization messages ("not transactions") for a hot wallet, installing an
attacker sweeper on-chain that persisted independently of the exchange's
withdrawal halt; the MPC quorum had no usable revocation path (revocation
needs a fresh authorization from the account, and delegated code can bump the
nonce to invalidate in-flight revocations).
**Rule:** authorization tuples must be unsignable by production KMS/MPC
unless explicitly intended; revocation must be drilled (§21.14, §21.16,
§24.7). SC01/SC10.

### I-15. Step Finance — Jan 2026 — ~$27.3M — treasury private key

Step's treasury key compromise; funds drained; project effectively ended.
**Rule:** §24.7 — an inventory of *every* value-moving signer and the blast
radius of each is a mandatory artifact; "admin trusted" without the list is
not a finding, it is a gap.

### Pattern summary

| Class of loss | Instances | Dominant layer |
|---|---|---|
| Signing/supply-chain (Bybit, Resolv, Step, Binance) | 2024–2026 | off-chain intent→bytes path |
| Verifier/DVN configuration (KelpDAO) | 2026 | bridge config |
| Arithmetic at scale (Balancer, Bunni, Cetus) | 2025 | SC07/SC09 |
| Cross-contract reentrancy (GMX, Solv) | 2025–2026 | SC08/SC06 |
| Oracle manipulation (Makina, YieldBlox, Moonwell) | 2026 | SC03 |
| Stale/deprecated code (TrueBit, 1inch) | 2025–2026 | lifecycle |

The audit consequence: **the highest-severity 2025–2026 items are SC01
(access/authorization) — in code, in configuration, and in the signing path.**
Rank those checks first, and say so in the report.

## 30. References

**Advisories and classifications**

- OWASP Smart Contract Top 10:2026 (findings taxonomy, §15.4) —
  <https://scs.owasp.org/sctop10/> (project: <https://github.com/OWASP/www-project-smart-contract-top-10>)
- OWASP SC Top 10:2026 ranking methodology and 2025 incident data sources
  (122 deduplicated incidents, ≈$905.4M) —
  <https://scs.owasp.org/sctop10/methodology/> · <https://scs.owasp.org/sctop10/data-sources/>
- OWASP Alternate Top 15 — Web3 Attack Vectors (WA01–WA15, beyond contracts:
  multisig hijacking, supply chain, key compromise; §21.16, §24.7) —
  <https://scs.owasp.org/sctop10/Web3-Attack-Vectors-Top15/>
- OWASP SC Weakness Enumeration (SCWE) — <https://scs.owasp.org/SCWE/> and
  <https://scwe.owasp.org/>
- OWASP SCS Checklists — <https://scs.owasp.org/checklists/>
- OpenZeppelin security advisories —
  <https://github.com/OpenZeppelin/openzeppelin-contracts/security/advisories>
- Solidity known-bugs list + `bugs_by_version.json` (§24.6) —
  <https://docs.soliditylang.org/en/latest/bugs.html>
- Solidity blog (2026 compiler advisories referenced in §24.6) —
  <https://www.soliditylang.org/blog/>
- Vyper security advisories (§24.6) —
  <https://github.com/vyperlang/vyper/security/advisories>
- SWC registry — <https://swcregistry.io/>
- GitHub Advisory Database — <https://github.com/advisories>

**Real-exploit replication (§11)**

- DeFiHackLabs — reproduce historical exploits with Foundry; thousands of
  PoCs, `forge test --contracts src/test/<YYYY-MM>/<NAME>_exp.sol -vvv` —
  <https://github.com/SunWeb3Sec/DeFiHackLabs>
- DeFiHackLabs Incident Explorer — root-cause index
  (`rootcause_data.json`) for taxonomy-driven recall —
  <https://github.com/SunWeb3Sec/DeFiHackLabs-Incident-Explorer>

**Post-mortems and incident analyses (§29 case studies)**

- Trail of Bits — *Balancer hack analysis and guidance for the DeFi
  ecosystem* (7 Nov 2025) —
  <https://blog.trailofbits.com/2025/11/07/balancer-hack-analysis-and-guidance-for-the-defi-ecosystem/>
- BlockSec — GMX incident: cross-contract reentrancy bypasses a
  four-year-old guard (9 Jul 2025, $42M) —
  <https://blocksec.com/blog/gmx-incident-cross-contract-reentrancy-bypasses-a-four-year-old-guard>
- BlockSec — Top 10 "awesome" security incidents of 2025 (Cetus, Balancer,
  GMX, Cork, 1inch, …) —
  <https://blocksec.com/blog/top-10-awesome-security-incidents-in-2025>
- Halborn — KelpDAO hack explained: 1-of-1 DVN, forged LayerZero message
  (18 Apr 2026, ~$292M) —
  <https://www.halborn.com/blog/post/explained-the-kelp-dao-hack-april-2026>
- LayerZero post-incident attribution coverage (KelpDAO, Apr 2026) —
  <https://cryptonews.com/news/layerzero-lazarus-kelp-dao-exploit/>
- Halborn — Binance hack report: signing service induced to authorize
  EIP-7702 delegations (Oct 2026) —
  <https://www.halborn.com/blog/post/binance-hack-report-signing-service-eip-7702-mpc>
- BleepingComputer — FBI links Bybit ($1.5B) to Lazarus/TraderTraitor;
  Safe{Wallet} developer machine (Feb 2025) —
  <https://www.bleepingcomputer.com/news/security/lazarus-hacked-bybit-via-a-breached-safe-wallet-developer-machine/>
- EIP-7702 malicious-delegation measurements (>78% of sampled batch
  delegations malicious; >600k sweeper-delegated accounts) —
  <https://arxiv.org/html/2610.41153> · <https://arxiv.org/pdf/2512.12174>
- Cork Protocol — missing hook access control (May 2025, ~$12M) —
  <https://avoid.net/cork-protocol>

**Protocol-specific**

- Uniswap v4 security framework (hooks, flash accounting, permission bitmap) —
  <https://developers.uniswap.org/docs/protocols/v4/security>
- Uniswap Permit2 (AllowanceTransfer vs SignatureTransfer, two nonce models) —
  <https://developers.uniswap.org/docs/protocols/permit2/overview>
- OpenZeppelin Uniswap v4 Core audit (hook return-data memory layout, native-ETH
  reentrancy, hook upgradeability after pool init) —
  <https://www.openzeppelin.com/news/uniswap-v4-core-audit>
- Cetus post-mortems — the `checked_shlw` constant error behind the $223M Move
  loss (§22.10): <https://dedaub.com/blog/the-cetus-amm-200m-hack-how-a-flawed-overflow-check-led-to-catastrophic-loss/>
  and <https://www.halborn.com/blog/post/explained-the-cetus-hack-may-2025>

**Method references**

- Solidity docs (inheritance, `delegatecall`, ABI) — <https://docs.soliditylang.org/>
- EIP-1967 proxy slots — <https://eips.ethereum.org/EIPS/eip-1967>
- EIP-1822 UUPS — <https://eips.ethereum.org/EIPS/eip-1822>
- EIP-712 typed structured data — <https://eips.ethereum.org/EIPS/eip-712>
- EIP-2612 `permit` — <https://eips.ethereum.org/EIPS/eip-2612>
- EIP-2098 compact signatures — <https://eips.ethereum.org/EIPS/eip-2098>
- EIP-4337 account abstraction — <https://eips.ethereum.org/EIPS/eip-4337>
- ERC-7201 namespaced storage — <https://eips.ethereum.org/EIPS/eip-7201>
- ERC-4626 tokenized vaults — <https://eips.ethereum.org/EIPS/eip-4626>
- Foundry book (forge, invariant testing, `inspect`) — <https://getfoundry.sh/>
- Slither detectors — <https://github.com/crytic/slither/wiki/Detector-Documentation>
- Trail of Bits smart contract security guidance — <https://blog.trailofbits.com/>
- Smart Contract Security Best Practices (ConsenSys) — <https://github.com/ConsenSys/smart-contract-best-practices>
- Solidity security considerations — <https://docs.soliditylang.org/en/latest/security-considerations.html>

**Architecture references (the codebases this skill's domain playbooks were shaped around)**

- Tetu Contracts V2 (proxy/controller-gated upgrades, strategy/splitter, ERC-4626
  vault, insurance, vote-escrow) — <https://github.com/tetu-io/tetu-contracts-v2>
- Sui (node, core, types, execution adapter, verifier, framework, bridge) —
  <https://github.com/MystenLabs/sui>
- DeepBook V3 — <https://github.com/MystenLabs/deepbookv3>
- SEAL key server — <https://github.com/MystenLabs/seal>

---

*Links updated or introduced in v5.0.0 were verified against the live web on
2026-11-09. Advisory contents, release numbers, and loss figures change with
every disclosure cycle — re-verify §24 and §30 before citing them in a
client-facing report, and never cite an unverified link as evidence.*
