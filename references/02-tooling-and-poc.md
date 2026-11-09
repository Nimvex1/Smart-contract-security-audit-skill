> **Part of the `smart-contract-security-audit` skill (SKILL.md).**
> Tooling & proofs — grep sweep (executable patterns), tool cheatsheet, Foundry PoC recipes, upgrade & storage-layout diffing.
> Load this file when you reach that stage. Section numbers (§N) are global
> across this skill.

## 17. Grep sweep

Run these over production sources (`--glob '!lib/**' --glob '!test/**'`) as a
separate pass from invariant work. Each pattern is a *pointer*, never a finding.

```bash
S="--glob !lib/** --glob !test/** --glob !script/** -n"

rg $S '\bdelegatecall\b|\.functionCall|multicall\(|batch\(' *.sol **/*.sol      # arbitrary control flow
rg $S '\btx\.origin\b'                                                            # auth confusion
rg $S 'block\.(timestamp|number|hash)|getBlockTimestamp|blockhash\('               # time assumptions
rg $S '\.(call|staticcall|send)\s*(\{|\()' | rg -v '\.(call|staticcall)\{'        # unchecked low-level
rg $S 'selfdestruct|suicide'                                                      # pre-1559 assumptions
rg $S 'ecrecover|ECDSA\.|SignatureChecker|recover\(|toEthSignedMessageHash'       # signature surfaces
rg $S 'permit\(|DOMAIN_SEPARATOR|nonces\[|EIP712|typehash'                       # signed-message surfaces
rg $S 'nonReentrant|whenNotPaused|onlyOwner|onlyRole|requiresAuth'               # which guards exist
rg $S 'unchecked\s*\{'                                                            # unchecked arithmetic
rg $S 'assembly\s*\{|type\(uint|int256\(uint|uint256\(int'                       # low-level and cast risk
rg $S '1e18|10\*\*18|1e6|1e27|WAD|RAY|RAY_RATIO|PRECISION|decimals\('            # decimal and precision
rg $S '\.transfer\(|\.approve\(' | rg -v 'SafeERC20|safeTransfer|safeApprove'      # unsafe ERC20 usage
rg $S 'onERC721Received|onERC1155Received|transferAndCall|tokenReceived|callback' # callback entry points
rg $S 'latestRoundData|updatedAt|answerRoundId|staleHeartbeat|sequencer|price0|getAmountOut|consult'  # oracle surfaces
rg $S 'flashLoan|flashSwap|onFlashLoan|callback'                                 # atomic-manipulation surfaces
rg $S 'rewardPerToken|earned|rewardDebt|accReward|unclaimed|checkpoint|totalSupply' # reward accounting
rg $S 'INITIALIZABLE_STORAGE|constant\s+\w*_STORAGE|ERC7201|keccak256\(abi\.encode'  # storage-slot collisions
rg $S 'constructor\s*\(' -A3 | rg -v '_disableInitializers|_getInitializableStorage'  # SCWE-092 candidates
rg $S 'DEFAULT_ADMIN_ROLE|_setRoleAdmin|grantRole|renounceRole|renounceOwnership'   # role graph
rg $S 'CREATE2|create2|new .*salt|computeAddress'                                # deterministic deployment
rg $S 'oracle|rewardsStrategy|setPool|setController' -n                           # mutable trust roots
# --- v5.0 additions (2024-2026 incident-driven) ---
rg $S 'tstore|tload|TSTORE|TLOAD|ReentrancyGuardTransient|TransientStorage'      # transient storage (reentrancy-guard semantics, clearing bugs)
rg $S 'block\.prevrandao|prevrandao\b'                                           # randomness post-Merge
rg $S 'lzReceive|onOFT|_lzReceive|ILayerZeroEndpoint|verifyMessage|executeMessage|IInterop|AxelarExecutable|processMessage|CCIPReceiver|tokenBridge'  # cross-chain receiver surfaces — §21.15
rg $S 'setDVNs|setConfig|setEnforcedOptions|dvns|confirmations\['                # DVN/config surfaces (config findings, not code)
# (selfdestruct/delegatecall already covered above — do not add a duplicate sweep)
rg $S 'unchecked\s*\{[^}]{0,400}<{1,3}[^}]*\}'                                    # shift inside unchecked (Move-style bug class in Solidity)
rg $S '<<|>>'                                                                     # shift ops — re-derive every bound by hand
rg $S 'mulDiv|fixedPoint|FixedPointMath|wadMul|rayMul|fullMul|checked_shlw'      # fixed-point math libraries — Cetus/Balancer class
```

Then the questions that turn pointers into findings:

- **Contracts with external calls but no `nonReentrant`** — cross-reference the
  guard list against the call list; the set difference is your reentrancy
  candidate list.
- **`External *` parameters that reach `transfer`/`approve`/`call` without a
  whitelist binding** — the set difference is your unauthorized-asset-movement
  candidate list.
- **Every `/` followed later in the expression by a `*`** (or vice versa) in a
  share/debt/reward/fee formula — order of operations is SC07 arithmetic, and
  checked arithmetic will not flag it. List each site with its rounding
  direction and who it favours.
- **Every rounding site in a batch/scale path** (`_upscale`, `batchSwap`,
  `preview*`, `convertToShares`) — fuzz the rounding direction across the
  configured fee tiers and the *lowest* liquidity the pool can legally have
  (expired pause windows, wei-level reserves). Balancer lost ~$128M to a
  1-wei direction error in exactly this corner.
- **Every `<<` / `>>` against a hand-written mask or limit constant** — re-derive
  the bound from the *type width*, not the code (Cetus `checked_shlw`, §22.10).
- **Every cross-chain receiver** — name the verifier/DVN set and threshold that
  authorizes its messages, and who can change that set. If the answer is "1-of-1"
  or "the same party that relays", it is a Critical candidate (§21.15).
- **Every multisig / Safe in the authority chain** — enumerate modules, guards,
  fallback handlers, and delegatecall targets; ask what a *blind-signed* quorum
  transaction can do (§21.16).

## 18. Tool cheatsheet

Tools generate candidates. You prove them. Never report a tool finding you have
not traced.

**LIVE-NETWORK WARNING — Rule 1 applies to every command below.** `cast call`,
`cast code`, `cast storage` are read-only and safe. `cast send`, `forge script
--broadcast`, `forge create` broadcast and are forbidden without explicit
per-task user approval. PoCs belong on `forge test` + anvil forks.

```bash
# build + storage
forge build --build-info                      # needed for storage-layout diffs
forge inspect <C> storage-layout > /tmp/old.json
forge inspect <C> abi > /tmp/old.json
forge inspect <C> methods

# upgrade diff (see §20)
forge inspect <C> storage-layout --pretty

# static analysis, one detector at a time when chasing a class
slither . --print human-summary
slither . --detect reentrancy-eth,uninitialized-storage,suicidal,controlled-delegatecall
slither-check-upgradeability <path/to/impl.sol> <ContractName> --proxy <Proxy>
semgrep --config=slither sol/ --severity high
aderyn .                                     # Cyfrin Rust analyzer — different AST passes, catches what Slither misses

# symbolic execution + formal verification (high-value on accounting/rounding)
halmos --function test_VaultExploit -vv      # bounded symbolic tests, Foundry-native
# certoraRun (commercial) for production CVL specs; echidna . --contract Vault --config echidna.yaml for 10M+-run campaigns

# tests + profiling
forge test -vvv --gas-report
forge coverage --report summary
forge test --match-path "test/invariant/*" -vv

# fork reality checks (does the deployed system actually have this state?)
cast call <addr> "totalAssets()(uint256)" --rpc-url $RPC --block <n>
cast code <addr> --rpc-url $RPC | head -c 200
cast storage <addr> <slot> --rpc-url $RPC

# Sui
sui move test; sui move build --dump-bytecode-as-base64
cargo test -p sui-types; cargo clippy -p sui-core
```

Fork checks are underused and high value: before claiming "vault has zero
strategies so the bug is live", read the actual deployed state at the actual
block. Half of "critical" findings evaporate here, and the other half get
quantified.

## 19. PoC recipes

### 19.1 Economic assertion (the default shape)

```solidity
function test_withdraw_inflates_share_price() public {
    // arrange
    uint256 vBefore = vault.totalAssets();
    uint256 aBefore = asset.balanceOf(address(this));
    uint256 sBefore = vault.balanceOf(address(this));

    // act — exactly the attack sequence
    vault.deposit(1000e18, address(this));
    vm.prank(attacker);
    vault.withdraw(0, address(attacker), address(attacker));

    // assert a QUANTITY, and the direction that matters
    assertEq(vault.totalAssets(), vBefore, "totalAssets must fall with withdrawal");
    assertLe(asset.balanceOf(address(attacker)), aBefore + 1 wei, "no profit");
    // and the invariant that was supposed to hold:
    assertLe(vault.convertToAssets(vault.balanceOf(address(this))), sBefore);
}
```

Never `assertGt(attackerAfter, before)` alone — that is satisfied by any
rounding, and it makes the PoC unfalsifiable. Assert the *invariant* and the
*profit*, then state in the report the magnitude and whether it repeats.

### 19.2 Invariant/fuzz test with a handler (for bug classes)

```solidity
contract Handler {
    IVault vault; IERC20 asset; address actor;
    uint256 constant SEED = 1e18;

    function deposit(uint256 amt) public {
        amt = bound(amt, 0, 100e18);
        asset.prank(actor); asset.approve(address(vault), amt);
        vault.deposit(amt, actor);
    }
    function withdraw(uint256 shares) public {
        vault.redeem(bound(shares, 0, vault.maxRedeem(actor)), actor, actor);
    }
    function donate(uint256 amt) public {            // attacker-influenced share price
        amt = bound(amt, SEED, 1_000_000e18);
        asset.prank(actor); asset.transfer(address(vault), amt);
    }
    function warp(uint256 t) public { vault.warp(bound(t, block.timestamp, block.timestamp + 30 days)); }
}

function invariant_solvency() public view {
    // handler surface must cover the real entry points; every gap is an untested bug
    assertLe(vault.convertToAssets(vault.totalSupply()), vault.totalAssets() + 1);
}
```

Always include the attacker's own actions (`donate`, `warp`, `feeOnTransfer`)
as handlers. An invariant suite without an attacker-action handler proves
nothing about adversarial states.

### 19.3 Negative control

```bash
# 1. prove it on the current tree
forge test --mt test_exploit -vvv
# 2. apply the proposed fix to a scratch branch
# 3. prove the SAME test now fails
forge test --mt test_exploit -vvv   # expect revert, and expect the revert reason to be the fix
```

Report both outputs. This is the difference between a remediation and a wish.

### 19.4 State-delta trace (non-Solidity / non-runnable)

Number the transactions, and for each give the exact storage writes:

```
T1  attacker.call(Vault.withdraw{value:0}(0, A, A))
    Vault.totalAssets:      1_000_000e18 -> 1_000_000e18   (unchanged  <-- the bug)
    Strategy.paused:        false -> false
    Strategy.totalDebt:     500_000e18 -> 0
    attacker.asset.balance: 0 -> 0
T2  attacker.call(Vault.redeem(2_000e18, attacker, attacker))
    Vault.totalSupply:      20_000e18 -> 18_000e18
    attacker.asset.balance: 0 -> 200e18
Net attacker profit: 200e18 of asset, capital 0, atomic in one block
```

Cite `File:Function:line` for every state write. If a value cannot be traced to
a line, the finding is `proof: trace` at best.

## 20. Upgrades and storage layout

Run this whenever the diff touches an implementation, proxy, beacon, `init*`,
or upgrade authority. Most upgrade incidents are layout or authority, not logic.

### 20.1 Layout diff

```bash
forge build --build-info
forge inspect <Contract> storage-layout --pretty > new.txt   # on the patched tree
# compare against the base commit
git stash            # or: git worktree add ../base <base-sha>
(cd ../base && forge inspect <Contract> storage-layout --pretty > ../old.txt)
diff -u ../old.txt new.txt
```

For hardhat: `hardhat compile` then compare `artifacts/build-info/*.json`
storageLayout entries, or use `@openzeppelin/hardhat-upgrades` validation.

Read the diff for:

- **reordered / removed / renamed variables** — any of these silently reinterprets
  storage. Removing a variable *without* keeping the slot (or shrinking a `uint`
  and reusing the freed space) is Critical on the next upgrade.
- **type widening or narrowing** — `uint128` -> `uint256` shifts every
  subsequent variable by one slot.
- **inheritance order changes** — reordering base contracts reorders storage.
- **gap consumption** — the new implementation's `__gap` must be at least as
  large as the base's, and the total layout must be unchanged.
- **packed-slot changes** — reordering two `uint128`s in one slot is silent
  corruption, not a compile error.
- **mapping/array changes** — `[]` -> `[5]` changes the encoding of subsequent
  writes; `mapping` -> array breaks all lookups.
- **enum/struct changes** — enum width and struct member reordering.

### 20.2 Authorization migration

- Where do the admin/role lives? In the **proxy** storage, or in the
  implementation? An upgrade that changes *who* `onlyOwner` resolves to has
  changed the trust model, even if the code compiles.
- Is the new implementation's `_authorizeUpgrade` actually access-controlled,
  and does the new version of `owner()`/`admin()` still read the slot the proxy
  populated?
- Can the old admin still act? Can the new admin be a contract that no one
  controls, or `address(0)`?
- Does the upgrade path bypass, shrink, or skip the timelock? Is there a second,
  ungated upgrade route (`_setImplementation`, direct storage write, beacon
  swap)?
- Transparent proxy: can the admin accidentally hit an implementation function,
  and can an attacker force the proxy into "admin called" mode?

### 20.3 Upgrade simulation

Walk it explicitly and check each step:

```
old impl -> new impl -> existing proxy storage -> first privileged call -> first user action
```

At the "first privileged call" step, verify the *caller* of that call still
satisfies the new implementation's authorization. A very common real bug: the
new implementation renamed a modifier from `onlyAdmin` to `onlyRole(ADMIN)`
where `ADMIN`'s admin is now a different role, and the old admin silently loses
control — or a new role is granted to the deployer.

At the "first user action" step, verify the *old* stored values are still
interpreted the same way. Balances, allowances, debt, epochs, flags, addresses,
and packed fields are all candidates.

### 20.4 Implementation hygiene

- `constructor() { _disableInitializers(); }` on **every** upgradeable
  implementation (SCWE-092). This is the single most common upgradeable-contract
  finding, and it is Critical when the implementation holds authority.
  Verify it is present, not merely that `Initializable` is inherited.
- Constructor arguments that the proxy path will not receive — remember the
  constructor runs once, in the *implementation*, not the proxy.
- `selfdestruct` or `delegatecall` in an implementation breaks every future
  upgrade. Search explicitly.
- `immutable` in an implementation is a proxy footgun: it is set from the
  implementation's constructor and shared by all proxies pointing at it.
- Newly added `initializer`-like external functions that can be called
  post-upgrade.
- Interface-compatible but behaviour-changing: a new implementation may
  reinterpret a return value, change decimals, change the asset, or change
  which controller is authoritative. Interface checks prove nothing.
