> **Part of the `smart-contract-security-audit` skill (SKILL.md).**
> Dependency, compiler & supply-chain matrix — OpenZeppelin/vyper known issues, compiler known-bugs (2026 incl. viaIR/Cancun conditions), vendored-library diffing, signing infrastructure & KMS/MPC policy, npm provenance.
> Load this file when you reach that stage. Section numbers (§N) are global
> across this skill.

## 24. Dependency, compiler, and supply-chain matrix

OZ Contracts is inherited as **source**, so a vendored or modified copy is
*your* code and inherits *your* bugs. Audit usage with the same rigor as custom
code. The same now goes for the *toolchain* and the *signing supply chain* —
2025 proved an honest contract compiled by a buggy compiler, and an honest
multisig driven by a subverted UI, are both drainable.

**This table is a starting point, not current.** Before citing any row, confirm
against the live advisory list for the exact version in the lockfile:
<https://github.com/OpenZeppelin/openzeppelin-contracts/security/advisories>

| Advisory | Component | Affected | Patched | Mechanism |
|---|---|---|---|---|
| CVE-2022-35961 | `ECDSA` | `>=4.1.0 <4.7.3` | 4.7.3 | `recover(bytes)`/`tryRecover(bytes)` accept EIP-2098 compact sigs, so a signature can be replayed in a different form — only matters if reuse protection marks the *signature* used instead of the message/nonce. |
| CVE-2022-31170 | `ERC165Checker` | `>=4.0.0 <4.7.1` | 4.7.1 | `supportsInterface` can **revert** instead of returning `false` when a target returns a non-0/1 value; breaks callers that treat lack of support as non-fatal. |
| CVE-2022-31198 | `GovernorVotesQuorumFraction` | `>=4.3.0 <4.7.2` | 4.7.2 | Lowering the quorum can make **already-defeated** proposals executable. Timelock quorum changes. |
| CVE-2021-39167 / 39168 | `TimelockController` | `3.3.0–<3.4.2`, `4.0.0–<4.3.1` | 3.4.2 / 4.3.1 | An executor-role holder can reset the delay to 0 and escalate to full control of the timelock. |
| CVE-2024-27094 | `Base64` | `>=4.5.0 <4.9.6`, `5.0.0-rc.0–<5.0.2` | 4.9.6 / 5.0.2 | `encode` can read past the input buffer when its length is not a multiple of 3, leaking up to 4 bits of adjacent memory into the output. |
| CVE-2025-54070 | `Bytes.lastIndexOf` | `>=5.2.0 <5.4.0` | 5.4.0 | `lastIndexOf(bytes,byte,uint256)` reads uninitialized memory when `buffer.length == 0` and `pos != type(uint256).max`; can OOG or return an out-of-range index. |
| GHSA-93hq-5wgc-jc82 | `ERC721Consecutive` | `>=4.8.0 <4.8.3` | 4.8.3 | Incorrect `balanceOf` update for a batch of size 1. |
| SCWE-092 | `Initializable` | design, not version | — | Implementation missing `constructor { _disableInitializers(); }` is directly initializable/takeoverable. |

Also check the advisories this table does not list — it is not exhaustive, and
new ones are published regularly.

### 24.1 Version resolution

Read the *lockfile*, not the semver range: `package-lock.json` / `yarn.lock` /
`lib/openzeppelin-contracts` submodule SHA / `soldeer.lock`. A repo on
`^4.8.0` may have 4.9.6 installed. Then confirm the *vendored source* matches
upstream:

```bash
jq -r '.dependencies["@openzeppelin/contracts"]' package.json
git -C lib/openzeppelin-contracts rev-parse HEAD     # submodule
diff -r lib/openzeppelin-contracts/contracts/access/AccessControl.sol <upstream>/AccessControl.sol
```

### 24.2 Upgrade-version check

Per §20: `_disableInitializers()` present in every implementation constructor;
`initializer`/`onlyInitializing` on all init functions; no double-init path; no
frontrunnable init; layout append-only; gaps correct; no constructor reliance;
no `selfdestruct`/`delegatecall` in an implementation; `__gap` sized to absorb
the additions. A transparent-proxy admin must not be able to call implementation
functions.

### 24.3 Access-control check

`DEFAULT_ADMIN_ROLE` is the admin of every role unless `_setRoleAdmin` overrides
it. Confirm the holder is trusted after deployment (factories frequently leave
`msg.sender` as `DEFAULT_ADMIN_ROLE`, handing every creator an
`UPGRADER_ROLE` grant path). Confirm critical roles have explicit admins,
grant/revoke are themselves gated, no role can escalate to a more privileged
one, and renouncing admin is either impossible or deliberately managed. On OZ
v5 `AccessManager` / `AccessControlDefaultAdminRules`, re-derive the model — the
semantics differ from v4.

### 24.4 Inheritance audit ("my functions should follow my checks")

OZ functions carry explicit checks *and* implicit preconditions. Overrides
routinely preserve the function and drop the check.

```bash
rg -n 'function .* (public|external)' -A2 -g '*.sol' | rg -B2 'override'
# list every override of a non-virtual OZ function, then diff its body against upstream
```

For each override, diff against upstream and verify the override preserves the
checks, calls `super` where required, keeps modifiers (`onlyOwner`,
`nonReentrant`, `whenNotPaused`), and does not use hooks
(`_beforeTokenTransfer` / `_afterTokenTransfer` /
`_update` / `_checkRole`) in a way that reintroduces external calls or stale
accounting.

### 24.5 Modular delegatecall / Diamond storage

Plugins executing in one storage context collide on fixed slots. OZ's
namespaced-storage pattern uses ERC-7201
(`keccak256(abi.encode(uint256(keccak256("openzeppelin.storage.X")) - 1)) & ~bytes32(uint256(0xff))`),
which is collision-resistant; older versions used a single shared
`INITIALIZABLE_STORAGE` slot that does not survive multiple modules. Check that
every module uses a distinct namespace and that each upgradeable base has an
adequately sized gap.

### 24.6 Compiler and EVM-target advisories

The compiler is a dependency. Verify it with the same suspicion as OZ.

**Solidity.** Check the lockfile/pinned `solc` build against the official known-bugs
list: <https://docs.soliditylang.org/en/latest/bugs.html> (and
`docs/bugs_by_version.json` for per-version filtering). The maintainers' own
severity rule is the audit rule: *"It is highly suspicious if a contract was
compiled with a compiler that contains a known bug and the contract was created
at a time where a newer compiler version containing a fix was already released."*
Note that `viaIR` and the EVM version are *conditions* on many of these bugs —
the same source can be safe under one codegen path and vulnerable under the other,
so record both.

Recent entries worth checking by name (verify affected/fixed ranges on the
known-bugs list before citing — they move):

| uid / blog | Introduced → fixed | Severity | Conditions | Failure |
|---|---|---|---|---|
| Transient storage clearing helper collision ([blog, 18 Feb 2026](https://blog.soliditylang.org/2026/02/18/transient-storage-clearing-helper-collision-bug/)) | 0.8.28 → **0.8.34** | **high** | `viaIR`, `evmVersion >= cancun` | generated tstore-clearing helper collides — reentrancy-guard and transient-storage semantics silently break; exactly the guards your L3 lens relies on |
| Inheritance order reversal on storage-end warning ([blog, 8 Jun 2026](https://www.soliditylang.org/blog/)) | see known-bugs list | see list (miscompilation possible) | warning-3495 path, inheritance-heavy layouts | C3-linearized base-contract list reversed mid-compile — miscompilation or ICE |
| Spill slot collision across mutual recursion ([blog, Jul 2026](https://www.soliditylang.org/blog/)) | see known-bugs list | see list | `viaIR` | two live variables in mutually recursive functions share a stack slot — cross-function memory corruption at the codegen level |
| Misordered named parameters in `require` with custom errors ([blog, 10 Sep 2026](https://blog.soliditylang.org/2026/09/10/misordered-named-parameters-in-require-with-custom-errors-bug/)) | 0.8.26 → **0.8.37** | very low | `viaIR` | error arguments ABI-encoded in call-site order, not declaration order — breaks error decoding, not funds |
| MemoryByteArrayElementDeleteClearsWholeWord (SOL-2026-5) | see known-bugs list | see list | — | `delete` on memory bytes-array element clears the whole containing word |

Solidity itself is now versioned `argotorg/solidity` on GitHub (repo move), and
releases run through 0.8.37 — when you fetch the known-bugs list, fetch it from
the docs URL above, not from memory of an older checkout.

**Vyper.** Correct Vyper source with a buggy compiler is still a drainable
contract, and this class has a confirmed seven-figure track record:

| Advisory | Versions | Failure | Consequence |
|---|---|---|---|
| CVE-2023-39363 (GHSA-5824-cm3x-3c38) | 0.2.15, 0.2.16, 0.3.0 — fixed in **0.3.1** | `@nonreentrant` named locks allocated **per function, not per key**, so two functions sharing a key never exclude each other | Curve pools, 30 Jul 2023, ~$73M. The decorator did nothing; ~460 deployed contracts were affected |
| CVE-2023-32675 (GHSA-vxmm-cwh2-q762) | **< 0.3.8** — fixed in 0.3.8 | global `calldatasize` check removed; funds can be sent to a nonpayable default function | default-function payable bypass |

Check `pragma`/`vyper` version in each `.vy`, then confirm against
<https://github.com/vyperlang/vyper/security/advisories> — later Vyper compiler
CVEs exist and this table does not list them.

**EVM target vs. chain.** solc >= 0.8.20 defaults the EVM target to Shanghai,
emitting `PUSH0`. Deploy that on a chain without `PUSH0` and the deployment
fails or the contract is dead on arrival — a liveness finding, not a nit.
Confirm `evm_version` in `foundry.toml`/`hardhat.config` matches the *actual*
deployment chain, and that the explorer's verified source recompiles to the
deployed bytecode under the stated optimizer/`viaIR`/EVM settings. If it does
not, you are auditing a file the chain is not running.

### 24.7 Signing infrastructure and dependency supply chain

Not strictly a version matrix — but dependency-adjacent, and it produced the
two largest Web3 losses of 2024–2026, so it is audited with the same rigor.

**Supply chain of the code you review:**

- Lockfile integrity: `package-lock.json`/`yarn.lock`/`soldeer.lock` pinned to
  SHAs, not ranges; diff the vendored `lib/` against upstream (§24.4); check
  npm provenance/signatures where published (`npm audit signatures` /
  attestations).
- The Sep-2025 `chalk` incident (18 compromised packages, >2B weekly
  downloads, `fetch`/`window.ethereum` hooks stealing wallet transactions) and
  the Dec-2023 Ledger Connect Kit incident are the template: one phished
  maintainer → drainer code in everyone's dApp. If the repo ships a frontend
  that signs, review the signing bundle path with the same suspicion as the
  contracts.
- CI: does the deploy pipeline build from the reviewed commit with pinned
  toolchains, or does anything fetch unpinned `latest` artifacts at deploy time?

**Signing infrastructure of the system you review:**

- Inventory every signer that can move value or grant authority: multisigs,
  MPC wallets, KMS keys, HSM policies, session keys, relayers, keepers.
  For each: what exactly can it sign, under what policy, with what anomaly
  detection, and how fast can it be revoked?
- Blind-signing analysis: map every high-value signing path to what the human
  signer *actually sees* vs what bytes result (§21.16). Hardware wallets do not
  parse Safe calldata — that is the Bybit failure shape.
- Authorization-tuple signing (EIP-7702): can this KMS/MPC be induced to sign a
  delegation tuple? If yes, is there an "authorization tuples never" policy
  enforced *by the signer*, not by convention? (Oct 2026 reported exchange
  incident, §21.16.)
- Revocation drills: has the team actually executed an emergency key rotation /
  Safe module disable / delegation revocation under time pressure? A revocation
  path that has never been run is a hypothesis, not a control.

**Verdict rule:** any of the above that you cannot verify gets marked
`unverified` in the trust model (§6), and it caps the audit's confidence
statement. Name it in the report's limitations section (§16.2) — "signer
infra unverified" is a real limitation, not a footnote.
