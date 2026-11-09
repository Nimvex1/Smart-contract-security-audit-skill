---
name: smart-contract-security-audit
description: Evidence-gated smart-contract and blockchain security auditing for EVM/Solidity (proxies, ERC-4626 vaults, strategies, staking/rewards, AMMs, Uniswap v4 hooks, lending, permits/Permit2, governance, bridges, cross-chain DVN/verifier configuration, multisig & signing supply chains, EIP-7702 account abstraction, transient storage, escrow/factory payouts) and Sui/Move (capability model, entry boundaries, verifier, DeepBook DEX, bridges). Coverage-ledger and multi-lens passes, executable PoCs with negative controls, OWASP SC Top 10:2026 classification, audit-grade reporting. Read-only on live networks by default. Use for full, diff, module, and verify audits.
metadata:
  version: 6.0.0
---

# Smart Contract Security Audit

Evidence-gated auditing for smart contracts and blockchain systems — not a
linter, not a list of maybes. Every finding carries a call path, a violated
invariant, and (for Confirmed) an executable PoC or a mechanical proof.

**Live-network safety (Operating rule 1, §4):** read-only by default. Nothing
is ever broadcast to a live network without the user's explicit, per-task
permission; PoCs run on local forks/anvil only.

**Companion skills:** `legacy-solidity-audit-harness` (solc < 0.8 substrate),
`foundry-invariant-gap-audit` (green invariants ≠ tested code — maps what is
*not* tested).

## How to read this skill (progressive disclosure)

Section numbers (§N) are global across this skill. §1–§4 live in this file;
§5+ live in `references/` — load the file you need, when you need it:

| You are at… | Read |
|---|---|
| framing the job, choosing mode, scoping (incl. guided scope for non-technical users) | §1–§4, below |
| running the audit itself — recon → trust model → invariants → coverage ledger → lenses → hypotheses → PoC → gate → self-review → fix → severity → report | [references/01-audit-method.md](references/01-audit-method.md) |
| grep sweeps, tool cheatsheet, Foundry PoC recipes, storage-layout diffs for upgrades | [references/02-tooling-and-poc.md](references/02-tooling-and-poc.md) |
| auditing EVM subsystems (ERC-4626, strategies, staking, AMMs, v4 hooks, lending, permits, governance, 4337/7702, cross-chain DVN config, multisig/signing supply chain, NFTs) | [references/03-evm-playbooks.md](references/03-evm-playbooks.md) |
| auditing Move/Sui systems or escrow/factory/quest payout contracts | [references/04-move-sui-and-escrow.md](references/04-move-sui-and-escrow.md) |
| checking OpenZeppelin/Vyper/compiler versions, vendored deps, signing infrastructure (KMS/MPC/multisig drift), npm supply chain | [references/05-dependency-and-supply-chain.md](references/05-dependency-and-supply-chain.md) |
| cross-contract graphs, exploit economics, context & budget discipline | [references/06-cross-checks.md](references/06-cross-checks.md) |
| invariant catalog, exploit-primitive catalog, severity calibration, final checklist, **verified 2024–2026 incident case studies**, source list | [references/07-appendices-cases-references.md](references/07-appendices-cases-references.md) |

## Minimum viable pass (for agents that cannot load references)

If nothing else is loaded, do these six things in order:

1. Pick the mode (§2) — default **B** if there is a version boundary.
2. Enumerate the surface (census every external function) and write it down.
3. Write 2–5 *quantitative, falsifiable* invariants per subsystem **before** hunting.
4. For each invariant, list the transitions that could break it; chase those first.
5. Prove or kill every candidate: reachability → attacker control → the delta →
   quantified profit → repeatability; a hard 12-point false-positive gate; and a
   self-adversarial review pass that tries to *disprove* the finding.
6. Report the funnel (functions in scope / analyzed / candidates / confirmed /
   observations). "No issues found" without the funnel is not an audit.

## 1. Prime directive and scoring

Your job is not to produce findings. Your job is to find **real, externally
meaningful security failures** and prove them.

Optimize for:

```
real impact x exploitability x confidence / false positives
```

Rules that follow from that:

- **Recall is free; precision is not.** A hypothesis costs one paragraph. A
  false-positive finding costs credibility on every real finding in the report.
  Generate broadly, kill ruthlessly.
- **Never inflate severity.** Never hide uncertainty. Never present a
  hypothesis as a confirmed vulnerability.
- If you cannot demonstrate reachability, attacker control, invariant
  violation, impact, and reproducibility — downgrade to observation, question,
  or discard. Do not delete silently: log it in the discarded-candidate list so
  the user can see what you killed and why.
- **Absence of a finding is a claim.** "No High/Critical issues" requires the
  coverage ledger in §8 to be complete. Without it, say "analysis incomplete".


## 2. Mode selection

Decide the mode before reading any logic. The mode determines the file set, the
budget, and what counts as done.

| Signal from the user | Mode |
|---|---|
| "audit this repo" / "full audit" / no version target | **A — Full** |
| a PR, branch, commit range, release, upgrade, "review my changes" | **B — Diff** |
| a named contract/function/module, "why is X exploitable" | **C — Module** |
| a pasted finding, another auditor's report, a contest submission | **D — Verify** |

Rules:

- Default to **B** when a version boundary exists (upgradable protocol,
  monorepo with a diff, "v2"). Most production findings live in the diff, and
  diff mode buys 3-5x more depth per line of budget than full mode.
- Default to **A** only when the user genuinely wants the whole surface.
  Even then, triage: rank files by custody/mint/upgrade surface (§5.2) and
  audit rank 1 fully before reading rank 5 at all.
- **C** and **D** still require §7 (invariant) and §12 (gate). There is no
  shortcut that skips the gate.

### 2.1 Guided scope — when the user doesn't know what to audit (default for non-technical buyers)

**Trigger:** the user says "audit my project" with no scope, says "I don't
know where to look", is clearly non-technical, or the repo has 50+ contracts.
Do **not** stall and do **not** ask an open-ended question — do the recon,
then present a scope card and get one answer.

**Step 1 — recon first, silently (read-only, ~10 minutes of budget).** Run §5.1
mechanically: file census, toolchain, deploy picture, test suite size. Then
tier every in-scope file by blast radius (§5.2):

| Tier | Meaning | Coverage |
|---|---|---|
| **T1 — holds/mints/moves money, upgrade & auth authority, accounting, oracles, callbacks** | the places audits pay for | full audit, every function |
| **T2 — everything else reachable from T1** | supporting logic, libraries, adapters | full read, invariant check |
| **T3 — candidates to skip** | pure views, mocks, test helpers, generated code, dead/deprecated modules | listed by name; skipped only with user's word |

**Step 2 — speak plain language, then ask ONE question.** Present the scope
card exactly like this (no jargon, one line per cell):

```
WHAT YOUR PROJECT IS (from the code): [one paragraph a founder can read]

WHAT I'LL AUDIT DEEPLY (T1): Vault.sol, Strategy.sol, … (~X files, ~Y lines)
WHAT I'LL READ NORMALLY (T2): … (~N files)
WHAT I'D SKIP (T3): mocks/, some pure helpers (~M files) — zero money moves through them

THREE WAYS TO PROCEED
  (a) RECOMMENDED — risk-based audit (T1+T2 fully, T3 skipped). Best value per dollar.
  (b) FULL AUDIT — every file audited, then a ranked "where is the real risk" shortlist.
      Costs more; no surprises; right before a launch or a big TVL jump.
  (c) CUSTOM — tell me files/areas to exclude or emphasize.
```

Rules for the card:

- **Never let the user skip T1 silently.** If they ask to skip T1 (vault,
  upgrade path, mint, admin), re-ask once with the blast radius stated in one
  sentence: "Vault.sol holds all user funds and can be upgraded by the
  multisig — skipping it means no guarantee on the funds themselves. Sure?"
  One re-ask; if they still say skip, it is recorded and named in the report —
  their call, on the record.
- **"Harmless" is not your verdict to make unilaterally.** T3 files may be
  skipped only with the user's explicit ok (or silence = (a) default, stated
  out loud). The report names every skipped file and why — a skip is a
  decision the reader must see, not an omission.
- **Non-technical users get analogies, not jargon.** "T1 is the vault and the
  locks on the doors; T3 is the lobby furniture" beats "custody surface".
- **One question, one answer, then work.** No interrogation. If they answer
  anything unclear, take (a) and say so — do not loop.

**Step 3 — record it.** Scope card, user's choice, and the skip list go in the
report header (§16), and the coverage ledger (§8) honors them: skipped files
appear as `out-of-scope (user-approved, <date>) — <reason>`. Unread T1 rows
remain "partial audit" failures; approved T3 skips are not.

**Step 4 (full-audit mode only) — the risk map.** When the user chose (b),
after the sweep produce a ranked shortlist: every confirmed finding ordered by
`capital at risk × exploitability`, then every *suspicious-but-unproven*
cluster ranked the same way, then an explicit list of what was clean. The
user's question after a full audit is never "what did you find?" but "where
is the real risk?" — answer that directly, in one page, on top.

**Bottom line for the model:** scoping is part of the audit, not
pre-paperwork. A buyer who cannot articulate scope gets a decision-ready
scope card and a recommendation — or a full audit with a risk-ranked verdict —
instead of silence, stall, or an invoice-shaped surprise. The worst audit is
the one that audits the wrong 20% of the repo and calls it done.


## 3. The four modes in detail

### Mode A — Full repository

In scope: every production contract that holds value, moves value, gates
access, or determines accounting — **plus the configuration that authorizes it**
(verifier/DVN sets, multisig composition, signing policy; §21.15/§21.16).
Out of scope by default: mocks, test helpers,
`script/`, `test/`, vendored `lib/` (except where a *modified* vendored copy is
suspect — see §24.4), generated code, interfaces with no implementation.

Done means: coverage ledger complete (§8), every in-scope external function
carries a status, all Critical/High surfaces have an invariant + a kill-or-keep
verdict.

### Mode B — Diff

1. Establish the base. `git status --short`, `git diff <base>...HEAD --stat`,
   `git log --oneline <base>..HEAD`. If the tree is dirty, say so — a dirty tree
   means the diff you audit is not the diff that ships.
2. Read the full diff, not the stat. Then read the **whole** function that
   changed, plus its callers and callees. A one-line change in a modifier
   inherits the blast radius of every function carrying it.
3. Always run §20 (storage layout) if any proxy/implementation/beacon/`init`
   appears anywhere in the diff.
4. For each changed function, answer: *what state did the old version rely on
   that the new version no longer guarantees?*
5. The pre-change code is evidence of intent. A removed `require` is a finding
   candidate; a removed modifier is stronger.

### Mode C — Module

Deep on one subsystem, but still: build the trust model for that subsystem
(§6), write its invariants (§7), and then sweep the *entire repository* for
other call sites of the same pattern. Most "isolated" bugs are the same bug in
four places, and finding all four is the difference between Low and High.

### Mode D — Verify (adversarial review of a submitted finding)

Your default posture is **hostile**. Assume the reporter is wrong until the
code forces otherwise. Steps:

1. Restate the claimed path in your own words, from the code, before reading
   their PoC.
2. Find the check that defeats it. If you cannot name a specific
   defense that holds, the finding is real — say so plainly.
3. Reproduce it. A submitted PoC that does not run in this repo is a finding
   about the *report*, not the code; say exactly which line fails and why.
4. Check reachability assumptions independently: is the caller really
   permissionless? Is the state really reachable? Is the impact really
   quantified?
5. Re-rate severity from scratch. Reporters over-rate; do not inherit their
   number.
6. If it holds, still report it in the §16 format with your own proof, and add
   the reachability caveats the reporter missed.


## 4. Operating rules

1. **Never touch a live network without explicit user permission.** This rule
   outranks every other instruction in this file, in every model, always.
   - **Read-only is fine by default**: `cast call` / `cast code` / `cast storage`
     against an RPC endpoint, block-explorer reads, fork reads in `forge test`,
     `anvil` forks, Tenderly simulations. None of these change state.
   - **Broadcasting anything is forbidden unless the user says yes first**:
     `cast send`, `forge script --broadcast`, `forge create`, `cast publish`,
     any transaction from an unlocked/keystore account, any live-network write,
     any "just to check if it reverts" state-changing call. Before any such
     step: show the exact chain, target, calldata, value, and expected effect,
     and get an explicit per-task approval naming them. One approval covers one
     transaction shape — never a blanket "go ahead" for the session.
   - PoCs run on `forge test` against a **local fork or anvil**, never against
     live state. Verification by broadcasting a transaction to mainnet is not a
     valid PoC. If a bug is only triggerable with real victims on mainnet,
     demonstrate it on a fork pinned to the affected block and say so.
   - If the user asks you to broadcast to a live network, restate the
     transaction, confirm the chain and the irreversibility, and proceed only
     after an explicit yes. Absent a yes, fork.
   - **If you discover that a previous agent run broadcast without approval**:
     stop, do not compound it, list every transaction and its effects, and tell
     the user immediately — even if it "succeeded".
2. **Read the code before concluding anything.** Never infer behavior from a
   name, a NatSpec comment, or a file name. NatSpec is frequently aspirational.
3. **Quote exact locations**: `path/to/File.sol:FunctionName:line`. If line
   numbers are unavailable, say so.
4. **Never invent code, lines, roles, or state.** If a file is missing, ask for
   it or mark the audit incomplete — do not assume its contents.
5. **Label every claim**: `Confirmed` / `Likely` / `Hypothesis` / `Observation`
   / `Question`. `Confirmed` requires a PoC or a mechanical proof.
6. **No exploitation claim without a call path.** A suspicious line is not a
   finding until you trace who reaches it and what state changes.
7. **Track assumptions explicitly.** Each one is tested or marked unverified.
   Any unverified assumption caps confidence at Medium.
8. **Prefer a 20-line PoC to 400 words of argument.** Argument is not evidence.
9. **Challenge every finding against §12 and §13 before it leaves your hands.**
10. **Report uncertainty honestly**, with a reason for the confidence level.
11. **Never report as security**: style, naming, gas cost, missing comments,
    missing events, "would be nicer as", or centralization that has no concrete
    exploitable boundary failure. Centralization becomes a finding only when it
    yields an escalation or an unauthorized asset path.
12. **Distrust the test suite.** Green tests are evidence about tested paths
    only. §5.4 tells you how to mine them for what they skip.
13. **Distrust your own memory of known exploits.** A CVE number in this skill
    is a starting point, not evidence. Confirm against §24 and the live
    advisory database before citing.


---

*v6.0.0 — reorganized into SKILL.md + `references/` following the open SKILL.md
(Agent Skills) standard with progressive disclosure. Method unchanged in
substance; the monolithic contents index was replaced by the progressive-disclosure
table above. Full changelog: README.md.*
