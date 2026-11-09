# Smart Contract Security Audit — Agent Skill

An evidence-gated [Agent Skill](./SKILL.md) for auditing smart contracts and
blockchain systems: EVM/Solidity and Sui/Move. Built for AI coding agents
(Claude and compatible runtimes) that need to produce **audit-grade,
false-positive-resistant security assessments** — not a list of
maybes.

**Current version: 6.0.0 (2026-11-09)** — reorganized for the **open SKILL.md
(Agent Skills) standard**: `SKILL.md` is now a lean 282-line entry point and the
deep material lives in `references/` (progressive disclosure, loaded on demand) —
verified to work across Claude Code, Codex CLI, Cursor, VS Code Copilot, Gemini
CLI and other compatible agents. Frontmatter: `name`/`description` (662 chars,
limit 1024), `metadata.version`. v5.2.0 added **§2.1 Guided scope**; v5.1.0 added
Operating rule 1 (live-network safety). v5.0.0 was rebuilt against the verified
2024–2026 incident record (OWASP Smart Contract Top 10:2026, 122 deduplicated
2025 smart-contract incidents ≈ $905M, plus KelpDAO ~$292M in Apr 2026).

## What the skill does

- **Four audit modes** — full repository (A), PR/diff (B), single module (C),
  adversarial verification of someone else's finding (D).
- **A coverage ledger** that forces a verdict on every in-scope function, so
  "we found nothing" becomes falsifiable coverage data.
- **Invariant ledger → multi-lens fan-out → hypothesis → executable PoC →
  false-positive gate → self-adversarial review → negative control** pipeline,
  with Foundry PoC recipes and a mandatory quantity assertion.
- **OWASP SC Top 10:2026 classification** on every finding (Business Logic
  #2, Reentrancy demoted to #8).
- **Domain playbooks** — ERC-4626 vaults, strategies/splitters/insurance,
  staking/rewards, AMMs/CL, Uniswap v4 hooks, lending, permits/Permit2,
  governance/timelock, multicall/4337, NFTs/ve-NFTs, **EIP-7702 delegated EOAs**,
  **cross-chain messaging with DVN/verifier-threshold configuration**,
  **multisig & signing supply-chain auditing**, bridges, escrow/factory/quest
  payouts, Move/Sui capability model.
- **Toolchain verification** — compiler known-bugs (incl. 2026 viaIR/Cancun
  entries), `viaIR`/`evm_version` conditions, EVM-target vs chain, lockfile
  dependency SHAs, vendored-library diffing, storage-layout diffing for
  upgrades.
- **§29 — 15 verified incident case studies** (Bybit, Cetus, Balancer V2,
  KelpDAO, GMX, Bunni, TrueBit, Solv, Makina, 1inch, Cork, Resolv, …) with the
  audit rule each one yields.

## Usage

Install the skill into your agent's skill directory (e.g. for Claude-style
skill loaders):

```bash
git clone https://github.com/Nimvex1/Smart-contract-security-audit-skill.git
cp -r Smart-contract-security-audit-skill ~/.claude/skills/smart-contract-security-audit
```

Then invoke it in the agent with the audit task, e.g.:

> "Audit this repo for Critical/High findings" → Mode A
> "Review this PR for security issues" → Mode B
> "Is this finding real?" → Mode D

The skill is self-contained — it needs no build step. It expects a checkout of
the target protocol (Foundry/Hardhat/Move project preferred) for PoC
replication; without one it degrades explicitly to trace-based reasoning and
says so in the report.

## Repository layout

| File | Purpose |
|---|---|
| `SKILL.md` | Entry point (282 lines) — frontmatter, how to read the skill, minimum viable pass, §1–§4 (prime directive, modes, guided scope, operating rules) |
| `references/01-audit-method.md` | Phases 0–10: recon → trust model → invariants → coverage ledger → lenses → PoC → gate → report |
| `references/02-tooling-and-poc.md` | Grep sweep, tool cheatsheet, PoC recipes, storage-layout diffs |
| `references/03-evm-playbooks.md` | EVM/Solidity subsystem playbooks (ERC-4626, v4 hooks, EIP-7702, cross-chain DVN, multisig supply chain, …) |
| `references/04-move-sui-and-escrow.md` | Move/Sui model + escrow/factory/quest payout audits |
| `references/05-dependency-and-supply-chain.md` | OZ/Vyper/compiler advisories, vendored deps, KMS/MPC/signing infra |
| `references/06-cross-checks.md` | Six cross-contract graphs, exploit economics, budget discipline |
| `references/07-appendices-cases-references.md` | Invariant catalog, severity calibration, final checklist, **15 verified 2024–2026 incident case studies**, sources |
| `README.md` | This file |

Total: ~2,600 lines, organized so an agent loads only the depth it needs.
Section numbers (§N) are global across the skill.

## What's new in 6.0.0 (from 5.2.0)

- **Open SKILL.md standard compliance**: `SKILL.md` trimmed to a lean entry
  point; deep content moved to `references/01–07` (progressive disclosure).
- **Frontmatter fixed**: `version` moved under `metadata`; description trimmed
  to 662 chars (limit 1024); plain ASCII-safe scalars.
- All internal cross-references (§N) verified programmatically across files;
  every referenced section exists in the skill.

## What's new in 5.0.0 (from 4.1.0)

- **§29 Incident case studies 2024–2026** — 15 verified post-mortems with the
  audit rule each yields (Bybit, Cetus, Balancer V2, KelpDAO, GMX, Bunni,
  TrueBit, Solv, Makina, 1inch, Cork, Resolv, Binance/EIP-7702, Step Finance,
  Wormhole/CrossCurve).
- **§21.14 Account abstraction & EIP-7702** — delegated-EOA threat model,
  >78% malicious-delegation data, EERA sweeper class, 7-point audit checklist.
- **§21.15 Cross-chain messaging** — DVN/verifier threshold audit; KelpDAO
  and CrossCurve post-mortems; 8-point receiver authentication checklist.
- **§21.16 Multisig & signing supply chain** — Bybit/WazirX/Radiant/Resolv;
  modules/guards/fallback-handler enumeration; blind-signing analysis.
- **§24.6 updated** — 2026 Solidity compiler advisories (transient-storage
  clearing helper collision, inheritance-order reversal, spill-slot collision,
  misordered `require` named params) with `viaIR`/`cancun` conditions.
- **§24.7 new** — signing infrastructure & dependency supply chain (npm
  provenance, KMS/MPC authorization classes, revocation drills).
- **§15.4** — OWASP SC Top 10:2026 with verified 2025 incident data and
  per-category real-world loss examples; honourable mentions (permit
  front-running, cross-chain MEV/Symbiosis, unbounded-loop DoS).
- **§17/§18** — grep sweeps for transient storage, `tstore/tload`, 7702 and
  cross-chain receiver surfaces, shift-bound patterns; Aderyn/Halmos/Medusa
  added to the tool cheatsheet.
- **§26** — compounding micro-loss analysis (Balancer V2); fuzz rounding at
  lowest legal TVL, not current TVL.
- **§28.2/§28.4** — new exploit primitives and delivery checklist items
  (signing surface, verifier configuration, rounding fuzz).
- **README** — rewritten; **version** bumped 4.1.0 → 5.0.0.

## Safety model

Read-only on live networks by default — `cast call/code/storage`, forks, and
simulations are fine. Broadcasting anything (`cast send`, `forge script
--broadcast`, any live write) requires explicit, per-transaction user approval
naming chain, target, calldata, and value. PoCs execute locally or on anvil
forks, never against live state. Operating rule 1 in `SKILL.md` outranks every
other instruction and is model-agnostic.

## Design principles (unchanged)

- Recall is cheap; precision is everything — generate broadly, kill ruthlessly.
- No finding without a call path, a violated invariant, and (for `Confirmed`)
  an executable PoC or mechanical proof.
- Absence of a finding is a claim that requires the coverage ledger.
- Report the funnel; state uncertainty; never inflate severity.

## Companion skills

- `legacy-solidity-audit-harness` — solc < 0.8 targets; get a runnable
  Foundry substrate first.
- `foundry-invariant-gap-audit` — a green invariant suite is a *map of what
  is not tested*; use it to seed handler-based fuzzing.

## Key sources

OWASP Smart Contract Top 10:2026 (<https://scs.owasp.org/sctop10/>) ·
OWASP Web3 Attack Vectors Top 15 · Trail of Bits (Balancer post-mortem,
Nov 2025) · BlockSec incident research · Halborn · DeFiHackLabs · Solidity
known-bugs list · OpenZeppelin advisories · FBI/CISA incident reporting.
Full list with URLs: see §30 of `SKILL.md`.
