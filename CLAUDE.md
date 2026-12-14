<!-- markdownlint-disable MD022 MD025 MD026 -->
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# QuReddy repository guidance for Claude Code and other coding agents.
<!-- markdownlint-enable MD022 MD025 MD026 -->

## Contents

1. [Instruction hierarchy](#instruction-hierarchy)
2. [Architecture](#architecture)
3. [Data model and CBOM grounding](#data-model-and-cbom-grounding)
4. [Deliberate QuReddy divergences](#deliberate-qureddy-divergences)
5. [Temporary workspace policy](#temporary-workspace-policy)
6. [Output conformance tools](#output-conformance-tools)
7. [Change procedure](#change-procedure)

## Instruction hierarchy

Read and apply these sources in order:

1. **Platform guidance from the parent checkout.** This is the BQP-wide contract for
   licensing, canonical repositories, Python/OpenSSL baselines, worktree and PR
   procedure, and cross-repository architecture. It is auto-loaded because Claude
   Code walks up from the working directory. Platform policy remains authoritative
   for cross-repo and safety rules; record any deliberate repo exception below.
2. **This file (QuReddy guidance).** These are rules specific to this repository.
   They refine, but do not silently weaken, the platform contract.
3. **`AGENTS.md` (QuReddy operating card).** This records the numbered ten-step
   development process and fast command path. Follow it in order and mark skipped
   steps `NOT RUN` with a reason.
4. **Task-scoped skills under `.claude/skills/` and the installed BreachSAFE skill
   library.** Use the narrowest applicable skill and follow its audit/implementation
   boundary. If a skill conflicts with platform or repository guidance, stop and
   resolve the conflict explicitly.

For code comments and docstrings, use the single repository contract in
[`docs/contributors/coding-rules.md` §10](docs/contributors/coding-rules.md#section-10--comments-and-docstrings).
Comments are part of the review surface: preserve the reason, invariant, boundary,
failure semantics, provenance, and test intent that a future agent or human needs.

## Architecture

The engine is a layered package under `src/qureddy/`. `import-linter` (contract `#360`,
run with `lint-imports`) enforces the dependency direction: a lower layer importing a
higher one fails the gate. Read the direction as "imports downward only".

```text
cli  ->  output  ->  scanners  ->  core        (import-linter layers)
                                     ^
                        collectors  -+          (adapter: imports core only)
```

| Layer (`qureddy.<pkg>`) | Holds | May import |
|---|---|---|
| `cli` | Typer app and subcommands: `main` (app assembly, exit-code wrapper), `scan`, `ssh`, plus `_options`, `_render`, `_errors`, `_help`, `_execute` | `output`, `scanners`, `collectors`, `core` |
| `output` | Result rendering: `console/` (tables, verdict, evidence), `json`, `jsonl`, and the `cbom*` CycloneDX emitters | `scanners`, `core` |
| `scanners` | Probing engines by protocol: `tls/`, `ssh/`, and shared `common/` (posture, rollup, findings) | `core` |
| `core` | Domain foundation: `models`, `contracts`, `policy`, `evaluation`, `targets`, `certificate`, `ciphers`, `signatures`, `pqc`, `registry`, `logging`. Imports nothing above it | none |

`collectors/` (`native.py`: `NativeSSHCollector`, `NativeTLSCollector`) is a target-acquisition
adapter that imports only `core.contracts`, `core.errors`, and `core.targets`, and is consumed
by `cli.ssh`. It sits outside the four-layer `import-linter` contract.

**CLI entry point.** `[project.scripts]` in `pyproject.toml` binds the console script
`qureddy = "qureddy.cli:main"`. It points at `main()` (in `cli/main.py`), not the Typer `app`
object, because the `main()` wrapper translates `click.UsageError` to exit code 4; binding
`:app` would let Click return exit 2 for usage errors and collide with the target-scan-failure
code. `python -m qureddy` reaches the same `main()` via `__main__.py`.

## Data model and CBOM grounding

QuReddy's data model is grounded in authoritative standards. Field duplication across
`Asset`, `Evidence`, and `Finding` is intentional contract isolation, not a smell.

### Authoritative references

Local copies in `docs/references/`:

| Document | Source | Covers |
|----------|--------|--------|
| `OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf` | OWASP | CBOM structure, primitives, evidence |
| `cyclonedx-cbom-format-guide.md` | qcecuring.com | `algorithmProperties`, `assetType` enum, examples |
| `fips-203-ml-kem.md` | brandefense.io | ML-KEM parameter sets, security categories 1/3/5 |
| `nist-sp-800-131a-r3.md` | NIST | Algorithm transition, 2030/2035 deadlines |
| `nist-pqc-standards.md` | qramm.org | FIPS 203/204/205 comparison, implementation guidance |

### CycloneDX primitive enum

The `CryptoPrimitive` enum in `core/crypto_catalog/models.py` exactly matches CycloneDX 1.7:

`ae`, `block-cipher`, `stream-cipher`, `hash`, `mac`, `signature`, `pke`, `key-agree`,
`kem`, `kdf`, `key-wrap`, `combiner`, `drbg`, `xof`, `other`, `unknown`

### NIST quantum security levels

Per FIPS 203, the `nistQuantumSecurityLevel` field maps to:

| Level | Parameter Set | Classical Equivalent |
|-------|---------------|---------------------|
| 1 | ML-KEM-512 | AES-128 |
| 3 | ML-KEM-768 | AES-192 (recommended default) |
| 5 | ML-KEM-1024 | AES-256 |

### Data flow

```text
Probe → Evidence (internal) → Finding (qureddy.scan.v1 contract) → CBOM (CycloneDX 1.7)
```

Each layer has a distinct contract. Evidence is internal and mutable. Finding is the
external JSON contract. CBOM uses CycloneDX field names (`nistQuantumSecurityLevel`
camelCase) via serialization aliases.

## Deliberate QuReddy divergences

- **License:** QuReddy is a PolyForm-Noncommercial-1.0.0 repository. Preserve
  third-party notices and run `reuse lint` on every change.
- **Canonical source:** only `github.com/breachsafe/qureddy` is authoritative. Do not
  use similarly named personal or legacy repositories for source, release, or issue
  decisions.
- **Distribution:** TestPyPI is the only Python package index in scope for the
  foreseeable future. Releases publish to TestPyPI only. Production PyPI is out of
  scope: do not probe it, publish to it, or treat a production PyPI 404 as a failure.
- **Runtime baseline:** Python commands, hooks, environments, and CI use Python 3.14+
  everywhere, and native
  OpenSSL validation uses the pinned 3.5.7 LTS contract.
- **SSH scope:** the SSH acquisition redesign and `ssh-audit` work remain parked in
  the 0.5.0 backlog unless a maintainer explicitly changes that scope.

## Temporary workspace policy

All QuReddy temporary worktrees, pressure-test outputs, build artifacts, and disposable
logs MUST use the RAM-backed workspace when it is mounted:

```bash
export TMPDIR=/Volumes/ramlogs/tmp/qureddy
mkdir -p "$TMPDIR"
chmod 700 "$TMPDIR"
```

Check free space before large runs. Keep the canonical checkout, Git history, credentials,
virtual environments, and irreplaceable artifacts on persistent storage. Do not replace,
symlink, or globally redirect macOS `/tmp`. If the RAM volume is absent or too small, use
system `/tmp` only as a documented exception and report it in the handoff.

## Output conformance tools

QuReddy emits six supported projections plus a completion manifest from one canonical `ScanResult`:

```text
ScanResult
├── scan.json       native machine contract
├── scan.jsonl      legacy finding-stream contract (no summary by default)
├── scan.cdx.json   CycloneDX 1.7 CBOM inventory (1.7.2 conformance assets)
├── scan.rich.txt   human-readable terminal report
├── scan.md         retrieval-friendly scan projection
├── cbom.md         retrieval-friendly CBOM projection
└── manifest.json   hashed completion marker for the bundle
```

`scripts/validate_output_bundle.py` is the cross-format validator. It checks
identity, status, summary fields, finding identity, JSON/JSONL validity, Rich
required sections, and the independent pinned CycloneDX schema plus semantic
checks. Invoke it against a bundle produced by `--output-dir`:

```bash
uv run --locked python scripts/validate_output_bundle.py \
  --run-dir <bundle-dir> --scanner <tls|ssh|ike> --target <original-target>
```

`scripts/smoke_cbom_live.sh` uses the real CLI and exercises live TLS, SSH, and
IKE targets. It writes the complete projection bundle from each scan and invokes the
validator above. Preserve artifacts while investigating a failure:

```bash
QUREDDY_KEEP_SMOKE_ARTIFACTS=1 scripts/smoke_cbom_live.sh
```

The required PR evidence path is: read issue/PR feedback → isolated worktree →
targeted regression test → output-bundle validation → `just gates` →
anti-pattern/conformance review → re-read and resolve every current comment →
hosted checks. Record every command's exit code. SARIF is not implemented by
QuReddy; it is a future fifth output contract and must remain explicitly `NOT
RUN`, not inferred from GitHub's unrelated Scorecard SARIF artifact.

Feedback loop: review existing comments before changing code, re-read comments
after local validation, and check them once more before merge. Each actionable
comment must be marked resolved by evidence, fixed with a regression test, or
explicitly recorded as deferred with an issue; silent comments are blockers.

## Change procedure

Use an isolated worktree, pressure-test in a temporary environment, run the relevant
quality/release/anti-pattern gates, open a focused PR, and merge only after hosted
checks and artifact identity checks pass. Never treat a green job that did not execute
as a passing gate.

**One PR at a time; never stack dependent PRs.** Target current `main`, keep one coherent
issue per PR, and rebase the next worktree only after merge plus `origin/main` verification.
Behind, conflicting, or red PRs are not merge-ready.

**Every PR runs the full applicable gates.** Include quality, security, conformance,
anti-pattern, size, docs, and live/image checks as relevant. Record real exit codes;
`N/10` reports progress, and unrun/skipped gates are `NOT RUN`, never `PASS`. A “full
gates” instruction covers issue/PR review, reproduction, fix, gates, PR, hosted checks,
merge, post-merge `main` verification, and related-issue recheck.

**Monitor during the work.** Re-check issues, PR comments/reviews, CI/merge state, HITL,
and other-agent findings after each major step, each long-running test/job, before PR,
before merge, and after merge. Classify new blockers immediately; “no new feedback” needs
a timestamped check.
