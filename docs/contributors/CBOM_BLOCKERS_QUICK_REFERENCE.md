# CBOM Blockers Quick Reference Card
<!-- markdownlint-disable MD022 MD025 MD026 -->
<!-- SPDX-FileCopyrightText: 2026 BreachSAFE -->
<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Contributors](README.md)

## Contents

1. [One-Line Overview](#one-line-overview)
2. [Priority Table](#priority-table)
3. [Workstream Setup](#workstream-setup)
4. [Testing Checklist](#testing-checklist)
5. [Key Files](#key-files)
6. [Common Commands](#common-commands)
7. [Success Criteria](#success-criteria)

---

## One-Line Overview

**Historical work plan:** this card describes the original 12-blocker CBOM
conformance effort. The implementation is now on `main`; it is not a current
status page. For current behavior, use [CBOM conformance](cbom-conformance.md),
the live CycloneDX gate, and the GitHub milestone/issues. New output contracts
must preserve CycloneDX 1.7 `specVersion` while meeting the pinned 1.7.2
conformance assets.

---

## Priority Table

```mermaid
flowchart TD
    accTitle: Dependencies in the original CBOM priority table
    accDescr: The plan listed gaps 1 and 3 as prerequisites for gap 7. Gap 8 also depended on gap 1. The diagram shows this subset of the original work plan.
    Plan["Original dependency plan"]:::focus
    Plan --> Level["Gap 1 · Hybrid key exchange level"]
    Plan --> Registry["Gap 3 · Registry identifiers"]
    Level --> Component["Gap 7 · Key exchange component"]:::result
    Registry --> Component
    Level --> Summary["Gap 8 · Scan metadata"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

**Start with:** Blockers #3, #4, #1 (simple field additions). **Then:** #2, #5, #6 (medium complexity). **Finally:** #7–12 (complex, some depend on earlier work).

| Gap | Title | Est. LOC | Spec | File(s) | Depends |
|---|---|---|---|---|---|
| #1 | Hybrid KEX missing nistQuantumSecurityLevel | 5–10 | FIPS 203 | `core/algorithm_profile.py` | None |
| #2 | TLS ciphers missing tlsSignatureSchemes | 5–10 | RFC 8446 §4.1.3 | `output/cbom_cipher.py` | None |
| #3 | Algorithm IDs lack registry qualification | 3–5 | CycloneDX | `core/algorithm_profile.py` | None |
| #4 | Public keys missing classicalSecurityLevel | 5–10 | SP 800-57 | `core/signatures.py` | None |
| #5 | TLS handshake missing algorithmProperties | 5–15 | CycloneDX | `output/cbom_tls_handshake.py` | None |
| #6 | Certificates missing keyMaterial | 5–15 | CycloneDX | `output/cbom_public_key.py` | None |
| #7 | KEX component never emitted | 15–25 | CycloneDX | `output/cbom_components.py` | #1, #3 |
| #8 | Scan metadata lacks NIST quantum level | 5–10 | FIPS 203 | `output/cbom_metadata.py` | #1 |
| #9 | Cipher suites missing nistQuantumSecurityLevel | 5–10 | FIPS 203 | `core/ciphers.py` | None |
| #10 | Conformance gate not implemented | 80–120 | CycloneDX 1.7.2 | `scripts/validate_cbom_conformance.py` (NEW) | None |
| #11 | Regression tests incomplete | 40–60 | Live coverage | `tests/test_cbom_conformance_blockers.py` | #1–9 |
| #12 | Finding hash not surfaced in CBOM | 10–20 | SIEM dedup | `output/cbom_metadata.py` | None |

---

## Workstream Setup

```bash
# Clone to working directory
mkdir -p /tmp/qureddy-cbom-conformance
cd /tmp/qureddy-cbom-conformance

# Create isolated worktree
git -C /Users/Shared/claude/qureddy worktree add \
  /tmp/qureddy-cbom-conformance/qureddy \
  origin/main

cd qureddy
uv sync  # Install deps

# Verify setup
uv run pytest tests/test_cbom_conformance_blockers.py -v --tb=no | head -20
```

**Expected output:** 12 test classes, all currently FAIL (blockers present).

---

## Testing Checklist

### For Each Blocker

```bash
# 1. UNDERSTAND: Read spec requirement
# File: docs/contributors/CODEX_PROMPT_CBOM_BLOCKERS.md
# Read: Gap #N section with BEFORE/AFTER JSON

# 2. CODE: Make the change
# Edit: file(s) listed in Priority Table
# Pattern: Add field to component, cipher, or metadata object

# 3. TEST: Run specific test
pytest tests/test_cbom_conformance_blockers.py::TestBlocking<N> -xvs

# 4. VALIDATE: Run live scan + validation
export TMPDIR=/tmp/qureddy-cbom-conformance/scans
export QUREDDY_OPENSSL=/opt/homebrew/opt/openssl@3.5/bin/openssl
qureddy scan tls github.com --format cbom --output-dir "$TMPDIR/github"
uv run python scripts/validate_cbom_conformance.py \
  --run-dir "$TMPDIR/github" \
  --scanner tls \
  --target github.com

# 5. GATES: Run all gates
just gates

# 6. COMMIT: Save work
git add -A
git commit -m "Fix Gap #N: [title]

[Description of change]

Agent: $(gh auth status 2>/dev/null | grep 'Logged in' || echo 'claude-haiku')"
```

---

## Key Files

### Reference Documentation

| File | Purpose | Read first? |
|---|---|---|
| `docs/contributors/CODEX_PROMPT_CBOM_BLOCKERS.md` | 12 blocker specs with BEFORE/AFTER JSON + RFC quotes | ✅ YES |
| `docs/contributors/cbom-conformance-blockers.md` | Detailed spec reference for all 12 gaps | ✅ YES |
| `docs/contributors/AUDIT_CBOM_BLOCKER_WORK.md` | Expected code changes (file paths, LOC estimates) | ✅ YES |
| `docs/contributors/GITHUB_ISSUE_TEMPLATES_CBOM_BLOCKERS.md` | 3 failure templates (test fails, validation fails, gates fail) | 🟡 AS NEEDED |
| `docs/contributors/CBOM_BLOCKER_PROGRESS_TRACKING.md` | Live monitoring dashboard (this session) | 🟡 AS NEEDED |

### Source Code

| File | Blockers | Edit for |
|---|---|---|
| `src/qureddy/core/algorithm_profile.py` | #1, #3, #9 | Add fields: nistQuantumSecurityLevel, registry-qualified names |
| `src/qureddy/output/cbom_cipher.py` | #2 | Add field: tlsSignatureSchemes array |
| `src/qureddy/core/signatures.py` | #4 | Add field: classicalSecurityLevel |
| `src/qureddy/output/cbom_tls_handshake.py` | #5 | Add object: protocolProperties.algorithmProperties |
| `src/qureddy/output/cbom_public_key.py` | #6 | Add object: certificateProperties.keyMaterial |
| `src/qureddy/output/cbom_components.py` | #7 | Add component: KEX component emission (for hybrids) |
| `src/qureddy/output/cbom_metadata.py` | #8, #12 | Add fields: scan-level NIST property, finding hash |
| `src/qureddy/core/ciphers.py` | #9 | Add field: nistQuantumSecurityLevel |
| `scripts/validate_cbom_conformance.py` | #10 | NEW FILE: CycloneDX schema validation |
| `tests/test_cbom_conformance_blockers.py` | #11 | Extend: Live regression tests |

### Test Files

```
tests/test_cbom_conformance_blockers.py
├── TestBlocking1166HybridKexQuantumLevel
├── TestBlocking1167TLSSignatureSchemes
├── TestBlocking1168AlgorithmRegistryQualification
├── TestBlocking1169PublicKeyClassicalLevel
├── TestBlocking1170TLSHandshakeAlgorithmProperties
├── TestBlocking1171CertificateKeyMaterial
├── TestBlocking1172KexComponentEmission
├── TestBlocking1173ScanMetadataNistQuantumLevel
├── TestBlocking1174CipherSuitesQuantumLevel
├── TestBlocking1175ConformanceGateImplementation
├── TestBlocking1176RegressionTestsCoverage
├── TestBlocking1177FindingHashSurfacing
└── TestInventoryAllBlockersPresent
```

---

## Common Commands

```bash
# Run tests for one blocker
pytest tests/test_cbom_conformance_blockers.py::TestBlocking1166 -xvs

# Run all CBOM tests
pytest tests/test_cbom_conformance_blockers.py -v --tb=short

# Run all gates
just gates

# Run single gate (lint)
just lint

# Run single gate (typecheck)
just typecheck

# Run single gate (test)
just test

# Run live validation on a scan
uv run python scripts/validate_cbom_conformance.py \
  --run-dir /tmp/qureddy-cbom-conformance/scans/github \
  --scanner tls \
  --target github.com

# Check current blocker status (view test names)
pytest tests/test_cbom_conformance_blockers.py --collect-only -q

# Commit with agent attribution
git commit -m "Fix Gap #<N>: <title>

<description>

Agent: claude-haiku-4-5-20251001"

# View all edits in this worktree
git diff origin/main --stat

# Review exact changes for one file
git diff origin/main -- src/qureddy/core/algorithm_profile.py
```

---

## Success Criteria

### Per-Blocker Success

✅ **Code change written** – File edited, field added, or component emitted per spec
✅ **Unit test passes** – `pytest tests/test_cbom_conformance_blockers.py::TestBlocking<N>` returns PASS
✅ **Live validation passes** – `validate_cbom_conformance.py` returns 0 on actual scan
✅ **Gates pass** – `just gates` returns 0
✅ **Git clean** – Changes committed with agent attribution

### Session Success

✅ All 12 blockers completed with above criteria met
✅ CBOM can be validated against CycloneDX 1.7.2 schema
✅ Finding hash is surfaced and deterministic
✅ PR can be opened and merged

### Exit Criteria

**Blockers Complete:**

- [ ] #1 PASS
- [ ] #2 PASS
- [ ] #3 PASS
- [ ] #4 PASS
- [ ] #5 PASS
- [ ] #6 PASS
- [ ] #7 PASS
- [ ] #8 PASS
- [ ] #9 PASS
- [ ] #10 PASS
- [ ] #11 PASS
- [ ] #12 PASS

**All Blockers PASS:** Worktree ready for PR, monitoring loop reports COMPLETE.

---

## Example Fix Workflow (Gap #3: Registry Qualification)

```bash
# 1. UNDERSTAND
# Read: CODEX_PROMPT_CBOM_BLOCKERS.md Gap #3
# Pattern: "X25519MLKEM768" → "iana:X25519MLKEM768"

# 2. CODE
vim src/qureddy/core/algorithm_profile.py
# Change: add "iana:" prefix when emitting algorithm name

# 3. TEST
pytest tests/test_cbom_conformance_blockers.py::TestBlocking1168 -xvs
# Output: PASSED

# 4. VALIDATE
export TMPDIR=/tmp/qureddy-cbom-conformance/scans
qureddy scan tls github.com --format cbom --output-dir "$TMPDIR/github"
uv run python scripts/validate_cbom_conformance.py \
  --run-dir "$TMPDIR/github" --scanner tls --target github.com
# Output: Validation PASS

# 5. GATES
just gates
# Output: All 7 gates PASS

# 6. COMMIT
git add src/qureddy/core/algorithm_profile.py
git commit -m "Fix Gap #3: Algorithm IDs with registry qualification

Prefix algorithm IDs with 'iana:' per CycloneDX 1.7.2 registry-qualified
identifier requirement. Example: X25519MLKEM768 → iana:X25519MLKEM768.

Fixes: https://github.com/BreachSAFE/qureddy/issues/[issue-number]

Agent: claude-haiku-4-5-20251001"
```

Done! Move to blocker #4.
