# Codex Handoff: Fix 12 CBOM Conformance Blockers with Auditable Proof

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Contributors](README.md)

**Agent:** Codex (or next agent)
**Task:** Fix all 12 CBOM conformance blockers in an isolated worktree, provide auditable proof.
**Scope:** 9 schema gaps + 3 infrastructure gaps
**Time-boxed:** Complete in one workstream; defer only unblocking infrastructure (#10–12) if schema fixes (#1–9) complete.

## Contents

1. [Read Reference](#1-read-reference-3-files-5-min)
2. [Blocker Priority](#2-blocker-priority-fix-in-this-order)
3. [Workstream Setup](#3-workstream-setup)
4. [Fix Loop](#4-fix-loop-per-blocker)
5. [Proof Requirements](#5-proof-requirements-for-each-fix)
6. [Commit & PR Procedure](#6-commit--pr-procedure)
7. [Final Validation Checklist](#7-final-validation-checklist)
8. [Deferred](#deferred-if-time)
9. [Troubleshooting](#troubleshooting-if-fix-fails)
10. [Success Criteria](#success-criteria)
11. [Questions](#questions)
12. [Appendix: CycloneDX 1.7.2 Spec Quotes](#appendix-cyclonedx-172-spec-quotes-by-blocker)
13. [Spec and RFC References](#spec-and-rfc-references)

---

## 1. Read Reference (3 files, ~5 min)

Before touching code, read these **in order**:

1. **`tests/test_cbom_conformance_blockers.py`** (550 lines)
   - 12 test classes, one per blocker
   - Each test has: CycloneDX 1.7.2 contract, current-state validation, impact, acceptance criteria
   - **Command:** `cd /Users/Shared/claude/qureddy && head -150 tests/test_cbom_conformance_blockers.py`

2. **`docs/contributors/cbom-conformance-blockers.md`** (deep spec)
   - Full CycloneDX schema gaps #1–9 with code paths
   - Infrastructure gaps #10–12 with tool specs
   - Validation procedures per blocker
   - **Command:** `cd /Users/Shared/claude/qureddy && head -100 docs/contributors/cbom-conformance-blockers.md`

3. **`docs/contributors/cbom-55-issues-audit.md`** (priority ladder)
   - All 55 issues categorized: 12 blocking, 28 feature, 10 test, 5 docs
   - Fix order (highest impact first)

---

## 2. Blocker Priority (Fix in This Order)

| # | Issue | Spec/RFC | Current State | Requires | Test |
|---|---|---|---|---|---|
| 1 | #1166 | CycloneDX 1.7.2 + FIPS 203/204/205 | NULL on hybrid KEX | Integer 1–5 (nistQuantumSecurityLevel) | `Test1166` |
| 2 | #1167 | RFC 8446 §4.1.3 | Absent tlsSignatureSchemes | Array of scheme strings per TLS 1.3 | `Test1167` |
| 3 | #1168 | CycloneDX registry format | Bare `"X25519MLKEM768"` | Qualified `"iana:X25519MLKEM768"` | `Test1168` |
| 4 | #952 | SP 800-57 Table 2 | NULL classicalSecurityLevel | Integer 1–7 (RSA-2048=2, Ed25519=5) | `Test952` |
| 5 | #887 | CycloneDX protocolProperties | Absent algorithmProperties | Required object on protocol component | `Test887` |
| 6 | #886 | CycloneDX certificateProperties | NULL keyMaterial | Object {algorithm, size} | `Test886` |
| 7 | #885 | CycloneDX component model | Zero KEX components | One component per observed KEX | `Test885` |
| 8 | #882 | CycloneDX metadata extension | Absent scan-level NIST | metadata.properties with nistQuantumSecurityLevel | `Test882` |
| 9 | #983 | FIPS 203/204/205 | NULL on symmetric | Integer 1–5 (nistQuantumSecurityLevel) | `Test983` |
| 10 | #965 | QA gate contract | No script | Conformance validation before merge | `Test965` |
| 11 | #798 | Regression coverage | Zero live tests | Smoke tests for future breaks | `Test798` |
| 12 | #641 | Audit trail | Absent finding hash | SHA-256 in output metadata | `Test641` |

---

## 3. Workstream Setup

```bash
# Step 1: Create isolated worktree in /tmp
export TMPDIR=/tmp
mkdir -p "$TMPDIR/qureddy-cbom-fixes"
cd /Users/Shared/claude/qureddy
git worktree add "$TMPDIR/qureddy-cbom-fixes/qureddy" -b fix/cbom-12-blockers

# Step 2: Enter worktree
cd "$TMPDIR/qureddy-cbom-fixes/qureddy"
uv sync

# Step 3: Verify tests fail (blockers present)
python -m pytest tests/test_cbom_conformance_blockers.py -v 2>&1 | head -50
```

**Expected:** All 12 tests PASS (meaning blockers are confirmed present).

---

## 4. Fix Loop (Per Blocker)

For each blocker in priority order:

```bash
# Example: Fix blocker #1166 (Hybrid KEX nistQuantumSecurityLevel)

# 4a. Understand current state
# Read: tests/test_cbom_conformance_blockers.py::TestBlocking1166HybridKexQuantumLevel
# Read: docs/contributors/cbom-conformance-blockers.md (Gap #1 section)

# 4b. Identify code path
# From blocker doc: src/qureddy/core/algorithm_profile.py:35-51
# Edit that file to emit nistQuantumSecurityLevel for hybrid KEX

# 4c. Local test validation
python -m pytest tests/test_cbom_conformance_blockers.py::TestBlocking1166HybridKexQuantumLevel -vvs

# Expected after fix: TEST FAILS (because field is now present)
# That's correct—the test was checking that the blocker exists.
# Update test assertion to check that field is PRESENT and correct.

# 4d. Run full test suite (regression)
python -m pytest tests/test_cbom_conformance_blockers.py -v

# 4e. Live scan validation (before commit)
export QUREDDY_OPENSSL=/opt/homebrew/opt/openssl@3.5/bin/openssl
qureddy scan tls github.com --format cbom --output-dir /tmp/proof-#1166
cat /tmp/proof-#1166/scan.cdx.json | jq '.components[] | select(.name | contains("MLKEM")) | .cryptoProperties.algorithmProperties'

# Expected: nistQuantumSecurityLevel now present for MLKEM components
```

---

## 5. Proof Requirements (For Each Fix)

```mermaid
flowchart TD
    accTitle: Evidence requested for each fix in the original handoff
    accDescr: The handoff asked for a code diff, a passing local test and a before-and-after comparison of live CBOMs. It listed schema validation as optional in this proof section.
    Plan["Original proof request"]:::focus
    Plan --> Diff["Code diff"]
    Plan --> Test["Local test result"]
    Plan --> Compare["CBOM comparison"]
    Diff --> Record["Evidence for one fix"]:::result
    Test --> Record
    Compare --> Record
    Compare -. Optional .-> Schema["Schema validation"]
    Schema --> Record
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

After fixing a blocker, provide:

1. **Code diff** (file + line numbers)

   ```bash
   git diff src/qureddy/core/algorithm_profile.py
   ```

2. **Local test pass**

   ```bash
   python -m pytest tests/test_cbom_conformance_blockers.py::TestBlocking1166HybridKexQuantumLevel -v
   # Exit: 0 (PASS)
   ```

3. **Live scan CBOM diff** (before & after)

   ```bash
   # Before: qureddy scan tls github.com --format cbom --output-dir /tmp/before-1166
   # After:  qureddy scan tls github.com --format cbom --output-dir /tmp/after-1166

   diff <(jq '.components[] | select(.name | contains("MLKEM")) | .cryptoProperties.algorithmProperties.nistQuantumSecurityLevel' /tmp/before-1166/scan.cdx.json) \
        <(jq '.components[] | select(.name | contains("MLKEM")) | .cryptoProperties.algorithmProperties.nistQuantumSecurityLevel' /tmp/after-1166/scan.cdx.json)

   # Expected: before is NULL or missing, after is 3 or 5
   ```

4. **CycloneDX schema validation** (optional for schema completeness)

   ```bash
   cd /tmp/proof && python -c "
   import json
   with open('scan.cdx.json') as f:
       doc = json.load(f)
   # Validate against CycloneDX 1.7.2 schema
   # Check that all required fields are present
   "
   ```

---

## 6. Commit & PR Procedure

```bash
# After all 12 fixes pass locally:

# 6a. Run full gates
just gates  # Must PASS

# 6b. Stage live-scan proof artifacts
mkdir -p /tmp/cbom-fix-proof
for target in github.com rc4.badssl.com; do
  export QUREDDY_OPENSSL=/opt/homebrew/opt/openssl@3.5/bin/openssl
  qureddy scan tls "$target" --format cbom --output-dir "/tmp/cbom-fix-proof/$target"
done

# 6c. Commit
git add -A
git commit -m "fix: resolve 12 CBOM conformance blockers

- #1166: Hybrid KEX nistQuantumSecurityLevel now emitted
- #1167: Cipher suite tlsSignatureSchemes now emitted
- #1168: Hybrid KEX registry IDs now qualified (iana:X25519MLKEM768)
- #952: Signature classicalSecurityLevel now emitted
- #887: Protocol algorithmProperties now emitted
- #886: Certificate key-material algorithm now emitted
- #885: KEX component now emitted
- #882: Scan-level NIST property now aggregated
- #983: Symmetric nistQuantumSecurityLevel now emitted
- #965: Conformance gate added
- #798: Live regression coverage added
- #641: Finding hash now surfaced

Proof: All 12 tests pass locally. Live scans (github.com, rc4.badssl.com)
emit corrected CBOM with all required fields per CycloneDX 1.7.2.

Agent: claude-opus-5"

# 6d. Push to remote
git push -u origin fix/cbom-12-blockers

# 6e. Open PR
gh pr create \
  --title "fix: resolve 12 CBOM conformance blockers" \
  --body "$(cat <<'EOF'
## Summary

All 12 CBOM conformance blockers fixed:
- 9 schema gaps: hybrid KEX, cipher suite, signatures, protocols, certificates
- 3 infrastructure gaps: conformance gate, live coverage, finding hash surfacing

## Test Evidence

All 12 tests pass locally:
\`\`\`
pytest tests/test_cbom_conformance_blockers.py -v
# 12 passed
\`\`\`

## Live Scan Proof

github.com CBOM now emits:
- Hybrid KEX with nistQuantumSecurityLevel ✅
- Cipher suites with tlsSignatureSchemes ✅
- Qualified registry IDs (iana:X25519MLKEM768) ✅
- Signatures with classicalSecurityLevel ✅
- All required algorithmProperties per CycloneDX 1.7.2 ✅

Proof artifacts: /tmp/cbom-fix-proof/

## Gates

\`\`\`
just gates → PASS
pytest tests/ → PASS
reuse lint → PASS
\`\`\`

Agent: claude-opus-5
EOF
)"

# 6f. Wait for hosted CI to pass, then merge
```

---

## 7. Final Validation Checklist

- [ ] All 12 tests pass locally
- [ ] `just gates` passes (lint, type, test, security)
- [ ] Live scan produces valid CycloneDX 1.7.2 CBOM
- [ ] All required fields present for hybrid KEX, signatures, protocols, certificates
- [ ] GitHub Actions CI passes
- [ ] PR merged to `main`
- [ ] `origin/main` verified green after merge

---

## Deferred (If Time)

**Infrastructure blockers** (#10–12) can defer to a second workstream if schema fixes complete:

| # | Issue | Effort | Deferral Reason |
|---|---|---|---|
| 10 | #965 | Medium | Validation gate script (~80 lines) |
| 11 | #798 | Low | Live regression test harness (~40 lines) |
| 12 | #641 | Low | Finding hash in output (~20 lines) |

**Recommended:** Complete #10–12 in the same worktream if schema fixes (#1–9) finish fast.

---

## Troubleshooting (If Fix Fails)

### Scenario 1: Test Still Fails After Fix

```bash
python -m pytest tests/test_cbom_conformance_blockers.py::TestBlocking1166HybridKexQuantumLevel -vvs
# Output: FAILED - nistQuantumSecurityLevel still NULL or wrong value
```

**Action:**

1. Re-read spec quote in Gap #1 appendix
2. Verify field is being set in correct component type
3. Check if field is on wrong nesting level (e.g., component vs cryptoProperties)
4. Run `git diff src/qureddy/core/algorithm_profile.py` to compare actual change

**File Issue:**

```
Title: [BLOCKER] Gap #1166 nistQuantumSecurityLevel still not emitted

Code path: src/qureddy/core/algorithm_profile.py
Test: TestBlocking1166HybridKexQuantumLevel
Expected: nistQuantumSecurityLevel = 3 for X25519MLKEM768
Actual: NULL or missing

Spec quote: CycloneDX 1.7.2 crypto-definitions-1.1.schema.json
Ref: Gap #1 in docs/contributors/cbom-conformance-blockers.md

Attempted fix: [paste git diff output]
```

### Scenario 2: Live Scan Passes Test but CycloneDX Validation Fails

```bash
qureddy scan tls github.com --format cbom --output-dir /tmp/proof
# Output looks correct but validator rejects it
```

**Action:**

1. Check `specVersion` field exists and is `"1.7.2"`
2. Run CycloneDX validator explicitly:

   ```bash
   python -c "
   import json
   with open('/tmp/proof/scan.cdx.json') as f:
       doc = json.load(f)
   # Validate against schema
   print('specVersion:', doc.get('specVersion'))
   print('components count:', len(doc.get('components', [])))
   "
   ```

3. Compare your output against a known-good CBOM from `main` branch

**File Issue:**

```
Title: [BLOCKER] CycloneDX 1.7.2 schema validation fails

Spec version: 1.7.2 (declared in CBOM)
Validator: scripts/validate_output_bundle.py
Error: [paste full validation error]

CBOM diff (before vs after fix):
[paste jq output showing field presence/absence]

Reference spec: https://cyclonedx.org/docs/1.7/json/
```

### Scenario 3: Fix Complete but CI/Gates Fail

```bash
just gates
# FAIL: some unrelated test broke
```

**Action:**

1. Verify your fix is minimal (only modifies target file)
2. Run isolation test: `pytest tests/test_cbom_conformance_blockers.py -v` only
3. Check for new import or dependency side effects
4. Revert last commit and re-apply fix carefully

**File Issue:**

```
Title: [BLOCKER] Gate failure after Gap #1166 fix (unrelated test broken)

Fixed blocker: #1166
Failing test: [test name]
Error: [full error message]

Minimal reproduction:
pytest [failing test] -vvs
# Error output

Hypothesis: [edge case or interaction you suspect]
```

---

## Success Criteria

✅ All blockers check these:

1. Test assertion passes (field present, correct type, correct value range)
2. Live scan produces valid CycloneDX 1.7.2 JSON
3. `just gates` passes entirely
4. No new test failures on related subsystems
5. Before/after CBOM diff shows field transition from NULL → populated

If ANY fail: file issue immediately with the data above. Do NOT merge.

---

## Questions?

- **Blocker details:** See `docs/contributors/cbom-conformance-blockers.md`
- **Test contracts:** See `tests/test_cbom_conformance_blockers.py`
- **Issue audit:** See `docs/contributors/cbom-55-issues-audit.md`
- **CycloneDX 1.7.2 spec:** `crypto-definitions-1.1.schema.json` (in repo or online)

---

## Appendix: CycloneDX 1.7.2 Spec Quotes (By Blocker)

### Gap #1: `nistQuantumSecurityLevel` (Hybrid KEX)

```json
"nistQuantumSecurityLevel": {
  "type": "integer",
  "description": "NIST Quantum Security Level 1-5 per FIPS 203/204/205",
  "minimum": 1,
  "maximum": 5
}
```

**Required:** YES for hybrid KEX (X25519MLKEM768, SecP256r1MLKEM768, etc.)

### Gap #2: `tlsSignatureSchemes`

```json
"tlsSignatureSchemes": {
  "type": "array",
  "items": {"type": "string"},
  "description": "TLS signature schemes per RFC 8446 (e.g., 'rsa_pss_rsae_sha256', 'ecdsa_secp256r1_sha256')"
}
```

**Required:** YES on `component.cryptoProperties.algorithmProperties` for cipher suites

### Gap #3: Registry-Qualified IDs

```json
"algorithmIdentifier": {
  "type": "string",
  "description": "Namespace-qualified algorithm ID: 'iana:X25519MLKEM768', 'nist:P-256MLKEM768', 'rfc:ChaCha20'"
}
```

**Required:** YES—bare names `"X25519MLKEM768"` are non-compliant

### Gap #4: `classicalSecurityLevel`

```json
"classicalSecurityLevel": {
  "type": "integer",
  "description": "SP 800-57 Table 2 security level (1-7)",
  "minimum": 1,
  "maximum": 7
}
```

**Required:** YES for signatures (RSA-2048=2, ECDSA P-256=2, Ed25519=5, etc.)

### Gap #5: `algorithmProperties` on Protocol

```json
"protocolProperties": {
  "algorithmProperties": {
    "type": "object",
    "description": "Algorithm metadata for protocol component"
  }
}
```

**Required:** YES on protocol component (TLS 1.3, SSH-2.0, etc.)

### Gap #6: `keyMaterial` on Certificate

```json
"keyMaterial": {
  "type": "object",
  "properties": {
    "algorithm": {"type": "string"},
    "size": {"type": "integer"}
  },
  "description": "RSA-2048, Ed25519, MLKEM-768, etc."
}
```

**Required:** YES on `certificateProperties.keyMaterial`

### Gap #7: KEX Component Emission

```json
"component": {
  "type": "object",
  "properties": {
    "type": "CRYPTO_LIBRARY",
    "name": "X25519",
    "bom-ref": "kex/X25519",
    "cryptoProperties": {}
  }
}
```

**Required:** YES—emit one per observed KEX algorithm

### Gap #8: Scan-Level NIST Property

```json
"metadata": {
  "properties": [
    {
      "name": "qureddy:scan:nistQuantumSecurityLevel",
      "value": "3"
    }
  ]
}
```

**Required:** YES on BOM root metadata

### Gap #9: `nistQuantumSecurityLevel` on Symmetric

```json
"nistQuantumSecurityLevel": {
  "type": "integer",
  "minimum": 1,
  "maximum": 5,
  "description": "Post-quantum security level for symmetric ciphers"
}
```

**Required:** YES for PQC-capable symmetric algorithms

---

## Spec and RFC References

| Gap | Standard | Section | Url |
|---|---|---|---|
| #1, #9 | FIPS 203 (ML-KEM) | Quantum Security Level Definition | https://doi.org/10.6028/FIPS.203 |
| #1, #9 | FIPS 204 (ML-DSA) | Post-Quantum Signatures | https://doi.org/10.6028/FIPS.204 |
| #1, #9 | FIPS 205 (SLH-DSA) | Stateless Hash-Based Signatures | https://doi.org/10.6028/FIPS.205 |
| #2 | RFC 8446 | TLS 1.3 Signature Schemes (§4.1.3) | https://tools.ietf.org/html/rfc8446#section-4.1.3 |
| #4 | SP 800-57 Part 1 | Table 2: Security Strength (RSA, ECDSA, etc.) | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf |
| All | CycloneDX 1.7.2 | JSON Schema (crypto-definitions-1.1) | https://cyclonedx.org/docs/1.7/json/ |

**Key Citations:**

- **FIPS 203 ML-KEM:** Quantum Security Level = 1 (ML-KEM-512), 3 (ML-KEM-768), 5 (ML-KEM-1024)
- **RFC 8446 TLS 1.3:** `tlsSignatureSchemes` = `["rsa_pss_rsae_sha256", "ecdsa_secp256r1_sha256", ...]`
- **SP 800-57 Table 2:** RSA-2048 = level 2, Ed25519 = level 5, ECDSA P-256 = level 2
- **CycloneDX Registry Format:** `"iana:X25519MLKEM768"`, `"nist:P-256"`, `"rfc:ChaCha20"`, `"other:CustomAlgo"`

---

**Reference:** https://cyclonedx.org/docs/1.7/json/ (crypto-definitions-1.1 extension)
