# GitHub Issue Templates for CBOM Blocker Failures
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

1. [Overview](#overview)
2. [Template 1: Test Fails](#template-1-test-fails)
3. [Template 2: Validation Fails](#template-2-validation-fails)
4. [Template 3: Gates Fail](#template-3-gates-fail)
5. [Filing Instructions](#filing-instructions)

## Overview

Three failure templates capture the most common blockers encountered during CBOM conformance blocker fixes. Use these when the agent's work does not pass validation.

**Repository:** `github.com/BreachSAFE/qureddy`
**Label:** `cbom-conformance-blocker`
**Milestone:** `QuReddy CycloneDX 1.7.2 Conformance`

```mermaid
flowchart TD
    accTitle: Failure types in the original CBOM issue templates
    accDescr: The template set separated assertion failures, schema validation errors and quality gate failures. Each template asked for the blocker, the error and the next action.
    Set["Original issue templates"]:::focus
    Set -->|Test assertion| Test["Template 1 · Test failure"]
    Set -->|Schema error| Schema["Template 2 · Validation failure"]
    Set -->|Quality gate| Gate["Template 3 · Gate failure"]
    Test --> Details["Blocker, error and next action"]:::result
    Schema --> Details
    Gate --> Details
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## Template 1: Test Fails

**When to file:** `pytest tests/test_cbom_conformance_blockers.py::TestBlocking<N> -xvs` returns FAILED

**Command to trigger filing:**

```bash
cd /tmp/qureddy-cbom-conformance && \
python -m pytest tests/test_cbom_conformance_blockers.py -x --tb=short 2>&1 | \
grep -A 5 "FAILED\|AssertionError"
```

**Issue template:**

```markdown
---
name: CBOM Blocker Fix - Test Fails
about: pytest assertion failed on blocker fix
labels: cbom-conformance-blocker, type/test-failure
milestone: QuReddy CycloneDX 1.7.2 Conformance
---

## Blocker
Gap #[N] - [title from cbom-conformance-blockers.md]

## Test That Failed
- File: `tests/test_cbom_conformance_blockers.py`
- Class: `TestBlocking[N][Title]`
- Command: `pytest tests/test_cbom_conformance_blockers.py::TestBlocking[N] -xvs`

## Failure Output
[PASTE FULL pytest OUTPUT HERE]

## Expected Behavior
Test should PASS after code change implementing the blocker fix.

## Spec Requirement
[Copy spec requirement from CODEX_PROMPT_CBOM_BLOCKERS.md Gap #[N]]

## Troubleshooting Steps
1. [ ] Review spec requirement line by line
2. [ ] Check that code matches the before/after JSON in `cbom-conformance-blockers.md`
3. [ ] Verify the field name, type, and nesting level
4. [ ] Re-run test to confirm fix

## Code Changes Attempted
[Paste file path and what was changed]

## Next Action
Reapply fix or escalate to design review if spec interpretation unclear.
```

**Filing command:**

```bash
gh issue create \
  --title "[CBOM-BLOCKER] Gap #N [title] - Test Fails" \
  --body "$(cat <<'EOF'
[PASTE FROM TEMPLATE ABOVE WITH SPECIFICS]
EOF
)" \
  --label cbom-conformance-blocker,type/test-failure \
  --repo BreachSAFE/qureddy
```

---

## Template 2: Validation Fails

**When to file:** Live CycloneDX validation fails after code is written

**Command to trigger filing:**

```bash
cd /tmp/qureddy-cbom-conformance && \
uv run python scripts/validate_cbom_conformance.py \
  --run-dir /tmp/qureddy-cbom-conformance/scan-output \
  --scanner tls --target github.com 2>&1 | \
grep -A 10 "FAIL\|ValidationError\|schema"
```

**Issue template:**

````markdown
---
name: CBOM Blocker Fix - Validation Fails
about: CycloneDX schema validation failed on blocker fix
labels: cbom-conformance-blocker, type/validation-failure
milestone: QuReddy CycloneDX 1.7.2 Conformance
---

## Blocker
Gap #[N] - [title from cbom-conformance-blockers.md]

## Validation That Failed
- Script: `scripts/validate_cbom_conformance.py`
- Target: `[original target scanned]`
- Format: `--format cbom` output

## Failure Output
[PASTE FULL VALIDATION OUTPUT HERE]

## Expected Behavior
CycloneDX 1.7.2 schema validation should PASS with no errors.

## Spec/Schema Reference
[Copy schema requirement from CODEX_PROMPT_CBOM_BLOCKERS.md Appendix §7 for Gap #[N]]

## Troubleshooting Steps
1. [ ] Check JSON format matches schema (braces, commas, quotes)
2. [ ] Verify field is at correct nesting level
3. [ ] Confirm field type (string, number, array, object)
4. [ ] Check for enum constraints (if spec lists allowed values)
5. [ ] Re-run validation with live scan to confirm fix

## Live Scan Command
```bash
export TMPDIR=/tmp/qureddy-cbom-conformance/scans
export QUREDDY_OPENSSL=/opt/homebrew/opt/openssl@3.5/bin/openssl
cd /Users/Shared/claude/qureddy
qureddy scan tls github.com --format cbom --output-dir "$TMPDIR/github"
uv run python scripts/validate_cbom_conformance.py \
  --run-dir "$TMPDIR/github" \
  --scanner tls \
  --target github.com
```

## Code Changes Attempted
[Paste file path and what was changed]

## Next Action
Review JSON format carefully or escalate if schema interpretation unclear.
````

**Filing command:**

```bash
gh issue create \
  --title "[CBOM-BLOCKER] Gap #N [title] - Validation Fails" \
  --body "$(cat <<'EOF'
[PASTE FROM TEMPLATE ABOVE WITH SPECIFICS]
EOF
)" \
  --label cbom-conformance-blocker,type/validation-failure \
  --repo BreachSAFE/qureddy
```

---

## Template 3: Gates Fail

**When to file:** `just gates` or specific gate fails before merge

**Command to trigger filing:**

```bash
cd /tmp/qureddy-cbom-conformance && \
just gates 2>&1 | tail -100
```

**Issue template:**

````markdown
---
name: CBOM Blocker Fix - Gates Fail
about: Quality gate failed on blocker fix
labels: cbom-conformance-blocker, type/gate-failure
milestone: QuReddy CycloneDX 1.7.2 Conformance
---

## Blocker
Gap #[N] - [title from cbom-conformance-blockers.md]

## Gate That Failed
- Gate: `[reuse-lint | lint | typecheck | test | security | deptry]`
- Command: `just gates`

## Failure Output
[PASTE FULL GATE OUTPUT HERE]

## Expected Behavior
All quality gates should PASS before merge.

## Which Gate Failed
- [ ] `reuse-lint` - License/copyright headers
- [ ] `lint` - Code style
- [ ] `typecheck` - Type annotations
- [ ] `test` - Unit tests
- [ ] `security` - Bandit/security scan
- [ ] `deptry` - Dependency analysis

## Troubleshooting Steps
1. [ ] Run the specific gate in isolation: `just <gate-name>`
2. [ ] Review the specific violations reported
3. [ ] Fix violations (license headers, type hints, security issues, etc.)
4. [ ] Re-run `just gates` to confirm all pass

## Common Fixes
- **reuse-lint fails:** Add SPDX header to new files
  ```
  # SPDX-FileCopyrightText: 2026 BreachSAFE
  # SPDX-License-Identifier: LicenseRef-QuReddy-1.0
  ```
- **lint fails:** Run `uv run ruff check --fix src/`
- **typecheck fails:** Add type hints to function parameters and returns
- **test fails:** Ensure unit tests cover new code paths
- **security fails:** Review Bandit findings and validate they're not real issues
- **deptry fails:** Check for unused or missing dependencies

## Code Changes Attempted
[Paste file path and what was changed]

## Next Action
Fix the specific gate violation and re-run gates.
````

**Filing command:**

```bash
gh issue create \
  --title "[CBOM-BLOCKER] Gap #N [title] - Gates Fail: [gate-name]" \
  --body "$(cat <<'EOF'
[PASTE FROM TEMPLATE ABOVE WITH SPECIFICS]
EOF
)" \
  --label cbom-conformance-blocker,type/gate-failure \
  --repo BreachSAFE/qureddy
```

---

## Filing Instructions

### For Automated Filing (via Monitoring Loop)

1. **Detect failure condition** (test fails, validation fails, or gate fails)
2. **Capture full output** to file
3. **Extract key details** (blocker #, file changed, error message)
4. **File issue using command** above with captured details
5. **Update CBOM_BLOCKER_PROGRESS_TRACKING.md** with issue link

### For Manual Filing

1. Open `github.com/BreachSAFE/qureddy/issues/new`
2. Select template type: TEST_FAILS, VALIDATION_FAILS, or GATES_FAIL
3. Fill in blocker #, output, and troubleshooting steps
4. Add labels: `cbom-conformance-blocker`, `type/[failure-type]`
5. Set milestone: `QuReddy CycloneDX 1.7.2 Conformance`
6. Create issue
7. Update CBOM_BLOCKER_PROGRESS_TRACKING.md with issue link

### Label Definitions

| Label | Meaning |
|---|---|
| `cbom-conformance-blocker` | Part of CycloneDX 1.7.2 upgrade work |
| `type/test-failure` | pytest assertion failed on code change |
| `type/validation-failure` | CycloneDX schema validation failed |
| `type/gate-failure` | Quality gate (lint, type, security, etc.) failed |
| `type/blocked-on-X` | Cannot complete due to blocker #X not done |

### Issue Naming Convention

```
[CBOM-BLOCKER] Gap #<n> <title> - <failure-type>
```

**Examples:**

- `[CBOM-BLOCKER] Gap #1 Hybrid KEX nistQuantumSecurityLevel - Test Fails`
- `[CBOM-BLOCKER] Gap #3 Algorithm registry qualification - Validation Fails`
- `[CBOM-BLOCKER] Gap #10 Conformance gate not implemented - Gates Fail: typecheck`
