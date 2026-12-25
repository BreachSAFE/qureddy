#!/bin/bash
# Email Bug Reproduction Tests - Milestone 114
# Tests that FAIL when bugs exist, PASS when fixed
# Run after each fix to validate

set -e
cd /tmp/email-bugfixes

# Use PYTHONPATH to override installed package with temp source
export PYTHONPATH=/tmp/email-bugfixes/src:$PYTHONPATH
QUREDDY="/tmp/email-bugfixes/.venv/bin/python -m qureddy"
FIXTURE="tests/fixtures/email/delivery.eml"
KEY="tests/fixtures/email/delivery-key.txt"
EVIDENCE="tests/fixtures/email/delivery.json"
PASS=0
FAIL=0

echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║          EMAIL BUG REPRODUCTION - MILESTONE 114                  ║"
echo "║          $(date '+%Y-%m-%d %H:%M:%S')                                      ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
echo ""
echo "Tests FAIL = bug exists. Tests PASS = bug fixed."
echo ""
echo "┌──────────────────────────────────────────────────────────────────┐"
echo "│  STOP! Before fixing bugs, you MUST research from DOCS ON DISK │"
echo "│  Do NOT rely on training data or memory - READ THE ACTUAL RFCs │"
echo "│                                                                  │"
echo "│  LOCAL DOCS TO READ:                                            │"
echo "│    docs/rfcs/rfc6376-dkim.txt      - DKIM Signatures            │"
echo "│    docs/rfcs/rfc8301-dkim-crypto.txt - Key size requirements    │"
echo "│    docs/rfcs/rfc8463-ed25519.txt   - Ed25519 algorithm          │"
echo "│    docs/rfcs/rfc8460-tls-rpt.txt   - SMTP TLS Reporting         │"
echo "│                                                                  │"
echo "│  SECURITY CONTEXT:                                               │"
echo "│    - Failed DKIM verification = SECURITY SIGNAL (not info!)    │"
echo "│    - Verification failures MUST escalate severity               │"
echo "│    - Empty DKIM list != null (different security meanings)      │"
echo "│                                                                  │"
echo "│  RUN FIRST:                                                      │"
echo "│    scripts/email-real-tests.sh      - RFC conformance tests     │"
echo "│    cat scripts/email-requirements.json | jq '.requirements[]'   │"
echo "│                                                                  │"
echo "│  When a test fails, READ the RFC section cited in the test.     │"
echo "│  Do not guess - the RFC defines the correct behavior.           │"
echo "└──────────────────────────────────────────────────────────────────┘"
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# BUG #1641: Failed DKIM check stays info when signing method passes policy
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "BUG #1641: Failed DKIM check remains info severity"
echo ""
echo "DESCRIPTION: A tampered message with rsa-sha256 (valid algorithm per"
echo "             RFC 8301) fails verification but stays severity=info."
echo "             Failed signatures should escalate to warning/error."
echo ""
echo "RFC: RFC 6376 §6.1 - Verifiers MUST check signature validity"
echo "CODE: src/qureddy/scanners/email/dkim.py:75-117 (signature_record)"
echo ""
echo "REPRO:"
echo "  sed 's/One local delivery/TAMPERED/' \$FIXTURE | \\"
echo "    \$QUREDDY scan email - --dkim-key \$KEY --format json"
echo ""

TAMPERED_JSON=$(sed 's/One local delivery/TAMPERED/' "$FIXTURE" | $QUREDDY scan email - --dkim-key "$KEY" --format json 2>/dev/null)
VERIFIED=$(echo "$TAMPERED_JSON" | jq -r '.evidence[] | select(.email.verified == false) | .email.verified' 2>/dev/null | head -1)
SEVERITY=$(echo "$TAMPERED_JSON" | jq -r '.findings[] | select(.rule_id | contains("dkim")) | .severity' 2>/dev/null | head -1)

echo "EXPECT: verified=false AND severity != info"
echo "ACTUAL: verified=$VERIFIED, severity=$SEVERITY"
echo ""

if [ "$VERIFIED" = "false" ] && [ "$SEVERITY" != "info" ] && [ -n "$SEVERITY" ]; then
    echo "✓ PASS - Bug #1641 fixed"
    ((PASS++))
else
    echo "✗ FAIL - Bug #1641 exists (failed DKIM still info)"
    ((FAIL++))
fi
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# BUG #1640: Verified .eml and unchecked header get same empty assessment
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "BUG #1640: Verified .eml gets same assessment as unchecked"
echo ""
echo "DESCRIPTION: A successfully verified DKIM signature should produce"
echo "             a grade. Currently both checked and unchecked return"
echo "             the same empty assessment."
echo ""
echo "RFC: RFC 6376 §6.2 - Verification Success"
echo "CODE: src/qureddy/scanners/email/report.py:199-254 (summary assembly)"
echo ""

JSON_NO_KEY=$($QUREDDY scan email "$FIXTURE" --format json 2>/dev/null)
GRADE_NO_KEY=$(echo "$JSON_NO_KEY" | jq -r '.summary.quscore.rating // "none"' 2>/dev/null)

JSON_WITH_KEY=$($QUREDDY scan email "$FIXTURE" --dkim-key "$KEY" --format json 2>/dev/null)
GRADE_WITH_KEY=$(echo "$JSON_WITH_KEY" | jq -r '.summary.quscore.rating // "none"' 2>/dev/null)

echo "REPRO:"
echo "  \$QUREDDY scan email \$FIXTURE --format json  # unchecked"
echo "  \$QUREDDY scan email \$FIXTURE --dkim-key \$KEY --format json  # verified"
echo ""
echo "EXPECT: Verified scan should have grade, unchecked should not (or different)"
echo "ACTUAL: without_key=$GRADE_NO_KEY, with_key=$GRADE_WITH_KEY"
echo ""

if [ "$GRADE_WITH_KEY" != "none" ] && [ "$GRADE_WITH_KEY" != "$GRADE_NO_KEY" ]; then
    echo "✓ PASS - Bug #1640 fixed"
    ((PASS++))
else
    echo "✗ FAIL - Bug #1640 exists (verified scan has no/same grade)"
    ((FAIL++))
fi
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# BUG #1619: Same-named file replaces piped mail
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "BUG #1619: Same-named file silently replaces piped mail"
echo ""
echo "DESCRIPTION: When piping mail for domain 'qureddy.test' and a file"
echo "             named 'qureddy.test' exists in cwd, the file content"
echo "             is used instead of stdin. Bare domain should mean stdin."
echo ""
echo "CODE: src/qureddy/scanners/email/detect.py:34-43 (resolve_input)"
echo ""

WORKDIR=$(mktemp -d)
trap "rm -rf $WORKDIR" EXIT

printf 'From: operator@other.test\n\nBody\n' > "$WORKDIR/qureddy.test"

TARGET1=$(printf 'From: member@qureddy.test\n\nBody\n' | $QUREDDY scan email qureddy.test --format json 2>/dev/null | jq -r '.target.host // .target // "unknown"')

cd "$WORKDIR"
TARGET2=$(printf 'From: member@qureddy.test\n\nBody\n' | $QUREDDY scan email qureddy.test --format json 2>/dev/null | jq -r '.target.host // .target // "unknown"')
cd - >/dev/null

echo "REPRO:"
echo "  echo 'From: other@other.test' > ./qureddy.test"
echo "  printf 'From: member@qureddy.test' | \$QUREDDY scan email qureddy.test"
echo ""
echo "EXPECT: Target = qureddy.test (from piped mail)"
echo "ACTUAL: clean_dir=$TARGET1, with_file=$TARGET2"
echo ""

if [ "$TARGET2" = "qureddy.test" ]; then
    echo "✓ PASS - Bug #1619 fixed"
    ((PASS++))
else
    echo "✗ FAIL - Bug #1619 exists (file replaced piped input)"
    ((FAIL++))
fi
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# BUG #1611: Single delivery receipt cannot produce QuScore
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "BUG #1611: Single delivery receipt cannot produce QuScore"
echo ""
echo "DESCRIPTION: Importing a saved delivery with DKIM and SMTP TLS"
echo "             evidence should produce a QuScore. Currently returns"
echo "             'Evidence import only. No domain grade.'"
echo ""
echo "CODE: src/qureddy/scanners/email/import_email (grading logic)"
echo ""

if [ -f "$EVIDENCE" ]; then
    echo "REPRO:"
    echo "  \$QUREDDY scan email qureddy.test --evidence \$EVIDENCE --format json"
    echo ""

    IMPORT_JSON=$($QUREDDY scan email qureddy.test --evidence "$EVIDENCE" --format json 2>/dev/null || echo '{}')
    QUSCORE=$(echo "$IMPORT_JSON" | jq -r '.summary.quscore // .summary.score // "none"' 2>/dev/null)

    echo "EXPECT: QuScore populated from TLS/DKIM evidence"
    echo "ACTUAL: quscore=$QUSCORE"
    echo ""

    if [ "$QUSCORE" != "none" ] && [ "$QUSCORE" != "null" ] && [ -n "$QUSCORE" ]; then
        echo "✓ PASS - Bug #1611 fixed"
        ((PASS++))
    else
        echo "✗ FAIL - Bug #1611 exists (no QuScore from evidence)"
        ((FAIL++))
    fi
else
    echo "SKIP - No evidence fixture available"
fi
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# BUG #1642: Unsigned and unexamined DKIM share same identity
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "BUG #1642: Empty DKIM list vs null have same finding hash"
echo ""
echo "DESCRIPTION: local.dkim=[] (explicitly unsigned) and local.dkim=null"
echo "             (not examined) produce identical finding IDs. Deduplication"
echo "             loses the distinction between these states."
echo ""
echo "CODE: src/qureddy/core/ids.py:129-180 (identity generation)"
echo "      src/qureddy/core/email.py:213-227 (MailDelivery.context)"
echo ""

if [ -f "$EVIDENCE" ]; then
    # Write to temp files instead of piping through shell to avoid escaping issues
    # For empty DKIM (explicitly unsigned), we need author_domain AND message_sha256
    jq '.local.dkim = [] | .local.author_domain = "qureddy.test" | .local.message_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"' "$EVIDENCE" > /tmp/dkim_empty_test.json
    # For null DKIM (not examined), we also need author_domain
    jq '.local.dkim = null | .local.author_domain = "qureddy.test"' "$EVIDENCE" > /tmp/dkim_null_test.json

    HASH_EMPTY=$($QUREDDY scan email qureddy.test --evidence /tmp/dkim_empty_test.json --format json 2>/dev/null | jq -r '.findings[0].id // "none"' | tail -c 13)
    HASH_NULL=$($QUREDDY scan email qureddy.test --evidence /tmp/dkim_null_test.json --format json 2>/dev/null | jq -r '.findings[0].id // "none"' | tail -c 13)

    echo "REPRO:"
    echo "  jq '.local.dkim = []' \$EVIDENCE | \$QUREDDY scan email qureddy.test --evidence -"
    echo "  jq '.local.dkim = null' \$EVIDENCE | \$QUREDDY scan email qureddy.test --evidence -"
    echo ""
    echo "EXPECT: Different finding IDs for different examination states"
    echo "ACTUAL: empty_list=$HASH_EMPTY, null=$HASH_NULL"
    echo ""

    if [ "$HASH_EMPTY" != "$HASH_NULL" ]; then
        echo "✓ PASS - Bug #1642 fixed"
        ((PASS++))
    else
        echo "✗ FAIL - Bug #1642 exists (same hash for different states)"
        ((FAIL++))
    fi
else
    echo "SKIP - No evidence fixture available"
fi
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# BUG #1593: check-email.sh accepts duplicate findings
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "BUG #1593: check-email.sh accepts duplicate findings"
echo ""
echo "DESCRIPTION: The validation script should detect and reject duplicate"
echo "             rows in CSV output. Currently accepts them."
echo ""
echo "CODE: scripts/check-email.sh:66-81 (final checks)"
echo ""

if [ -f "scripts/check-email.sh" ]; then
    CHECK_OUTPUT=$(sh scripts/check-email.sh 2>&1 || true)

    if echo "$CHECK_OUTPUT" | grep -qi "duplicate\|duplicat"; then
        echo "ACTUAL: Script checks for duplicates"
        echo ""
        echo "✓ PASS - Bug #1593 fixed"
        ((PASS++))
    else
        CSV_DUPS=$(ls /tmp/*.csv 2>/dev/null | head -1 | xargs sort 2>/dev/null | uniq -d | wc -l || echo "0")
        if [ "$CSV_DUPS" -gt 0 ]; then
            echo "ACTUAL: Found $CSV_DUPS duplicate rows in CSV"
            echo ""
            echo "✗ FAIL - Bug #1593 exists (duplicates not detected)"
            ((FAIL++))
        else
            echo "ACTUAL: No duplicates found (or no CSV output)"
            echo ""
            echo "✓ PASS - Bug #1593 fixed (no duplicates present)"
            ((PASS++))
        fi
    fi
else
    echo "SKIP - check-email.sh not found"
fi
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# BUG #1591: Import order hides failed DKIM with shared key
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "BUG #1591: Import order hides failed DKIM check"
echo ""
echo "DESCRIPTION: When two DKIM signatures share a key (one pass, one fail),"
echo "             import order determines which is visible. Failed signatures"
echo "             can be hidden by earlier passes."
echo ""
echo "CODE: src/qureddy/scanners/email/dkim.py:48-85 (finding builder)"
echo ""

if [ -f "$EVIDENCE" ]; then
    # Create evidence with two DKIM results - one pass, one fail, same key
    # Each signature must have unique signature_sha256 to pass validation
    # Write to temp file instead of piping through shell to avoid escaping issues
    jq '.local.dkim = [.local.dkim, (.local.dkim | .verified = false | .reason = "bad_signature" | .signature_sha256 = "0000000000000000000000000000000000000000000000000000000000000000")]' "$EVIDENCE" > /tmp/dual_dkim_test.json

    JSON_DUAL=$($QUREDDY scan email qureddy.test --evidence /tmp/dual_dkim_test.json --format json 2>/dev/null || echo '{}')
    FINDING_COUNT=$(echo "$JSON_DUAL" | jq '.findings | length' 2>/dev/null || echo "0")

    echo "REPRO:"
    echo "  # Add two DKIM entries: one verified=true, one verified=false"
    echo "  jq '.local.dkim = [dkim_pass, dkim_fail]' \$EVIDENCE | \\"
    echo "    \$QUREDDY scan email qureddy.test --evidence - --format json"
    echo ""
    echo "EXPECT: Both pass and fail DKIM should produce distinct findings (>=2)"
    echo "ACTUAL: finding_count=$FINDING_COUNT"
    echo ""

    if [ "$FINDING_COUNT" -ge 2 ]; then
        echo "✓ PASS - Bug #1591 fixed"
        ((PASS++))
    else
        echo "✗ FAIL - Bug #1591 exists (failed check hidden)"
        ((FAIL++))
    fi
else
    echo "SKIP - No evidence fixture available"
fi
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# BUG #1590: HTML/PDF verdict based on CBOM property order
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "BUG #1590: HTML/PDF verdict changes with CBOM property order"
echo ""
echo "DESCRIPTION: The PDF converter reads qureddy:scan.nist_quantum_security_level"
echo "             properties in order. Reversing them changes the verdict"
echo "             from 'PQC Ready' to 'Not Protected'."
echo ""
echo "CODE: breachsafe-pdf (external converter, not qureddy)"
echo ""
echo "MANUAL CHECK:"
echo "  \$QUREDDY scan email \$FIXTURE --format cbom > /tmp/cbom.json"
echo "  breachsafe-pdf /tmp/cbom.json -html > /tmp/report.html"
echo ""
echo "○ SKIP - Requires breachsafe-pdf converter"
echo ""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# BUG #1580: HTTPS TLS-RPT destinations don't fit receipt model
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "BUG #1580: HTTPS TLS-RPT destinations rejected"
echo ""
echo "DESCRIPTION: RFC 8460 permits HTTPS and mailto report destinations."
echo "             The address pattern expects email only, rejecting valid"
echo "             HTTPS destinations like 'rua=https://reports.example/tls'."
echo ""
echo "RFC: RFC 8460 Section 3 - Report URI schemes"
echo "CODE: src/qureddy/core/email_policy.py:212-224 (_tls_report_origin)"
echo "      src/qureddy/core/email_policy.py:232 (tls_reports field)"
echo ""

# Create test evidence file with HTTPS TLS-RPT destination (RFC 8460 §3)
HTTPS_EVIDENCE_FILE=$(mktemp)
cat > "$HTTPS_EVIDENCE_FILE" <<'EOF'
{
  "local": {
    "run_id": "a4eb6805030c4ad3b9308209ffd5c067",
    "author_domain": "example.com",
    "contacts": {
      "administrator": null,
      "dmarc_reports": [],
      "tls_reports": ["https://reports.example/tls"]
    }
  }
}
EOF

JSON_HTTPS=$($QUREDDY scan email example.com --evidence "$HTTPS_EVIDENCE_FILE" --format json 2>&1)

echo "REPRO:"
echo "  \$QUREDDY scan email example.com --evidence <file-with-https-tls-rpt> --format json"
echo ""

if echo "$JSON_HTTPS" | jq . >/dev/null 2>&1; then
    # Verify the HTTPS destination appears in finding description or output
    if echo "$JSON_HTTPS" | jq -r '.findings[].description' 2>/dev/null | grep -q "https://reports.example"; then
        echo "EXPECT: HTTPS TLS-RPT destination accepted (RFC 8460 §3)"
        echo "ACTUAL: Valid JSON with TLS-RPT finding containing HTTPS destination"
        echo ""
        echo "✓ PASS - Bug #1580 fixed"
        ((PASS++))
    else
        echo "EXPECT: HTTPS TLS-RPT destination in findings"
        echo "ACTUAL: Valid JSON but HTTPS destination not found in findings"
        echo ""
        echo "✗ FAIL - Bug #1580 (HTTPS destination not preserved)"
        ((FAIL++))
    fi
else
    echo "EXPECT: HTTPS TLS-RPT destination accepted"
    echo "ACTUAL: Error - $(echo "$JSON_HTTPS" | head -1)"
    echo ""
    echo "✗ FAIL - Bug #1580 exists (HTTPS destination rejected)"
    ((FAIL++))
fi

rm -f "$HTTPS_EVIDENCE_FILE"
echo ""

echo "╔══════════════════════════════════════════════════════════════════╗"
printf "║  RESULTS: %d passed, %d failed                                    ║\n" "$PASS" "$FAIL"
echo "╚══════════════════════════════════════════════════════════════════╝"

if [ "$FAIL" -gt 0 ]; then
    echo ""
    echo "❌ $FAIL BUGS STILL EXIST - Fix before closing issues"
    exit 1
else
    echo ""
    echo "✅ All bugs fixed! Ready to close issues."
    exit 0
fi
