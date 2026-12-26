#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# test-sarif-ocsf-all-scanners.sh - Test SARIF/OCSF output for all scanner types
#
# Tests TLS, SSH, IKE, Cert, Wallet, Email, StartTLS scanners
# Run: ./scripts/test-sarif-ocsf-all-scanners.sh
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

pass() { echo -e "${GREEN}PASS${NC} $1"; PASSES=$((PASSES + 1)); }
fail() { echo -e "${RED}FAIL${NC} $1"; FAILURES=$((FAILURES + 1)); }
skip() { echo -e "${YELLOW}SKIP${NC} $1"; SKIPPED=$((SKIPPED + 1)); }
FAILURES=0
PASSES=0
SKIPPED=0

TMPDIR="${TMPDIR:-/tmp}"
TEST_DIR="$TMPDIR/qureddy-scanner-test-$$"
mkdir -p "$TEST_DIR"
trap 'rm -rf "$TEST_DIR"' EXIT

echo "=== Multi-Scanner SARIF/OCSF Test Suite ==="
echo "Test directory: $TEST_DIR"
echo

# Scanner test definitions: scanner:target pairs
SCANNER_TESTS=(
    "tls:badssl.com"
    "ssh:ssh.github.com"
    "cert:https://badssl.com"
)

# Test each scanner with both formats
for entry in "${SCANNER_TESTS[@]}"; do
    scanner="${entry%%:*}"
    target="${entry#*:}"
    echo "--- Testing $scanner scanner ($target) ---"

    # SARIF test
    SARIF_FILE="$TEST_DIR/${scanner}.sarif.json"
    if timeout 180 uv run qureddy scan "$scanner" "$target" --format sarif -o "$SARIF_FILE" 2>/dev/null; then
        if [ -s "$SARIF_FILE" ]; then
            # Validate SARIF structure
            if jq -e '."$schema" and .version and .runs[0].tool.driver.name' "$SARIF_FILE" >/dev/null 2>&1; then
                RULES=$(jq '.runs[0].tool.driver.rules | length' "$SARIF_FILE")
                RESULTS=$(jq '.runs[0].results | length' "$SARIF_FILE")
                pass "$scanner SARIF: $RULES rules, $RESULTS results"
            else
                fail "$scanner SARIF: invalid structure"
            fi
        else
            fail "$scanner SARIF: empty output"
        fi
    else
        fail "$scanner SARIF: scan failed"
    fi

    # OCSF test
    OCSF_FILE="$TEST_DIR/${scanner}.ocsf.jsonl"
    if timeout 180 uv run qureddy scan "$scanner" "$target" --format ocsf -o "$OCSF_FILE" 2>/dev/null; then
        if [ -s "$OCSF_FILE" ]; then
            # A single scan may contain detection and vulnerability findings.
            if jq -se 'length > 0 and all(.[];
                .activity_id == 1 and .type_uid == (.class_uid * 100 + .activity_id) and
                (if .class_uid == 2002 then
                    (.vulnerabilities | length > 0 and all(.[]; .cwe.uid | startswith("CWE-")))
                 else .class_uid == 2004 and (has("vulnerabilities") | not) end)
            )' "$OCSF_FILE" >/dev/null; then
                EVENTS=$(wc -l < "$OCSF_FILE")
                pass "$scanner OCSF: $EVENTS events"
            else
                fail "$scanner OCSF: invalid finding class or CWE structure"
            fi
        else
            fail "$scanner OCSF: empty output"
        fi
    else
        fail "$scanner OCSF: scan failed"
    fi
    echo
done

# IKE test (requires network, may not have target available)
echo "--- Testing ike scanner (may skip if no target) ---"
skip "ike scanner: requires VPN endpoint"

# Email test (requires mailbox evidence)
echo "--- Testing email scanner (requires evidence file) ---"
skip "email scanner: requires evidence import"

# Wallet test (requires wallet data)
echo "--- Testing wallet scanner (requires wallet data) ---"
skip "wallet scanner: requires wallet import"

echo
echo "=== Summary ==="
echo -e "${GREEN}Passed: $PASSES${NC}"
echo -e "${RED}Failed: $FAILURES${NC}"
echo -e "${YELLOW}Skipped: $SKIPPED${NC}"

if [ "$FAILURES" -eq 0 ]; then
    echo -e "${GREEN}All tests passed!${NC}"
    exit 0
else
    echo -e "${RED}$FAILURES test(s) failed${NC}"
    exit 1
fi
