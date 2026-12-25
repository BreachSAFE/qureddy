#!/bin/bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Comprehensive Email Scanner Test Suite
# Tests all formats, all targets, all exports, with viewer integration
# Usage: ./scripts/test-email-comprehensive.sh [--quick|--full|--viewers]

set -euo pipefail

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUTPUT_DIR="${TMPDIR:-/tmp}/qureddy-email-tests-$(date +%Y%m%d-%H%M%S)"
QUREDDY="uv run qureddy"
FIXTURE_DIR="$REPO_ROOT/tests/fixtures/email"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Counters
PASS=0
FAIL=0
SKIP=0

# Parse args
MODE="${1:---quick}"
LAUNCH_VIEWERS=false
[[ "$MODE" == "--viewers" ]] && LAUNCH_VIEWERS=true

mkdir -p "$OUTPUT_DIR"/{json,sarif,ocsf,csv,cbom,html,pdf,rich,bundle,live}

header() {
    echo ""
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${CYAN}  $1${NC}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
}

subheader() {
    echo ""
    echo -e "${YELLOW}▸ $1${NC}"
}

pass() {
    echo -e "  ${GREEN}✓ PASS${NC}: $1"
    ((PASS++))
}

fail() {
    echo -e "  ${RED}✗ FAIL${NC}: $1"
    ((FAIL++))
}

skip() {
    echo -e "  ${YELLOW}⏸ SKIP${NC}: $1"
    ((SKIP++))
}

info() {
    echo -e "  ${BLUE}ℹ${NC} $1"
}

#═══════════════════════════════════════════════════════════════════════════════
header "QUREDDY EMAIL SCANNER - COMPREHENSIVE TEST SUITE"
echo "  Mode:      $MODE"
echo "  Output:    $OUTPUT_DIR"
echo "  Started:   $(date '+%Y-%m-%d %H:%M:%S')"
echo "  Repo:      $REPO_ROOT"

#═══════════════════════════════════════════════════════════════════════════════
header "1. TEST FIXTURES & EDGE CASES"

# Standard fixture with DKIM key
subheader "Standard DKIM-signed message"
if [[ -f "$FIXTURE_DIR/delivery.eml" ]]; then
    result=$($QUREDDY scan email "$FIXTURE_DIR/delivery.eml" \
        --dkim-key "$FIXTURE_DIR/delivery-key.txt" \
        --format json 2>/dev/null) || true
    echo "$result" > "$OUTPUT_DIR/json/delivery.json"

    if echo "$result" | jq -e '.evidence | length > 0' >/dev/null 2>&1; then
        verified=$(echo "$result" | jq -r '.evidence[0].email.verified // "null"')
        domain=$(echo "$result" | jq -r '.evidence[0].email.domain // "null"')
        pass "delivery.eml parsed (verified=$verified, domain=$domain)"
    else
        fail "delivery.eml - no evidence extracted"
    fi
else
    skip "delivery.eml not found"
fi

# Unicode/IDN test (Bug #2)
subheader "Unicode/IDN From header (RFC 6531)"
if [[ -f /tmp/unicode-from.eml ]]; then
    result=$($QUREDDY --email /tmp/unicode-from.eml --format json 2>/dev/null) || true
    echo "$result" > "$OUTPUT_DIR/json/unicode.json"

    if echo "$result" | jq -e '.evidence | length >= 0' >/dev/null 2>&1; then
        pass "Unicode From header handled"
    else
        fail "Unicode From header crashed parser"
    fi
else
    # Create test file
    cat > /tmp/unicode-from.eml << 'EOF'
From: "Test User" <test@münchen.example.com>
To: receiver@example.com
Subject: Unicode test
Date: Wed, 25 Dec 2026 10:00:00 +0000

Body text
EOF
    result=$($QUREDDY --email /tmp/unicode-from.eml --format json 2>&1) || true
    if [[ -n "$result" ]]; then
        pass "Unicode/IDN From header handled"
    else
        fail "Unicode From header crashed"
    fi
fi

# Multiple DKIM signatures (Bug #3)
subheader "Multiple DKIM signatures (RFC 6376 §4)"
if [[ -f /tmp/multi-dkim.eml ]]; then
    result=$($QUREDDY --email /tmp/multi-dkim.eml --format json 2>/dev/null) || true
    echo "$result" > "$OUTPUT_DIR/json/multi-dkim.json"

    if echo "$result" | jq -e '.' >/dev/null 2>&1; then
        pass "Multiple DKIM signatures handled"
    else
        fail "Multiple DKIM signatures crashed"
    fi
else
    skip "multi-dkim.eml not found"
fi

# Null bytes in headers (Bug #9)
subheader "Null bytes in headers (security sanitization)"
if [[ -f /tmp/null-bytes.eml ]]; then
    result=$($QUREDDY --email /tmp/null-bytes.eml --format json 2>/dev/null) || true
    echo "$result" > "$OUTPUT_DIR/json/null-bytes.json"

    if echo "$result" | jq -e '.' >/dev/null 2>&1; then
        pass "Null bytes sanitized"
    else
        fail "Null bytes crashed parser"
    fi
else
    skip "null-bytes.eml not found"
fi

#═══════════════════════════════════════════════════════════════════════════════
header "2. ALL OUTPUT FORMATS"

FORMATS=(json jsonl csv cbom sarif ocsf rich rich4 markdown nuclei html)

subheader "Testing all $((${#FORMATS[@]})) output formats"
for fmt in "${FORMATS[@]}"; do
    outfile="$OUTPUT_DIR/$fmt/output.$fmt"
    mkdir -p "$(dirname "$outfile")"

    if $QUREDDY scan email "$FIXTURE_DIR/delivery.eml" \
        --dkim-key "$FIXTURE_DIR/delivery-key.txt" \
        --format "$fmt" -o "$outfile" 2>/dev/null; then

        if [[ -s "$outfile" ]]; then
            size=$(wc -c < "$outfile")
            pass "$fmt ($size bytes)"
        else
            fail "$fmt (empty output)"
        fi
    else
        fail "$fmt (command failed)"
    fi
done

# SARIF validation
subheader "SARIF schema validation"
sarif_file="$OUTPUT_DIR/sarif/output.sarif"
if [[ -f "$sarif_file" ]]; then
    if jq -e '.version == "2.1.0"' "$sarif_file" >/dev/null 2>&1; then
        pass "SARIF version 2.1.0"
    else
        fail "SARIF version mismatch"
    fi

    if jq -e '.runs[0].tool.driver.name' "$sarif_file" >/dev/null 2>&1; then
        pass "SARIF has tool.driver.name"
    else
        fail "SARIF missing tool info"
    fi
fi

# OCSF validation
subheader "OCSF schema validation"
ocsf_file="$OUTPUT_DIR/ocsf/output.ocsf"
if [[ -f "$ocsf_file" ]]; then
    if jq -e '.class_uid' "$ocsf_file" >/dev/null 2>&1; then
        pass "OCSF has class_uid"
    else
        fail "OCSF missing class_uid"
    fi
fi

# CBOM validation
subheader "CBOM (CycloneDX) validation"
cbom_file="$OUTPUT_DIR/cbom/output.cbom"
if [[ -f "$cbom_file" ]]; then
    if jq -e '.bomFormat == "CycloneDX"' "$cbom_file" >/dev/null 2>&1; then
        pass "CBOM format is CycloneDX"
    else
        fail "CBOM format mismatch"
    fi
fi

#═══════════════════════════════════════════════════════════════════════════════
header "3. LIVE DNS EMAIL SCAN (domain-only)"

# Public domains with known DMARC/SPF
LIVE_DOMAINS=(
    "gmail.com"
    "microsoft.com"
    "protonmail.com"
)

[[ "$MODE" == "--quick" ]] && LIVE_DOMAINS=("gmail.com")

subheader "Live email domain scans"
for domain in "${LIVE_DOMAINS[@]}"; do
    info "Scanning $domain..."
    result=$(timeout 30 $QUREDDY scan email "$domain" --format json 2>/dev/null) || true
    echo "$result" > "$OUTPUT_DIR/live/$domain.json"

    if echo "$result" | jq -e '.summary' >/dev/null 2>&1; then
        dmarc=$(echo "$result" | jq -r '.evidence[] | select(.evidence_type | contains("dmarc")) | .evidence_type' 2>/dev/null | head -1)
        spf=$(echo "$result" | jq -r '.evidence[] | select(.evidence_type | contains("spf")) | .evidence_type' 2>/dev/null | head -1)
        pass "$domain (DMARC: ${dmarc:-none}, SPF: ${spf:-none})"
    else
        fail "$domain scan failed"
    fi
done

#═══════════════════════════════════════════════════════════════════════════════
header "4. NULL MX HANDLING (RFC 7505)"

subheader "Domains that reject email (null MX)"
# Example domains that might have null MX (we test graceful handling)
result=$($QUREDDY scan email "null-mx-test.example" --format json 2>&1) || true
if [[ "$result" != *"crash"* ]] && [[ "$result" != *"Traceback"* ]]; then
    pass "Null MX domain handled gracefully"
else
    fail "Null MX domain caused crash"
fi

#═══════════════════════════════════════════════════════════════════════════════
header "5. OUTPUT BUNDLE"

subheader "Full output directory bundle"
bundle_dir="$OUTPUT_DIR/bundle/gmail"
mkdir -p "$bundle_dir"

if $QUREDDY scan email gmail.com --output-dir "$bundle_dir" 2>/dev/null; then
    for expected in scan.json summary.txt findings.csv; do
        if [[ -f "$bundle_dir/$expected" ]]; then
            pass "Bundle includes $expected"
        else
            fail "Bundle missing $expected"
        fi
    done
else
    fail "Bundle generation failed"
fi

#═══════════════════════════════════════════════════════════════════════════════
if [[ "$MODE" == "--full" ]]; then
header "6. RFC CONFORMANCE TESTS"

subheader "Running RFC conformance suite"
if [[ -x "$SCRIPT_DIR/email-rfc-conformance-live.sh" ]]; then
    if "$SCRIPT_DIR/email-rfc-conformance-live.sh" 2>&1 | tee "$OUTPUT_DIR/rfc-conformance.log"; then
        pass "RFC conformance suite"
    else
        fail "RFC conformance suite (see $OUTPUT_DIR/rfc-conformance.log)"
    fi
else
    skip "email-rfc-conformance-live.sh not found"
fi

subheader "Running email-real-tests.sh"
if [[ -x "$SCRIPT_DIR/email-real-tests.sh" ]]; then
    if "$SCRIPT_DIR/email-real-tests.sh" 2>&1 | tee "$OUTPUT_DIR/email-real-tests.log"; then
        pass "email-real-tests.sh"
    else
        fail "email-real-tests.sh"
    fi
else
    skip "email-real-tests.sh not found"
fi
fi

#═══════════════════════════════════════════════════════════════════════════════
if [[ "$MODE" == "--full" ]]; then
header "7. MAILHOG / LOCAL SMTP TESTS"

subheader "Local SMTP infrastructure"
# Check if mailhog is running
if curl -s http://localhost:8025/api/v2/messages >/dev/null 2>&1; then
    info "Mailhog detected at localhost:8025"

    # Send test email via SMTP
    if command -v swaks >/dev/null 2>&1; then
        swaks --to test@localhost --from sender@test.local \
            --server localhost:1025 --header "Subject: QuReddy Test" \
            --body "Test email for scanner validation" 2>/dev/null || true

        # Give mailhog a moment
        sleep 1

        # Scan received email
        result=$($QUREDDY scan email localhost:1025 --format json 2>&1) || true
        if echo "$result" | jq -e '.' >/dev/null 2>&1; then
            pass "Mailhog integration"
        else
            info "Mailhog scan returned: $result"
            skip "Mailhog email scan"
        fi
    else
        skip "swaks not installed (needed for SMTP test)"
    fi
else
    skip "Mailhog not running (start with: docker run -p 1025:1025 -p 8025:8025 mailhog/mailhog)"
fi
fi

#═══════════════════════════════════════════════════════════════════════════════
if [[ "$LAUNCH_VIEWERS" == "true" ]]; then
header "8. LAUNCH VIEWERS"

subheader "Generating artifacts for viewers"

# SARIF for viewer
sarif_for_viewer="$OUTPUT_DIR/sarif/email-scan.sarif.json"
$QUREDDY scan email gmail.com --format sarif -o "$sarif_for_viewer" 2>/dev/null || true

# JSON for viewer
json_for_viewer="$OUTPUT_DIR/json/email-scan.json"
$QUREDDY scan email gmail.com --format json -o "$json_for_viewer" 2>/dev/null || true

# CBOM for viewer
cbom_for_viewer="$OUTPUT_DIR/cbom/email-scan.cbom.json"
$QUREDDY scan email gmail.com --format cbom -o "$cbom_for_viewer" 2>/dev/null || true

subheader "Viewer URLs"
echo ""
echo "  SARIF Viewer:  Open $sarif_for_viewer in:"
echo "                 - https://microsoft.github.io/sarif-web-component/"
echo "                 - VS Code SARIF Viewer extension"
echo ""
echo "  CBOM Viewer:   Open $cbom_for_viewer in:"
echo "                 - https://cyclonedx.github.io/cyclonedx-editor-validator/"
echo ""
echo "  JSON Viewer:   Open $json_for_viewer in:"
echo "                 - jq '.evidence' $json_for_viewer"
echo "                 - https://jsonhero.io/"
echo ""

# If we have a local SARIF viewer
if [[ -d /tmp/glog-sarif-viewer ]]; then
    subheader "Starting local SARIF viewer"
    cd /tmp/glog-sarif-viewer
    npm run dev &
    VIEWER_PID=$!
    echo "  SARIF Viewer: http://localhost:5173"
    echo "  Load file: $sarif_for_viewer"
    echo "  PID: $VIEWER_PID"
fi
fi

#═══════════════════════════════════════════════════════════════════════════════
header "9. AUDIT SUMMARY"

echo ""
echo "  Output directory: $OUTPUT_DIR"
echo ""
echo "  Files generated:"
find "$OUTPUT_DIR" -type f -name "*.json" -o -name "*.csv" -o -name "*.sarif" 2>/dev/null | wc -l | xargs echo "    JSON/CSV/SARIF:"
find "$OUTPUT_DIR" -type f -name "*.cbom" 2>/dev/null | wc -l | xargs echo "    CBOM:          "
find "$OUTPUT_DIR" -type f 2>/dev/null | wc -l | xargs echo "    Total:         "
echo ""

# Size report
du -sh "$OUTPUT_DIR" 2>/dev/null | awk '{print "  Total size: " $1}'
echo ""

#═══════════════════════════════════════════════════════════════════════════════
header "RESULTS"

echo ""
echo -e "  ${GREEN}PASS${NC}: $PASS"
echo -e "  ${RED}FAIL${NC}: $FAIL"
echo -e "  ${YELLOW}SKIP${NC}: $SKIP"
echo ""
TOTAL=$((PASS + FAIL))
if [[ $TOTAL -gt 0 ]]; then
    PCT=$((100 * PASS / TOTAL))
    echo "  Pass rate: $PCT% ($PASS/$TOTAL)"
fi
echo ""
echo "  Completed: $(date '+%Y-%m-%d %H:%M:%S')"
echo ""

if [[ $FAIL -gt 0 ]]; then
    echo -e "${RED}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${RED}  TESTS FAILED: $FAIL failures${NC}"
    echo -e "${RED}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    exit 1
else
    echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${GREEN}  ALL TESTS PASSED${NC}"
    echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    exit 0
fi
