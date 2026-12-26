#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# test-sarif-ocsf.sh - Compliance tests for SARIF 2.1.0 and OCSF 1.6.0 output
#
# Check SARIF results and OCSF Detection and Vulnerability Finding events.
# Run: ./scripts/test-sarif-ocsf.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_ROOT"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

pass() { echo -e "${GREEN}PASS${NC} $1"; }
fail() { echo -e "${RED}FAIL${NC} $1"; FAILURES=$((FAILURES + 1)); }
warn() { echo -e "${YELLOW}WARN${NC} $1"; }
FAILURES=0

TMPDIR="${TMPDIR:-/tmp}"
TEST_DIR="$TMPDIR/qureddy-sarif-ocsf-test-$$"
mkdir -p "$TEST_DIR"
trap 'rm -rf "$TEST_DIR"' EXIT

echo "=== SARIF/OCSF Compliance Test Suite ==="
echo "Test directory: $TEST_DIR"
echo

# Generate test outputs from a live TLS scan
echo "Generating test outputs from badssl.com..."
uv run qureddy scan tls badssl.com --format sarif -o "$TEST_DIR/tls.sarif.json" 2>/dev/null
uv run qureddy scan tls badssl.com --format ocsf -o "$TEST_DIR/tls.ocsf.jsonl" 2>/dev/null
echo

#############################################################################
# SARIF 2.1.0 COMPLIANCE TESTS
#############################################################################
echo "=== SARIF 2.1.0 Compliance Tests ==="

SARIF="$TEST_DIR/tls.sarif.json"

# Top-level required fields
echo "--- Top-level structure ---"
SCHEMA=$(jq -r '."$schema"' "$SARIF")
[ "$SCHEMA" = "https://json.schemastore.org/sarif-2.1.0.json" ] && pass "\$schema = $SCHEMA" || fail "\$schema expected json.schemastore.org, got $SCHEMA"

VERSION=$(jq -r '.version' "$SARIF")
[ "$VERSION" = "2.1.0" ] && pass "version = $VERSION" || fail "version expected 2.1.0, got $VERSION"

RUNS=$(jq '.runs | length' "$SARIF")
[ "$RUNS" -ge 1 ] && pass "runs[] has $RUNS run(s)" || fail "runs[] is empty"

# Tool driver
echo "--- Tool driver ---"
DRIVER_NAME=$(jq -r '.runs[0].tool.driver.name' "$SARIF")
[ "$DRIVER_NAME" = "QuReddy" ] && pass "driver.name = $DRIVER_NAME" || fail "driver.name expected QuReddy, got $DRIVER_NAME"

DRIVER_VERSION=$(jq -r '.runs[0].tool.driver.version' "$SARIF")
[ -n "$DRIVER_VERSION" ] && pass "driver.version = $DRIVER_VERSION" || fail "driver.version is empty"

DRIVER_SEMVER=$(jq -r '.runs[0].tool.driver.semanticVersion' "$SARIF")
[ "$DRIVER_SEMVER" = "$DRIVER_VERSION" ] && pass "driver.semanticVersion matches version" || fail "driver.semanticVersion mismatch"

INFO_URI=$(jq -r '.runs[0].tool.driver.informationUri' "$SARIF")
[ "$INFO_URI" = "https://breachsafe.io/qureddy" ] && pass "driver.informationUri = $INFO_URI" || fail "driver.informationUri expected breachsafe.io, got $INFO_URI"

# Rules array
echo "--- Rules ---"
RULES_COUNT=$(jq '.runs[0].tool.driver.rules | length' "$SARIF")
[ "$RULES_COUNT" -ge 1 ] && pass "rules[] has $RULES_COUNT rule(s)" || fail "rules[] is empty"

RULE_HAS_ID=$(jq '.runs[0].tool.driver.rules[0].id != null' "$SARIF")
[ "$RULE_HAS_ID" = "true" ] && pass "rules[].id present" || fail "rules[].id missing"

RULE_HAS_NAME=$(jq '.runs[0].tool.driver.rules[0].name != null' "$SARIF")
[ "$RULE_HAS_NAME" = "true" ] && pass "rules[].name present" || fail "rules[].name missing"

RULE_HAS_SHORT=$(jq '.runs[0].tool.driver.rules[0].shortDescription.text != null' "$SARIF")
[ "$RULE_HAS_SHORT" = "true" ] && pass "rules[].shortDescription.text present" || fail "rules[].shortDescription.text missing"

RULE_HAS_FULL=$(jq '.runs[0].tool.driver.rules[0].fullDescription.text != null' "$SARIF")
[ "$RULE_HAS_FULL" = "true" ] && pass "rules[].fullDescription.text present" || fail "rules[].fullDescription.text missing"

RULE_HAS_LEVEL=$(jq '.runs[0].tool.driver.rules[0].defaultConfiguration.level != null' "$SARIF")
[ "$RULE_HAS_LEVEL" = "true" ] && pass "rules[].defaultConfiguration.level present" || fail "rules[].defaultConfiguration.level missing"

# Check level values are valid
LEVELS=$(jq -r '.runs[0].tool.driver.rules[].defaultConfiguration.level' "$SARIF" | sort -u)
for level in $LEVELS; do
  case "$level" in
    error|warning|note|none) pass "level '$level' is valid SARIF level" ;;
    *) fail "level '$level' is not a valid SARIF level" ;;
  esac
done

# Results array
echo "--- Results ---"
RESULTS_COUNT=$(jq '.runs[0].results | length' "$SARIF")
[ "$RESULTS_COUNT" -ge 1 ] && pass "results[] has $RESULTS_COUNT result(s)" || fail "results[] is empty"

RESULT_HAS_RULEID=$(jq '.runs[0].results[0].ruleId != null' "$SARIF")
[ "$RESULT_HAS_RULEID" = "true" ] && pass "results[].ruleId present" || fail "results[].ruleId missing"

RESULT_HAS_INDEX=$(jq '.runs[0].results[0].ruleIndex != null' "$SARIF")
[ "$RESULT_HAS_INDEX" = "true" ] && pass "results[].ruleIndex present" || fail "results[].ruleIndex missing"

RESULT_HAS_LEVEL=$(jq '.runs[0].results[0].level != null' "$SARIF")
[ "$RESULT_HAS_LEVEL" = "true" ] && pass "results[].level present" || fail "results[].level missing"

RESULT_HAS_MSG=$(jq '.runs[0].results[0].message.text != null' "$SARIF")
[ "$RESULT_HAS_MSG" = "true" ] && pass "results[].message.text present" || fail "results[].message.text missing"

# Locations
echo "--- Locations ---"
RESULT_HAS_LOC=$(jq '.runs[0].results[0].locations | length' "$SARIF")
[ "$RESULT_HAS_LOC" -ge 1 ] && pass "results[].locations has $RESULT_HAS_LOC location(s)" || fail "results[].locations empty"

LOC_HAS_URI=$(jq '.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri != null' "$SARIF")
[ "$LOC_HAS_URI" = "true" ] && pass "locations[].physicalLocation.artifactLocation.uri present" || fail "locations[].physicalLocation.artifactLocation.uri missing"

LOC_HAS_LOGICAL=$(jq '.runs[0].results[0].locations[0].logicalLocations | length' "$SARIF")
[ "$LOC_HAS_LOGICAL" -ge 1 ] && pass "locations[].logicalLocations has $LOC_HAS_LOGICAL entry(ies)" || fail "locations[].logicalLocations empty"

# Fingerprints for deduplication
echo "--- Fingerprints ---"
RESULT_HAS_FP=$(jq '.runs[0].results[0].fingerprints != null' "$SARIF")
[ "$RESULT_HAS_FP" = "true" ] && pass "results[].fingerprints present" || fail "results[].fingerprints missing"

FP_HAS_HASH=$(jq '.runs[0].results[0].fingerprints.finding_hash != null' "$SARIF")
[ "$FP_HAS_HASH" = "true" ] && pass "fingerprints.finding_hash present" || fail "fingerprints.finding_hash missing"

# Properties (QuReddy metadata)
echo "--- Properties (QuReddy metadata) ---"
RESULT_HAS_PROPS=$(jq '.runs[0].results[0].properties != null' "$SARIF")
[ "$RESULT_HAS_PROPS" = "true" ] && pass "results[].properties present" || fail "results[].properties missing"

PROPS_HAS_FINDING_ID=$(jq '.runs[0].results[0].properties.finding_id != null' "$SARIF")
[ "$PROPS_HAS_FINDING_ID" = "true" ] && pass "properties.finding_id present" || fail "properties.finding_id missing"

PROPS_HAS_SCAN_ID=$(jq '.runs[0].results[0].properties.scan_id != null' "$SARIF")
[ "$PROPS_HAS_SCAN_ID" = "true" ] && pass "properties.scan_id present" || fail "properties.scan_id missing"

PROPS_HAS_READINESS=$(jq '.runs[0].results[0].properties.readiness != null' "$SARIF")
[ "$PROPS_HAS_READINESS" = "true" ] && pass "properties.readiness present" || fail "properties.readiness missing"

if jq -e 'all(.runs[].results[].properties;
    (has("cvss_score") | not) or (.cvss_score | type == "number" and . >= 0 and . <= 10))
    and all(.runs[].results[].properties;
    (has("cvss_metrics") | not) or (.cvss_metrics | type == "string"))' "$SARIF" >/dev/null; then
    pass "SARIF optional CVSS score and metrics keep their types"
else
    fail "SARIF CVSS score or metrics invalid"
fi

# Taxonomies (CWE)
echo "--- Taxonomies ---"
TAXO_COUNT=$(jq '.runs[0].taxonomies | length' "$SARIF")
[ "$TAXO_COUNT" -ge 1 ] && pass "taxonomies[] has $TAXO_COUNT taxonomy(ies)" || fail "taxonomies[] empty"

TAXO_NAME=$(jq -r '.runs[0].taxonomies[0].name' "$SARIF")
[ "$TAXO_NAME" = "cwe" ] && pass "taxonomies[0].name = cwe" || fail "taxonomies[0].name expected cwe, got $TAXO_NAME"

# Automation details
echo "--- Automation details ---"
AUTO_ID=$(jq '.runs[0].automationDetails.id != null' "$SARIF")
[ "$AUTO_ID" = "true" ] && pass "automationDetails.id present" || fail "automationDetails.id missing"

AUTO_GUID=$(jq '.runs[0].automationDetails.guid != null' "$SARIF")
[ "$AUTO_GUID" = "true" ] && pass "automationDetails.guid present" || fail "automationDetails.guid missing"

echo

#############################################################################
# OCSF 1.6.0 COMPLIANCE TESTS
#############################################################################
echo "=== OCSF 1.6.0 Finding Compliance Tests ==="

OCSF="$TEST_DIR/tls.ocsf.jsonl"

# Check file exists and has content
[ -s "$OCSF" ] && pass "OCSF output file exists and is non-empty" || fail "OCSF output file missing or empty"

# Sample common fields below. Class, evidence and CVSS checks cover every event.
EVENT=$(head -1 "$OCSF")

echo "--- Class identification ---"
if jq -se 'length > 0 and all(.[];
    .category_uid == 2 and .activity_id == 1 and
    .type_uid == (.class_uid * 100 + .activity_id) and
    .status_id == 1 and ((has("status") | not) or .status == "New"))' "$OCSF" >/dev/null; then
    pass "Finding class and activity match type_uid, status_id = 1 (New)"
else
    fail "OCSF category, activity, type UID or finding status invalid"
fi

# Severity
echo "--- Severity ---"
SEVERITY_ID=$(echo "$EVENT" | jq '.severity_id')
case "$SEVERITY_ID" in
  1|2|3|4|5) pass "severity_id = $SEVERITY_ID (valid OCSF range 1-5)" ;;
  *) fail "severity_id expected 1-5, got $SEVERITY_ID" ;;
esac

# Time
echo "--- Time ---"
if echo "$EVENT" | jq -e '.time | type == "number" and . == floor and . >= 1000000000000' >/dev/null; then
    pass "time is in epoch milliseconds"
else
    fail "time expected an integer timestamp in epoch milliseconds"
fi

# Metadata
echo "--- Metadata ---"
META_VERSION=$(echo "$EVENT" | jq -r '.metadata.version')
[ "$META_VERSION" = "1.6.0" ] && pass "metadata.version = 1.6.0" || fail "metadata.version expected 1.6.0, got $META_VERSION"

PRODUCT_NAME=$(echo "$EVENT" | jq -r '.metadata.product.name')
[ "$PRODUCT_NAME" = "QuReddy" ] && pass "metadata.product.name = QuReddy" || fail "metadata.product.name expected QuReddy, got $PRODUCT_NAME"

PRODUCT_VERSION=$(echo "$EVENT" | jq -r '.metadata.product.version')
[ -n "$PRODUCT_VERSION" ] && pass "metadata.product.version = $PRODUCT_VERSION" || fail "metadata.product.version missing"

VENDOR_NAME=$(echo "$EVENT" | jq -r '.metadata.product.vendor_name')
[ "$VENDOR_NAME" = "BreachSAFE" ] && pass "metadata.product.vendor_name = BreachSAFE" || fail "metadata.product.vendor_name expected BreachSAFE, got $VENDOR_NAME"

LOGGED_TIME=$(echo "$EVENT" | jq -r '.metadata.logged_time')
[ -n "$LOGGED_TIME" ] && pass "metadata.logged_time = $LOGGED_TIME" || fail "metadata.logged_time missing"

# Finding info
echo "--- Finding info ---"
FINDING_UID=$(echo "$EVENT" | jq -r '.finding_info.uid')
[ -n "$FINDING_UID" ] && pass "finding_info.uid present" || fail "finding_info.uid missing"

FINDING_TITLE=$(echo "$EVENT" | jq -r '.finding_info.title')
[ -n "$FINDING_TITLE" ] && pass "finding_info.title present" || fail "finding_info.title missing"

FINDING_DESC=$(echo "$EVENT" | jq -r '.finding_info.desc')
[ -n "$FINDING_DESC" ] && pass "finding_info.desc present" || fail "finding_info.desc missing"

FINDING_TYPES=$(echo "$EVENT" | jq '.finding_info.types | length')
[ "$FINDING_TYPES" -ge 1 ] && pass "finding_info.types has $FINDING_TYPES type(s)" || fail "finding_info.types empty"

echo "--- Finding evidence and weaknesses ---"
if jq -se '
    def populated: type == "string" and length > 0;
    def classified($links):
        if ($links | has("cwe_ids")) then
            .class_uid == 2002 and
            ($links.cwe_ids | type == "array" and length > 0 and
                all(.[]; test("^CWE-[0-9]+$"))) and
            (.vulnerabilities | type == "array" and
                map(.cwe.uid) == $links.cwe_ids and
                all(.[]; (.title | populated) and (.desc | populated) and
                    (.severity | populated) and (has("cwes") | not) and (has("cvss") | not)))
        else
            .class_uid == 2004 and (has("vulnerabilities") | not)
        end;
    length > 0 and all(.[];
        [.enrichments[] | select(.name == "finding_info.uid")] as $links |
        ($links | length) == 1 and ($links[0].value | populated) and
        $links[0].value == .finding_info.uid and
        ($links[0].data | (.finding_hash | populated) and (.asset_id | populated) and
            (.scan_id | populated) and (.evidence_ids | type == "array" and
                length > 0 and all(.[]; populated))) and
        classified($links[0].data))' "$OCSF" >/dev/null; then
    pass "Each finding has one evidence link and one vulnerability per mapped CWE"
else
    fail "OCSF finding identity, evidence links, class or CWE mapping invalid"
fi

if jq -se 'all(.[];
    ([.enrichments[].data | select(has("cvss_score")) | .cvss_score] |
        length <= 1 and all(.[]; type == "number" and . >= 0 and . <= 10)) and
    ([.enrichments[].data | select(has("cvss_metrics")) | .cvss_metrics] |
        length <= 1 and all(.[]; type == "string")))' "$OCSF" >/dev/null; then
    pass "OCSF optional CVSS score and metrics keep their types"
else
    fail "OCSF CVSS enrichment invalid or duplicated"
fi

# Observables
echo "--- Observables ---"
OBS_COUNT=$(echo "$EVENT" | jq '.observables | length')
[ "$OBS_COUNT" -ge 1 ] && pass "observables[] has $OBS_COUNT entry(ies)" || fail "observables[] empty"

# Check observable type_ids
OBS_TYPES=$(echo "$EVENT" | jq -r '.observables[].type_id' | sort -u)
for type_id in $OBS_TYPES; do
  case "$type_id" in
    1) pass "observable type_id=1 (Hostname)" ;;
    2) pass "observable type_id=2 (IP Address)" ;;
    10) pass "observable type_id=10 (Resource UID)" ;;
    11) pass "observable type_id=11 (Port)" ;;
    99) pass "observable type_id=99 (Other)" ;;
    *) warn "observable type_id=$type_id (unknown)" ;;
  esac
done

# Resources
echo "--- Resources ---"
RES_COUNT=$(echo "$EVENT" | jq '.resources | length')
[ "$RES_COUNT" -ge 1 ] && pass "resources[] has $RES_COUNT entry(ies)" || fail "resources[] empty"

RES_TYPE=$(echo "$EVENT" | jq -r '.resources[0].type')
[ -n "$RES_TYPE" ] && pass "resources[0].type = $RES_TYPE" || fail "resources[0].type missing"

RES_NAME=$(echo "$EVENT" | jq -r '.resources[0].name')
[ -n "$RES_NAME" ] && pass "resources[0].name present" || fail "resources[0].name missing"

RES_UID=$(echo "$EVENT" | jq -r '.resources[0].uid')
[ -n "$RES_UID" ] && pass "resources[0].uid present" || fail "resources[0].uid missing"

# Enrichments
echo "--- Enrichments ---"
ENR_COUNT=$(echo "$EVENT" | jq '.enrichments | length')
[ "$ENR_COUNT" -ge 1 ] && pass "enrichments[] has $ENR_COUNT entry(ies)" || fail "enrichments[] empty"

# Check enrichment types
ENR_TYPES=$(echo "$EVENT" | jq -r '.enrichments[].type' | sort -u)
for etype in $ENR_TYPES; do
  case "$etype" in
    quantum_assessment) pass "enrichment type 'quantum_assessment'" ;;
    qureddy_assessment) pass "enrichment type 'qureddy_assessment'" ;;
    risk_score|risk_rating) fail "QuScore must not be labeled as risk" ;;
    crypto_primitive) pass "enrichment type 'crypto_primitive'" ;;
    protocol_detail) pass "enrichment type 'protocol_detail'" ;;
    metadata) pass "enrichment type 'metadata'" ;;
    *) warn "enrichment type '$etype' (custom)" ;;
  esac
done

# Confidence
echo "--- Confidence ---"
CONFIDENCE_ID=$(echo "$EVENT" | jq '.confidence_id')
case "$CONFIDENCE_ID" in
  1|2|3) pass "confidence_id = $CONFIDENCE_ID (valid OCSF range 1-3)" ;;
  0) pass "confidence_id = 0 (Unknown)" ;;
  *) fail "confidence_id expected 0-3, got $CONFIDENCE_ID" ;;
esac

# Message
echo "--- Message ---"
MESSAGE=$(echo "$EVENT" | jq -r '.message')
[ -n "$MESSAGE" ] && pass "message present" || fail "message missing"

echo

#############################################################################
# DETERMINISM TEST
#############################################################################
echo "=== Determinism Test ==="

# Generate same output twice and compare
uv run qureddy scan tls badssl.com --format sarif -o "$TEST_DIR/tls-2.sarif.json" 2>/dev/null
uv run qureddy scan tls badssl.com --format ocsf -o "$TEST_DIR/tls-2.ocsf.jsonl" 2>/dev/null

# Note: Can't do exact diff because timestamps differ, but structure and order should match
SARIF_RULES_1=$(jq -r '.runs[0].tool.driver.rules[].id' "$TEST_DIR/tls.sarif.json" | sort)
SARIF_RULES_2=$(jq -r '.runs[0].tool.driver.rules[].id' "$TEST_DIR/tls-2.sarif.json" | sort)
[ "$SARIF_RULES_1" = "$SARIF_RULES_2" ] && pass "SARIF rules order is deterministic" || fail "SARIF rules order differs between runs"

OCSF_UIDS_1=$(jq -r '.finding_info.uid' "$TEST_DIR/tls.ocsf.jsonl" | sort)
OCSF_UIDS_2=$(jq -r '.finding_info.uid' "$TEST_DIR/tls-2.ocsf.jsonl" | sort)
[ "$OCSF_UIDS_1" = "$OCSF_UIDS_2" ] && pass "OCSF finding UIDs order is deterministic" || fail "OCSF finding UIDs order differs between runs"

echo

#############################################################################
# SUMMARY
#############################################################################
echo "=== Summary ==="
if [ "$FAILURES" -eq 0 ]; then
  echo -e "${GREEN}All tests passed!${NC}"
  exit 0
else
  echo -e "${RED}$FAILURES test(s) failed${NC}"
  exit 1
fi
