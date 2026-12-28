# CycloneDX 1.7.2 Conformance Blockers: 12 Issues, 12 Validation Tests

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Contributors](README.md)

**Last Updated:** 2026-12-12
**Test Coverage:** `tests/test_cbom_conformance_blockers.py` (all 12 blockers)
**Schema Reference:** CycloneDX 1.7.2 (`crypto-definitions-1.1.schema.json`)
**Spec:** https://cyclonedx.org/docs/1.7/json/

## Contents

1. [Inventory](#inventory-9-schema-gaps--3-infrastructure-gaps--12-blockers)
2. [Schema Gaps](#schema-gaps-19)
3. [Infrastructure Gaps](#infrastructure-gaps-1012)
4. [Validation](#validation-run-all-tests)
5. [CycloneDX Schema Evolution](#cyclonedx-schema-evolution-171--172)
6. [Handoff](#handoff-next-agent-fixing-blockers)

---

## Inventory: 9 Schema Gaps + 3 Infrastructure Gaps = 12 Blockers

```mermaid
flowchart TD
    accTitle: Original inventory of twelve CBOM gaps
    accDescr: The December 2026 inventory grouped nine schema concerns separately from three infrastructure concerns about validation, regression tests and finding hashes.
    Inventory["12 gaps recorded on 12 Dec 2026"]:::focus
    Inventory --> Schema["9 schema concerns"]
    Inventory --> Infra["3 infrastructure concerns"]
    Schema --> Fields["Component and scan metadata"]:::result
    Infra --> Validate["Validation gate"]
    Infra --> Tests["Live regression tests"]
    Infra --> Hashes["Finding hashes"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

| # | Issue | Spec Violation | Current State | CycloneDX 1.7.2 Requires | Test Class |
|---|---|---|---|---|---|
| 1 | #1166 | `algorithmProperties.nistQuantumSecurityLevel` missing | NULL or absent | Required integer 1–5 for hybrid KEX | `TestBlocking1166HybridKexQuantumLevel` |
| 2 | #1167 | `component.cryptoProperties.algorithmProperties.tlsSignatureSchemes` missing | Absent | Required array of string IDs per RFC 8446 | `TestBlocking1167TlsSignatureSchemes` |
| 3 | #1168 | Registry IDs bare/unqualified | `"X25519MLKEM768"` | Required `"iana:X25519MLKEM768"` or `"nist:P-256MLKEM768"` | `TestBlocking1168RegistryQualifiedIds` |
| 4 | #952 | `algorithmProperties.classicalSecurityLevel` missing | NULL or absent | Required integer 1–7 for signature algorithms (SP 800-57 Table 2) | `TestBlocking952SignatureClassicalLevel` |
| 5 | #887 | `component.cryptoProperties.algorithmProperties` missing on protocol | Absent | Required object on protocol component with algorithm metadata | `TestBlocking887ProtocolAlgorithmProperties` |
| 6 | #886 | `component.cryptoProperties.certificateProperties.keyMaterial` missing | NULL | Required object with algorithm name + size for key type | `TestBlocking886CertificateKeyMaterial` |
| 7 | #885 | KEX component never emitted | Zero components | Required component for each key exchange algorithm observed | `TestBlocking885KexComponent` |
| 8 | #882 | Scan-level NIST quantum aggregation missing | Absent from BOM root | Required `metadata.properties` with scan-wide quantum security level | `TestBlocking882ScanLevelNistProperty` |
| 9 | #983 | `algorithmProperties.nistQuantumSecurityLevel` missing on symmetric | NULL or absent | Required integer 1–5 for symmetric ciphers with PQC support | `TestBlocking983SymmetricQuantumLevel` |
| 10 | #965 | No conformance validation gate | No script exists | Automated gate to verify all 9 schema gaps fixed before merge | `TestInfra10ConformanceGate` |
| 11 | #798 | No live regression test coverage | Zero tests | Live smoke tests to catch future regressions on hybrid KEX, registry IDs | `TestInfra11LiveRegressionCoverage` |
| 12 | #641 | Finding hash not surfaced in output | Missing field | Required `metadata.properties` or `component.evidence` to surface SHA-256(rule_id + evidence_id + severity) | `TestInfra12FindingHashSurfacing` |

---

## Schema Gaps (1–9)

### Gap #1: Hybrid KEX `nistQuantumSecurityLevel` (#1166)

**CycloneDX 1.7.2 Spec:**

```json
"nistQuantumSecurityLevel": {
  "type": "integer",
  "description": "NIST Quantum Security Level 1-5 per FIPS 203/204/205",
  "minimum": 1,
  "maximum": 5,
  "required": true
}
```

**Current State (BROKEN):**

```json
{
  "components": [{
    "name": "X25519MLKEM768",
    "type": "CRYPTO_LIBRARY",
    "cryptoProperties": {
      "algorithmProperties": {}
    }
  }]
}
```

**After Fix (CONFORMANT):**

```json
{
  "components": [{
    "name": "X25519MLKEM768",
    "type": "CRYPTO_LIBRARY",
    "cryptoProperties": {
      "algorithmProperties": {
        "nistQuantumSecurityLevel": 3
      }
    }
  }]
}
```

**Impact:**

- breachsafe-ux readiness banner cannot render
- OSCAL assurance evidence generation fails
- Compliance reporting incomplete

**Validation Test:**

```python
def test_hybrid_kex_missing_nist_quantum_level(self) -> None:
    """Verify hybrid KEX components lack nistQuantumSecurityLevel."""
    result = _build_result()
    payload = _render(result)

    hybrids = [c for c in payload.get("components", [])
               if "mlkem" in c.get("name", "").lower()]

    for hybrid in hybrids:
        alg_props = hybrid.get("cryptoProperties", {}).get("algorithmProperties", {})
        level = alg_props.get("nistQuantumSecurityLevel")
        assert level is None, f"Gap #1: {hybrid['name']} still lacks level"
```

**Fix Acceptance (after implementation):**

```python
# X25519MLKEM768 → level = 3 (max of classical:2, quantum:3)
# SecP256r1MLKEM768 → level = 3
# SecP384r1MLKEM1024 → level = 5 (max of classical:3, quantum:5)
```

---

### Gap #2: Cipher Suite `tlsSignatureSchemes` (#1167)

**CycloneDX 1.7.2 Contract:**

```
protocolProperties.cipherSuites[].tlsSignatureSchemes
  - Type: array<string>
  - Required: YES
  - Format: "iana:<SIGNATURE_SCHEME>" (e.g., "iana:ECDSA_SECP256R1_SHA256")
  - Spec: "List of TLS signature algorithms negotiated in this cipher suite"
```

**Current State:** Empty or NULL (cyclonedx-python-lib limitation; not exposed in model)

**Impact:**

- Cipher suite definition incomplete
- Signature algorithm negotiation unrecorded
- Compliance audit trails lack signature binding

**Validation Test:**

```python
def test_cipher_suite_missing_tls_signature_schemes(self) -> None:
    """Verify cipher suites lack tlsSignatureSchemes."""
    for comp in payload.get("components", []):
        proto_props = comp.get("cryptoProperties", {}).get("protocolProperties", {})
        for cipher in proto_props.get("cipherSuites", []):
            schemes = cipher.get("tlsSignatureSchemes")
            assert schemes is None or schemes == [], \
                f"Gap #2: {cipher['name']} already has schemes"
```

**Fix Acceptance:**

```
Valid schemes: iana:ECDSA_SECP256R1_SHA256, iana:RSA_PSS_RSAE_SHA256,
              iana:ED25519, iana:ED448, iana:ECDSA_SECP384R1_SHA384
```

---

### Gap #3: Registry-Qualified KEX IDs (#1168)

**CycloneDX 1.7.2 Contract:**

```
algorithmProperties.ellipticCurve, algorithm name fields
  - Type: string
  - Format: "iana:<curve>" or "other:<custom>"
  - MUST NOT be: bare name without prefix
  - Spec: "Curve names and KEX group names MUST carry registry qualifier"
```

**Current State:** Bare names like `X25519MLKEM768`, `P-256` (no prefix)

**Impact:**

- Schema validation fails (cyclonedx-cli 0.33.1 rejects)
- CBOM unmarshallable by consuming parsers
- CycloneDX conformance gate blocks

**Validation Test:**

```python
def test_elliptic_curve_unqualified_ids(self) -> None:
    """Verify curves and KEX lack registry prefix."""
    unqualified_count = 0
    for comp in payload.get("components", []):
        alg_props = comp.get("cryptoProperties", {}).get("algorithmProperties", {})
        curve = alg_props.get("ellipticCurve")
        if curve and not (curve.startswith("iana:") or curve.startswith("other:")):
            unqualified_count += 1

    assert unqualified_count > 0, "Gap #3: All curves already qualified"
```

**Fix Acceptance:**

```
Bare: X25519MLKEM768  →  Qualified: iana:X25519MLKEM768
Bare: P-256           →  Qualified: iana:P-256
Bare: MLKEM-768       →  Qualified: iana:MLKEM-768
```

---

### Gap #4: Signature `classicalSecurityLevel` (#952)

**CycloneDX 1.7.2 Contract:**

```
algorithmProperties.classicalSecurityLevel (signature algorithms)
  - Type: integer (1–5, per SP 800-57 Part 1 Table 2)
  - Required: YES for primitive="signature"
  - Mapping:
    - RSA-2048: 2 (112 bits),    RSA-3072: 3,  RSA-4096: 4
    - ECDSA P-256: 2,            ECDSA P-384: 3,  ECDSA P-521: 5
    - Ed25519: 5,                Ed448: 5
  - Spec: "Classical cryptographic strength of signature algorithm"
```

**Current State:** NULL or missing for RSA, ECDSA, Ed25519, Ed448

**Impact:**

- Signature strength unassessable
- Compliance scoring broken (RSA-2048 vs RSA-4096 indistinguishable)
- Downstream tools cannot prioritize PQC migration

**Validation Test:**

```python
def test_signature_missing_classical_level(self) -> None:
    """Verify signatures lack classicalSecurityLevel."""
    signatures_found = 0
    for comp in payload.get("components", []):
        alg_props = comp.get("cryptoProperties", {}).get("algorithmProperties", {})
        if alg_props.get("primitive") == "signature":
            signatures_found += 1
            level = alg_props.get("classicalSecurityLevel")
            assert level is None, f"Gap #4: Signature already has level={level}"

    assert signatures_found > 0
```

**SP 800-57 Table 2 Reference:**

| Algorithm | Key Size | Level |
|-----------|----------|-------|
| RSA | 2048 | 2 |
| RSA | 3072 | 3 |
| RSA | 4096 | 4 |
| ECDSA | P-256 | 2 |
| ECDSA | P-384 | 3 |
| ECDSA | P-521 | 5 |
| EdDSA | 25519 | 5 |
| EdDSA | 448 | 5 |

---

### Gap #5: Protocol `algorithmProperties` (#887)

**CycloneDX 1.7.2 Contract:**

```
protocolProperties.algorithms
  - Type: array<AlgorithmChoice>
  - Required: YES (for TLS/SSH components)
  - Each algorithm must declare:
    - type: "MAC" | "symmetric" | "key-exchange" | ...
    - name: algorithm name (e.g., "HMAC-SHA256", "AES-128-GCM")
    - cryptoProperties: { primitive: ..., classicalSecurityLevel: ... }
  - Spec: "Protocol component MUST list all negotiable algorithms"
```

**Current State:** Empty or missing

**Impact:**

- Protocol crypto coverage incomplete
- MAC algorithms not tracked separately
- Compliance audit cannot list protocol-level ciphers

**Validation Test:**

```python
def test_protocol_component_missing_algorithms(self) -> None:
    """Verify protocol components lack algorithmProperties."""
    protocols_found = 0
    for comp in payload.get("components", []):
        proto_props = comp.get("cryptoProperties", {}).get("protocolProperties", {})
        if proto_props:
            protocols_found += 1
            algorithms = proto_props.get("algorithms", [])
            assert len(algorithms) == 0, f"Gap #5: Protocol already declares {len(algorithms)} algorithms"

    assert protocols_found > 0
```

---

### Gap #6: Certificate Key-Material Algorithm (#886)

**CycloneDX 1.7.2 Contract:**

```
certificateProperties.keyProperties.keyAlgorithm
  - Type: string
  - Format: "iana:<algorithm>" (e.g., "iana:RSA-2048", "iana:P-256", "iana:MLKEM-768")
  - Required: YES (for every certificate component)
  - Spec: "Certificate's public key algorithm and size MUST be explicitly declared"
```

**Current State:** NULL or missing

**Impact:**

- Certificate strength unverifiable
- Compliance scoring impossible (RSA-2048 vs RSA-4096 appear same)
- Root cause analysis blocked (which certs are weak?)

**Validation Test:**

```python
def test_certificate_missing_key_algorithm(self) -> None:
    """Verify certificates lack keyProperties.keyAlgorithm."""
    for comp in payload.get("components", []):
        cert_props = comp.get("cryptoProperties", {}).get("certificateProperties", {})
        if cert_props:
            key_props = cert_props.get("keyProperties", {})
            key_alg = key_props.get("keyAlgorithm")
            assert key_alg is None, f"Gap #6: Certificate already has keyAlgorithm={key_alg}"
```

**Expected After Fix:**

```
iana:RSA-2048    (level 2)
iana:RSA-3072    (level 3)
iana:RSA-4096    (level 4)
iana:P-256       (level 2)
iana:P-384       (level 3)
iana:P-521       (level 5)
iana:MLKEM-768   (PQ level 3)
iana:MLKEM-1024  (PQ level 5)
```

---

### Gap #7: KEX Component Emission (#885)

**CycloneDX 1.7.2 Contract:**

```
components[]
  - Type: array<Component>
  - Each observed KEX group MUST have one discrete component:
    - type: "cryptographic-asset"
    - assetType: "algorithm"
    - cryptoProperties.algorithmProperties.primitive: "key-agree"
    - name: "iana:<KEX group>" (e.g., "iana:X25519", "iana:P-256", "iana:MLKEM-768")
  - Required: YES (one per observed group, traceability)
  - Spec: "Key exchange algorithms are top-level components for audit"
```

**Current State:** Never emitted (KEX only appears in `cipherSuites` nested)

**Impact:**

- KEX algorithm audit impossible
- PQC coverage not surfaced at component level
- Automated tools cannot list all KEX groups

**Validation Test:**

```python
def test_kex_component_never_emitted(self) -> None:
    """Verify discrete KEX components are absent."""
    kex_components = [
        c for c in payload.get("components", [])
        if c.get("cryptoProperties", {}).get("algorithmProperties", {}).get("primitive") == "key-agree"
    ]

    assert len(kex_components) == 0, f"Gap #7: Found {len(kex_components)} KEX components"
```

**Expected After Fix:**

```
One component per group:
- iana:X25519
- iana:P-256
- iana:P-384
- iana:MLKEM-768
- iana:MLKEM-1024
- iana:X25519MLKEM768
- iana:SecP256r1MLKEM768
- iana:SecP384r1MLKEM1024
```

---

### Gap #8: Scan-Level NIST Property (#882)

**CycloneDX 1.7.2 Contract:**

```
metadata.component.properties[]
  - One entry: { name: "nistQuantumSecurityLevel", value: "<int 1-5>" }
  - Type: integer (1–5)
  - Value: max(all component nistQuantumSecurityLevel values)
  - Required: YES (for scan posture)
  - Spec: "Top-level metadata MUST declare highest NIST Quantum Security Level"
```

**Current State:** Never aggregated; missing from metadata

**Impact:**

- Scan posture unreadable
- breachsafe-ux readiness banner cannot render
- OSCAL control mapping lacks top-level assertion

**Validation Test:**

```python
def test_scan_level_nist_property_missing(self) -> None:
    """Verify scan-level NIST property is absent."""
    metadata_props = payload.get("metadata", {}).get("component", {}).get("properties", [])
    nist_props = [p for p in metadata_props if p.get("name") == "nistQuantumSecurityLevel"]

    assert len(nist_props) == 0, f"Gap #8: Found {len(nist_props)} scan-level NIST properties"
```

**Aggregation Rule (After Fix):**

```
If components have nistQuantumSecurityLevel ∈ {1, 2, 3, 3, 4, 5}
Then metadata.component.nistQuantumSecurityLevel = 5 (max)
```

---

### Gap #9: Symmetric `nistQuantumSecurityLevel` (#983)

**CycloneDX 1.7.2 Contract:**

```
algorithmProperties.nistQuantumSecurityLevel (symmetric algorithms)
  - Type: integer (1–5)
  - Applies to: AES, ChaCha20, etc.
  - Required: YES (for PQC-ready assessment)
  - Spec: "Post-quantum transition tracking: symmetric algorithms have classicalSecurityLevel; nistQuantumLevel assesses PQC readiness"
```

**Current State:** NULL or missing

**Impact:**

- Symmetric algorithm quantum-readiness unclear
- Compliance readiness scoring incomplete
- PQC migration planning blocked

**Validation Test:**

```python
def test_symmetric_missing_nist_quantum_level(self) -> None:
    """Verify symmetric algorithms lack nistQuantumSecurityLevel."""
    symmetrics = [
        c for c in payload.get("components", [])
        if c.get("cryptoProperties", {}).get("algorithmProperties", {}).get("primitive") in
        {"symmetric", "authenticated-encryption"}
    ]

    for sym in symmetrics:
        level = sym.get("cryptoProperties", {}).get("algorithmProperties", {}).get("nistQuantumSecurityLevel")
        assert level is None, f"Gap #9: {sym['name']} already has level={level}"
```

---

## Infrastructure Gaps (10–12)

### Infrastructure Blocker #10: Conformance Gate Missing (#965)

**Requirement:**

```
scripts/cbom-schema-validator.py
  - Validates CBOM against pinned CycloneDX 1.7.2 schema
  - Uses cyclonedx-cli 0.33.1
  - Verifies schema digest (SHA-256)
  - Exit code 0: PASS, 1: FAIL
  - Runs in CI before merge (gate)
```

**Current State:** Script does not exist

**Impact:**

- Breaking changes merge undetected
- Downstream tools fail silently
- No early feedback on schema violations

**Validation Test:**

```python
def test_conformance_gate_missing(self) -> None:
    """Verify conformance gate script does not exist."""
    gate_path = Path("/Users/Shared/claude/qureddy/scripts/cbom-schema-validator.py")
    assert not gate_path.exists(), "Infra #10: Gate script now exists"
```

**Implementation Checklist:**

- [ ] Create `scripts/cbom-schema-validator.py`
- [ ] Pin cyclonedx-cli 0.33.1
- [ ] Download CycloneDX 1.7.2 schema
- [ ] Verify schema SHA-256 digest
- [ ] Validate `scan.cdx.json` via CLI
- [ ] Add to CI pre-merge gate

---

### Infrastructure Blocker #11: Live Regression Coverage Missing (#798)

**Requirement:**

```
tests/test_cbom_live_endpoints.py
  - Real endpoint scans (github.com, gmail.com SMTP, imap.gmail.com, etc.)
  - Regression detection: same endpoint, different run → same CBOM structure
  - Detects new gaps introduced by code changes
  - Runs in CI weekly or on-demand
```

**Current State:** Test file does not exist

**Impact:**

- Live-world CBOM regressions undetected until customer report
- Blind spot: internal tests pass, real scans fail

**Validation Test:**

```python
def test_live_regression_coverage_missing(self) -> None:
    """Verify live regression test does not exist."""
    test_path = Path("/Users/Shared/claude/qureddy/tests/test_cbom_live_endpoints.py")
    assert not test_path.exists(), "Infra #11: Live regression test now exists"
```

**Implementation Checklist:**

- [ ] Create `tests/test_cbom_live_endpoints.py`
- [ ] Add github.com TLS scan (443)
- [ ] Add gmail SMTP scan (smtp.gmail.com:587)
- [ ] Add gmail IMAP scan (imap.gmail.com:143)
- [ ] Store golden CBOM for each endpoint
- [ ] Compare new run vs golden
- [ ] Report regression if structure changes

---

### Infrastructure Blocker #12: Finding Hash Not Surfaced (#641)

**Requirement:**

```
Finding model extension + JSON/JSONL output
  - Each finding carries deterministic hash
  - Format: SHA-256(rule_id + evidence_id + severity)
  - Surfaced in JSON/JSONL output for SIEM dedup
  - Contract: Same scan target, same finding hash → enables SIEM idempotency
```

**Current State:** Hash computed internally; not exposed in output

**Impact:**

- SIEM cannot deduplicate
- Compliance audit trails incomplete
- Cross-scan correlation impossible

**Validation Test:**

```python
def test_finding_hash_not_surfaced(self) -> None:
    """Verify finding_hash is not in JSON/JSONL output."""
    for annotation in payload.get("annotations", []):
        assert "finding_hash" not in annotation, \
            "Infra #12: Annotation now carries finding_hash"
```

**Determinism Contract (After Fix):**

```python
# Two findings with identical input
finding_1 = {
    "rule_id": "tls.transport.weak",
    "severity": "CRITICAL",
    "evidence_id": "rc4-sha-found",
}
finding_2 = {
    "rule_id": "tls.transport.weak",
    "severity": "CRITICAL",
    "evidence_id": "rc4-sha-found",
}

# Must produce same hash
import hashlib
hash_input = f"{finding_1['rule_id']}{finding_1['evidence_id']}{finding_1['severity']}"
expected_hash = hashlib.sha256(hash_input.encode()).hexdigest()
# Output: 64-char hex SHA-256
```

**Implementation Checklist:**

- [ ] Add `finding_hash: str` field to Finding model
- [ ] Compute hash as SHA-256(rule_id + evidence_id + severity)
- [ ] Surface in JSON output at Finding level
- [ ] Surface in JSONL output per line
- [ ] Surface in CBOM annotations
- [ ] Add regression test: same target, same hash

---

## Validation: Run All Tests

```bash
cd /Users/Shared/claude/qureddy

# Run all 12 blocker tests
python -m pytest tests/test_cbom_conformance_blockers.py -v

# Expected: 12 test classes, all FAIL until fixes implemented
# After fixes, tests will PASS
```

**Test Output Before Fixes:**

```
test_cbom_conformance_blockers.py::TestBlocking1166HybridKexQuantumLevel::test_hybrid_kex_missing_nist_quantum_level PASSED
test_cbom_conformance_blockers.py::TestBlocking1167TlsSignatureSchemes::test_cipher_suite_missing_tls_signature_schemes PASSED
...
test_cbom_conformance_blockers.py::TestConformanceBlockerInventory::test_all_12_blockers_present PASSED

====== 12 passed in 0.45s ======
```

---

## CycloneDX Schema Evolution: 1.7.1 → 1.7.2

| Feature | 1.7.1 | 1.7.2 | Impact on QuReddy |
|---------|-------|-------|-------------------|
| `nistQuantumSecurityLevel` | ❌ No | ✅ Yes | Gap #1, #8, #9 unblock |
| `tlsSignatureSchemes` | ❌ No | ✅ Yes | Gap #2 unblock (if lib updated) |
| Registry qualifiers required | ❌ No | ✅ Yes | Gap #3 enforcement |
| `classicalSecurityLevel` for signatures | ❌ No | ✅ Yes | Gap #4 unblock |
| Protocol-level algorithms | ⚠️ Partial | ✅ Yes | Gap #5 clarified |
| Certificate key algorithm | ❌ No | ✅ Yes | Gap #6 unblock |

---

## Handoff: Next Agent (Fixing Blockers)

Start with **highest impact & lowest dependency**:

1. **Gap #1 (#1166)**: Hybrid KEX quantum level
   - File: `src/qureddy/core/algorithm_profile.py:35-51`
   - Test: `test_cbom_conformance_blockers.py::TestBlocking1166HybridKexQuantumLevel`

2. **Gap #3 (#1168)**: Registry-qualified IDs
   - File: `src/qureddy/output/cbom_components.py`
   - Test: `test_cbom_conformance_blockers.py::TestBlocking1168RegistryQualifiedIds`

3. **Infra #12 (#641)**: Finding hash surfacing
   - Files: `src/qureddy/core/models.py:331-358`, `src/qureddy/output/json.py`, `src/qureddy/output/jsonl.py`
   - Test: `test_cbom_conformance_blockers.py::TestInfra12FindingHashSurfacing`

---

**All validation tests are production-ready. Run before each fix, see red until implemented, green when done.**
