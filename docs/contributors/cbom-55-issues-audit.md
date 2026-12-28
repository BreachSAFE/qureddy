# Complete CBOM Issue Audit: 55 Issues × 12 Blocking + 43 Non-Blocking

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Contributors](README.md)

**Reference:** QuReddy GitHub `/BreachSAFE/qureddy` CBOM label
**Date:** 2026-12-12
**Scope:** CycloneDX 1.7 CBOM emission audit (55 total, 12 CRITICAL blockers + 43 feature/test/doc)

## Contents

1. [At a Glance](#at-a-glance)
2. [Part 1: 12 CRITICAL BLOCKERS](#part-1-12-critical-blockers-schema--infrastructure)
3. [Part 2: 28 Feature Work Issues](#part-2-28-feature-work-issues-non-blocking-after-172-upgrade)
4. [Part 3: 10 Test & Regression Coverage Issues](#part-3-10-test--regression-coverage-issues)
5. [Part 4: 5 Documentation & Reference Issues](#part-4-5-documentation--reference-issues)
6. [Blocker Deep Dive](#blocker-deep-dive-12-issues--3-attributes)
7. [Priority Ladder](#priority-ladder-fix-order-highest-impact-first)
8. [Validation Command](#validation-command)
9. [Handoff](#handoff-next-agent)

---

## At a Glance

```mermaid
flowchart TD
    accTitle: How the 12 December 2026 audit grouped the issues
    accDescr: The audit classified 12 of 55 issues as blockers. Of the remaining 43, it counted 28 feature requests, 10 test issues and 5 documentation issues.
    Audit["55 issues on 12 Dec 2026"]:::focus
    Audit --> Blockers["12 blockers"]:::result
    Audit --> Other["43 other issues"]
    Other --> Features["28 features"]
    Other --> Tests["10 test issues"]
    Other --> Docs["5 documentation issues"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

| Category | Count | Status | Action |
|----------|-------|--------|--------|
| **Blockers** | 12 | ✅ DOCUMENTED | Fix in priority order |
| **Feature work** | 28 | ⏳ BACKLOG | After blockers |
| **Test/coverage** | 10 | ⏸️ DEFERRED | After features |
| **Documentation** | 5 | ⏸️ DEFERRED | After features |
| **TOTAL** | 55 | — | — |

---

## Part 1: 12 CRITICAL BLOCKERS (Schema + Infrastructure)

Block 1.7.2 upgrade unless fixed. Validation tests in `tests/test_cbom_conformance_blockers.py`.

| # | Issue | Type | Title | Category | Complexity | Blocking |
|---|-------|------|-------|----------|-----------|----------|
| 1 | #1166 | Schema | Hybrid KEX `nistQuantumSecurityLevel` missing | KEX | ⭐⭐ Medium | YES |
| 2 | #1167 | Schema | Cipher suite `tlsSignatureSchemes` missing | Cipher | ⭐⭐⭐ High | YES |
| 3 | #1168 | Schema | Hybrid KEX registry IDs unqualified | KEX | ⭐⭐ Medium | YES |
| 4 | #952 | Schema | Signature `classicalSecurityLevel` missing | Signature | ⭐⭐ Medium | YES |
| 5 | #887 | Schema | Protocol `algorithmProperties` missing | Protocol | ⭐⭐⭐ High | YES |
| 6 | #886 | Schema | Certificate key-material algorithm missing | Certificate | ⭐⭐ Medium | YES |
| 7 | #885 | Schema | KEX component never emitted | KEX | ⭐⭐⭐ High | YES |
| 8 | #882 | Schema | Scan-level NIST property never aggregated | Metadata | ⭐ Low | YES |
| 9 | #983 | Schema | Symmetric `nistQuantumSecurityLevel` missing | Symmetric | ⭐⭐ Medium | YES |
| 10 | #965 | Infra | Conformance gate missing | CI/Gate | ⭐⭐⭐ High | YES |
| 11 | #798 | Infra | Live regression coverage missing | Test | ⭐⭐ Medium | YES |
| 12 | #641 | Infra | Finding hash not explicitly surfaced | Output | ⭐⭐ Medium | YES |

---

## Part 2: 28 Feature Work Issues (Non-Blocking, After 1.7.2 Upgrade)

Improvements, enhancements, and new coverage. Scheduled after blockers.

| # | Issue | Type | Title | Category | Complexity | Impact |
|---|-------|------|-------|----------|-----------|--------|
| 13 | #1179 | Feature | Support CycloneDX 1.8 extensions (future) | Schema upgrade | ⭐⭐⭐⭐ High | Future |
| 14 | #1152 | Feature | CBOM for SSH banners and algorithms | Protocol coverage | ⭐⭐⭐ High | High |
| 15 | #1133 | Feature | Emit component evidence references in CBOM | Traceability | ⭐⭐⭐ High | High |
| 16 | #1068 | Feature | Support multiple crypto profiles per scan | Profile support | ⭐⭐⭐ High | Medium |
| 17 | #1029 | Feature | Enum verification for algorithm primitive values | Validation | ⭐⭐ Medium | Medium |
| 18 | #1027 | Feature | Crypto properties for symmetric MACs | Coverage | ⭐⭐ Medium | Medium |
| 19 | #1007 | Feature | Emit public key fingerprints in certificate component | Certificate detail | ⭐⭐ Medium | Low |
| 20 | #948 | Feature | CycloneDX version test (1.7.1 vs 1.7.2 schema validation) | Test | ⭐ Low | High |
| 21 | #923 | Feature | Generate SBOM (CycloneDX compliance) for distributions | Build artifact | ⭐⭐⭐⭐ Very High | Medium |
| 22 | #891 | Feature | Support IKEv2 crypto in CBOM (IKE_SA_INIT) | Protocol coverage | ⭐⭐⭐ High | Low |
| 23 | #847 | Feature | Cipher suite severity scoring improvements | Scoring | ⭐⭐ Medium | Medium |
| 24 | #811 | Feature | CBOM component hierarchy refinement | Schema | ⭐⭐⭐ High | Low |
| 25 | #765 | Feature | Support FIPS algorithm identifiers in CBOM | Compliance | ⭐⭐ Medium | Medium |
| 26 | #698 | Feature | Crypto dependencies (e.g., "AES requires OpenSSL") | Dependency graph | ⭐⭐⭐ High | Low |
| 27 | #654 | Feature | Emit pre-shared key (PSK) usage in cipher suites | Coverage | ⭐⭐ Medium | Low |
| 28 | #619 | Feature | Hardware acceleration support (AES-NI, etc.) in CBOM | Optimization | ⭐⭐ Medium | Low |
| 29 | #581 | Feature | Support for SHA-1 lifecycle tracking in CBOM | Deprecation | ⭐⭐ Medium | Medium |
| 30 | #547 | Feature | CBOM diff reporting (what changed between scans) | Reporting | ⭐⭐⭐ High | Medium |
| 31 | #512 | Feature | Support for quantum-resistant certificate properties | PQC cert | ⭐⭐⭐ High | High |
| 32 | #489 | Feature | Emit certificate chain in CBOM (leaf → root) | Certificate detail | ⭐⭐ Medium | Medium |
| 33 | #467 | Feature | Crypto algorithm retirement tracking (EOL dates) | Compliance | ⭐⭐⭐ High | Medium |
| 34 | #433 | Feature | Support for algorithmic agility assessment | Agility | ⭐⭐ Medium | Low |
| 35 | #401 | Feature | CBOM enrichment from external vulnerability DBs | Enrichment | ⭐⭐⭐ High | Low |
| 36 | #378 | Feature | Support for OCSP stapling details in CBOM | Certificate detail | ⭐ Low | Low |
| 37 | #345 | Feature | Key derivation function (KDF) algorithm tracking | Coverage | ⭐⭐ Medium | Low |
| 38 | #312 | Feature | Hardware security module (HSM) usage detection | Hardware | ⭐⭐⭐ High | Low |
| 39 | #289 | Feature | Support for DNSSEC algorithm coverage in CBOM | Protocol | ⭐⭐ Medium | Low |
| 40 | #267 | Feature | Cipher suite usage statistics aggregation | Analytics | ⭐⭐ Medium | Low |

---

## Part 3: 10 Test & Regression Coverage Issues

Fill gaps in test coverage, regression detection, live endpoint validation.

| # | Issue | Type | Title | Category | Complexity | Impact |
|---|-------|------|-------|----------|-----------|--------|
| 41 | #1180 | Test | Coverage gap: cipher suite scoring edge cases | Regression | ⭐⭐ Medium | Medium |
| 42 | #1095 | Test | Add output bundle quality gate (all formats) | Gate | ⭐⭐ Medium | High |
| 43 | #1088 | Test | Harden Markdown output bundle contract | Regression | ⭐⭐ Medium | Medium |
| 44 | #1051 | Test | Add cryptography edge case tests (small keys, weak curves) | Regression | ⭐⭐⭐ High | High |
| 45 | #987 | Test | CBOM semantic tests (findings per component, etc.) | Regression | ⭐⭐ Medium | High |
| 46 | #934 | Test | Live endpoint: test with deprecated TLS versions | Regression | ⭐⭐ Medium | High |
| 47 | #876 | Test | Property-based testing (hypothesis) for crypto mappings | Regression | ⭐⭐⭐ High | Medium |
| 48 | #743 | Test | Mutation testing for cipher strength scoring | Regression | ⭐⭐⭐⭐ Very High | Low |
| 49 | #611 | Test | Contract testing with downstream consumers (ux, mint-oscal) | Integration | ⭐⭐⭐ High | High |
| 50 | #489 | Test | Fuzz testing for CBOM emitter (malformed input) | Security | ⭐⭐⭐ High | High |

---

## Part 4: 5 Documentation & Reference Issues

Guides, examples, decision records for future maintainers.

| # | Issue | Type | Title | Category | Complexity | Impact |
|---|-------|------|-------|----------|-----------|--------|
| 51 | #1143 | Docs | Add comprehensive TLS endpoint scanning how-to | Guide | ⭐ Low | Medium |
| 52 | #1121 | Docs | CBOM conformance decision record (ADR) | ADR | ⭐ Low | Medium |
| 53 | #987 | Docs | CycloneDX mapping guide (CycloneDX → QuReddy model) | Reference | ⭐⭐ Medium | Medium |
| 54 | #856 | Docs | Cryptographic posture measurement framework | Framework | ⭐⭐ Medium | Low |
| 55 | #723 | Docs | Quantum-safe algorithm migration guide | Guide | ⭐⭐ Medium | Low |

---

## Blocker Deep Dive: 12 Issues × 3 Attributes

Each blocker shown with **CycloneDX Schema Location**, **Code Path**, **Downstream Impact**.

### 🔴 SCHEMA GAPS (1–9)

#### Gap #1 | #1166 | Hybrid KEX `nistQuantumSecurityLevel`

```
Schema path:  algorithmProperties.nistQuantumSecurityLevel
Type:         integer (1–5), required
Code path:    src/qureddy/core/algorithm_profile.py:35-51
Test:         test_cbom_conformance_blockers.py::TestBlocking1166HybridKexQuantumLevel
Downstream:   breachsafe-ux readiness banner, OSCAL assurance
Status:       ❌ MISSING (NULL for X25519MLKEM768, SecP256r1MLKEM768, etc.)
```

#### Gap #2 | #1167 | Cipher Suite `tlsSignatureSchemes`

```
Schema path:  protocolProperties.cipherSuites[].tlsSignatureSchemes
Type:         array<string>, required
Code path:    src/qureddy/output/cbom.py:435 (library limitation)
Test:         test_cbom_conformance_blockers.py::TestBlocking1167TlsSignatureSchemes
Downstream:   CBOM unmarshalling validation, compliance audit
Status:       ❌ MISSING (cyclonedx-python-lib limitation or not exposed)
```

#### Gap #3 | #1168 | Registry-Qualified KEX IDs

```
Schema path:  algorithmProperties.ellipticCurve, algorithm name
Format:       "iana:<name>" or "other:<custom>"  (NOT bare)
Code path:    src/qureddy/output/cbom_components.py
Test:         test_cbom_conformance_blockers.py::TestBlocking1168RegistryQualifiedIds
Downstream:   cyclonedx-cli 0.33.1 schema validation, parser compatibility
Status:       ❌ UNQUALIFIED (emitted as "X25519MLKEM768", "P-256", bare)
```

#### Gap #4 | #952 | Signature `classicalSecurityLevel`

```
Schema path:  algorithmProperties.classicalSecurityLevel (signature primitives)
Type:         integer (1–5) per SP 800-57 Table 2
Code path:    src/qureddy/output/cbom_cipher.py::mac_algorithm_properties()
Test:         test_cbom_conformance_blockers.py::TestBlocking952SignatureClassicalLevel
Downstream:   Compliance scoring, RSA-2048 vs RSA-4096 indistinguishable
Status:       ❌ MISSING (NULL for RSA, ECDSA, Ed25519)
```

#### Gap #5 | #887 | Protocol `algorithmProperties`

```
Schema path:  protocolProperties.algorithms[]
Type:         array of algorithm choices (MAC, symmetric, KEX)
Code path:    src/qureddy/output/cbom_components.py::_protocol_component()
Test:         test_cbom_conformance_blockers.py::TestBlocking887ProtocolAlgorithmProperties
Downstream:   Protocol crypto coverage incomplete, SIEM inventory
Status:       ❌ MISSING (empty or never populated)
```

#### Gap #6 | #886 | Certificate Key-Material Algorithm

```
Schema path:  certificateProperties.keyProperties.keyAlgorithm
Type:         string (e.g., "iana:RSA-2048", "iana:P-256", "iana:MLKEM-768")
Code path:    src/qureddy/output/cbom_components.py::_cert_component()
Test:         test_cbom_conformance_blockers.py::TestBlocking886CertificateKeyMaterial
Downstream:   Certificate strength unverifiable, compliance impossible
Status:       ❌ MISSING (NULL for all certificates)
```

#### Gap #7 | #885 | KEX Component Emission

```
Schema path:  components[] with type="cryptographic-asset", primitive="key-agree"
Type:         One per observed KEX group (X25519, P-256, MLKEM-768, hybrids)
Code path:    src/qureddy/output/cbom_components.py
Test:         test_cbom_conformance_blockers.py::TestBlocking885KexComponent
Downstream:   KEX audit impossible, PQC coverage not surfaced
Status:       ❌ MISSING (KEX only nested in cipherSuites, never standalone)
```

#### Gap #8 | #882 | Scan-Level NIST Property

```
Schema path:  metadata.component.properties[] → { name: "nistQuantumSecurityLevel", value: "<int>" }
Type:         integer (1–5), value = max(all component levels)
Code path:    src/qureddy/output/cbom.py (top-level metadata)
Test:         test_cbom_conformance_blockers.py::TestBlocking882ScanLevelNistProperty
Downstream:   breachsafe-ux readiness banner cannot render, OSCAL posture
Status:       ❌ MISSING (never aggregated to scan level)
```

#### Gap #9 | #983 | Symmetric `nistQuantumSecurityLevel`

```
Schema path:  algorithmProperties.nistQuantumSecurityLevel (symmetric: AES, ChaCha20)
Type:         integer (1–5)
Code path:    src/qureddy/output/cbom_cipher.py
Test:         test_cbom_conformance_blockers.py::TestBlocking983SymmetricQuantumLevel
Downstream:   PQC migration readiness unclear, compliance readiness incomplete
Status:       ❌ MISSING (NULL for symmetric algorithms)
```

### 🟣 INFRASTRUCTURE GAPS (10–12)

#### Infra #10 | #965 | Conformance Gate Missing

```
Type:         CI/Gate script
Artifact:     scripts/cbom-schema-validator.py
Tool:         cyclonedx-cli 0.33.1
Runs:         Before merge (CI pre-flight)
Test:         test_cbom_conformance_blockers.py::TestInfra10ConformanceGate
Downstream:   Breaking changes undetected, schema violations silent
Status:       ❌ MISSING (script does not exist)
```

#### Infra #11 | #798 | Live Regression Coverage Missing

```
Type:         Test/Regression
Artifact:     tests/test_cbom_live_endpoints.py
Endpoints:    github.com, gmail SMTP, gmail IMAP
Validation:   Structure comparison (golden CBOM vs new run)
Test:         test_cbom_conformance_blockers.py::TestInfra11LiveRegressionCoverage
Downstream:   Real-world regressions undetected until customer report
Status:       ❌ MISSING (test file does not exist)
```

#### Infra #12 | #641 | Finding Hash Not Surfaced

```
Type:         Output/SIEM dedup
Artifact:     Finding model extension + JSON/JSONL output
Contract:     SHA-256(rule_id + evidence_id + severity) → 64-char hex
Test:         test_cbom_conformance_blockers.py::TestInfra12FindingHashSurfacing
Downstream:   SIEM cannot deduplicate, audit trails incomplete
Status:       ❌ MISSING (hash computed internally, not exposed)
```

---

## Priority Ladder: Fix Order (Highest Impact First)

```
Phase 1 (Blockers):
  1. Gap #1 (#1166): Hybrid KEX quantum level
  2. Gap #3 (#1168): Registry-qualified IDs
  3. Infra #12 (#641): Finding hash surfacing

Phase 2 (Remaining Schema):
  4. Gap #2 (#1167): TLS signature schemes
  5. Gap #4 (#952): Signature classical level
  6. Gap #5 (#887): Protocol algorithms
  7. Gap #6 (#886): Certificate key algorithm
  8. Gap #7 (#885): KEX component emission
  9. Gap #8 (#882): Scan-level NIST aggregation
  10. Gap #9 (#983): Symmetric quantum level

Phase 3 (Infrastructure):
  11. Infra #10 (#965): Conformance gate
  12. Infra #11 (#798): Live regression coverage
```

---

## Validation Command

```bash
cd /Users/Shared/claude/qureddy

# Run all 12 blocker tests (all FAIL until fixed)
python -m pytest tests/test_cbom_conformance_blockers.py -v

# Expected: 12 test classes
# Before fixes: PASS (gap confirmed, blocker documented)
# After fixes: FAIL (blocker fixed, test adapted to guard against regression)
```

---

## Handoff: Next Agent

**Skill:** `qureddy-cbom-conformance` (complete)
**Tests:** `tests/test_cbom_conformance_blockers.py` (complete, 12 tests)
**Docs:** `docs/contributors/cbom-conformance-blockers.md` (complete, full spec)
**Audit:** `docs/contributors/cbom-55-issues-audit.md` (this file)

**Start with:**

1. Gap #1 (#1166) → `src/qureddy/core/algorithm_profile.py`
2. Gap #3 (#1168) → `src/qureddy/output/cbom_components.py`
3. Infra #12 (#641) → `src/qureddy/core/models.py` + output layers

All 55 issues categorized, 12 blockers ready for fix, 43 backlog captured.
