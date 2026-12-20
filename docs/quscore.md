# QuScore™ — PQC Readiness Scoring

Reference documentation for the QuScore calculation engine.

## Contents

1. [Overview](#1-overview)
2. [CNSA 2.0 alignment](#2-cnsa-20-alignment)
3. [Score range and QuRating](#3-score-range-and-qurating)
4. [Scoring pillars](#4-scoring-pillars)
5. [Negotiated vs offered](#5-negotiated-vs-offered)
6. [Point tables](#6-point-tables)
7. [Example scores](#7-example-scores)
8. [CLI usage](#8-cli-usage)
9. [Rich output](#9-rich-output)
10. [Integration](#10-integration)

## 1. Overview

QuScore grades a measured TLS endpoint from 300 to 850. It requires a negotiated
or accepted cipher suite and a protocol version. Offline certificates, SSH,
IKE, wallet scans and unresolved TLS probes omit the endpoint grade. Rich shows
an empty grade marker. JSON and CBOM omit the corresponding score fields.

## 2. CNSA 2.0 alignment

QuScore is aligned with NSA CNSA 2.0 (Commercial National Security Algorithm Suite) timeline
requirements and NIST PQC standardization (FIPS 203, 204, 205).

```mermaid
graph LR
    subgraph CNSA 2.0 Timeline
        A[2024: NIST finalizes ML-KEM, ML-DSA, SLH-DSA] --> B[2030: Software/firmware deadline]
        B --> C[2033: Hardware deadline]
    end

    subgraph QuScore Mapping
        D[A+ 800-850] -->|Full PQC| B
        E[B 700-749] -->|Hybrid ready| B
        F[D/F below 600] -->|Action needed| G[Migration gap]
    end
```

| CNSA 2.0 Requirement | QuScore Pillar | Points |
|---|---|---|
| ML-KEM-1024 for key establishment | PQ Key Exchange | +180 max |
| ML-DSA for signatures | Certificate | +90 max |
| AES-256 for symmetric encryption | Cipher | +110 max |
| Deprecate RSA, ECDH, ECDSA by 2035 | Legacy penalties | -60 to -10 |

CNSA 2.0 establishes NSA's mandatory transition timeline for National Security Systems:
ML-KEM and ML-DSA required by 2030 for software/firmware, 2033 for hardware. QuScore
rewards endpoints already supporting these algorithms while penalizing legacy protocols
and weak ciphers that increase cryptographic risk.

| Output | Type | Description |
|---|---|---|
| `raw_score` | `int` | 300 plus the signed factor points before limits |
| `score` | `int` | Published value after limits and the A+ eligibility check |
| `rating` | `QuRating` | A+ / A / B / C / D / F |
| `rating_description` | `str` | Human-readable meaning |
| `factors` | `list[ScoreFactor]` | Itemized breakdown by pillar |

## 3. Score range and QuRating

The five pillars contribute up to 550 points above the 300 base.
A raw sum of 800 or higher requires all three checks for A+.

1. One TLS 1.3 negotiation records pure ML-KEM-1024, `TLS_AES_256_GCM_SHA384`
   and an ML-DSA-87 handshake signature together.
2. The certificate probe observes a leaf with an ML-DSA-87 subject key and
   issuer signature on the same asset. The collector fetches the certificate
   separately. An observed handshake signature alone earns no certificate points.
3. Completed probes confirm rejection of TLS 1.0, 1.1 and 1.2. An incomplete
   sweep or an accepted earlier protocol prevents the top grade.

If any check fails, `score` is capped at 799. A zero-point protocol factor
names the unmet requirement and `raw_score` preserves the arithmetic. For
example, ML-KEM-768 can reach 800 raw points and receives 799 (A).
The grade describes the scan evidence. It cannot certify compliance or
establish that a separately collected leaf came from the exact same session.

| Rating | Range | Description |
|---|---|---|
| A+ | 800-850 | Meets all three QuScore eligibility checks |
| A | 750-799 | Includes high raw totals with an unmet A+ requirement |
| B | 700-749 | PQ-capable (Category 3), not CNSA compliant |
| C | 600-699 | Classical-secure, PQ upgrade needed |
| D | 450-599 | Weak ciphers or protocols present |
| F | 300-449 | Broken crypto, immediate action required |

## 4. Scoring pillars

| Pillar | Max | Weight | Measures |
|---|---|---|---|
| PQ Key Exchange | +180 | 33% | ML-KEM hybrid or pure; classical fallback scores lower |
| Protocol | +140 | 25% | TLS 1.3 earns full; legacy TLS 1.0/1.1 triggers penalties |
| Cipher | +110 | 20% | Strong AEAD (AES-256-GCM, ChaCha20); weak ciphers penalize |
| Certificate | +90 | 16% | ML-DSA signatures earn most; RSA-2048 earns least |
| Clean Legacy | +30 | 5% | Bonus for zero weak ciphers |

## 5. Negotiated vs offered

| Observation | Meaning | Penalty |
|---|---|---|
| `negotiated` | Server used this protocol/cipher with modern client | Full |
| `offered` | Server accepts this (downgrade risk) | 50% |

`pq_groups_accepted` lists each negotiated group once in lexical order.
An offered group may earn 80% of its points. Its factor carries an
`(offered)` label and references the offer. The highest-scoring group supplies
the factor and points regardless of probe order.

**Legacy protocol penalties:**

| Protocol | Negotiated | Offered |
|---|---|---|
| SSLv3 | -60 | -40 |
| TLSv1 | -30 | -15 |
| TLSv1.1 | -20 | -10 |

**Weak cipher penalties:**

| Cipher | Negotiated | Offered |
|---|---|---|
| NULL | -60 | -40 |
| EXPORT | -60 | -40 |
| RC4 | -50 | -25 |
| DES | -40 | -20 |
| 3DES | -30 | -15 |

## 6. Point tables

### PQ Key Exchange (max +180)

| Algorithm | Points | NIST Level | CNSA 2.0 |
|---|---|---|---|
| ML-KEM-1024 | +180 | 5 | Approved |
| SecP384r1MLKEM1024 | +175 | 5 (hybrid) | Approved |
| ML-KEM-768 | +130 | 3 | - |
| X25519MLKEM768 | +125 | 3 (hybrid) | - |
| SecP256r1MLKEM768 | +120 | 3 (hybrid) | - |
| ML-KEM-512 | +90 | 1 | - |
| X25519 | +40 | classical | - |
| secp384r1 | +40 | classical | - |
| secp256r1 | +35 | classical | - |
| ffdhe3072 | +30 | classical | - |
| ffdhe2048 | +25 | classical | - |

### Protocol (max +140)

| Protocol | Points |
|---|---|
| TLS 1.3 | +140 |
| TLS 1.2 | +70 |
| TLS 1.1 | +30 |
| TLS 1.0 / SSLv3 | +0 |

### Cipher (max +110)

| Cipher | Points | CNSA 2.0 |
|---|---|---|
| AES-256-GCM | +110 | Approved |
| AES-256-CCM | +100 | Approved |
| ChaCha20-Poly1305 | +95 | - |
| AES-128-GCM | +75 | - |
| AES-256-CBC | +70 | Approved |
| AES-128-CCM | +65 | - |
| AES-128-CBC | +50 | - |

### Certificate (max +90)

| Algorithm | Points | Standard | CNSA 2.0 |
|---|---|---|---|
| ML-DSA-87 | +90 | FIPS 204 Level 5 | Approved |
| LMS | +90 | SP 800-208 | Approved (firmware) |
| XMSS | +90 | SP 800-208 | Approved (firmware) |
| SLH-DSA-SHA2-256s/f | +75 | FIPS 205 | - |
| ML-DSA-65 | +65 | FIPS 204 Level 3 | - |
| SLH-DSA-SHA2-192s/f | +60 | FIPS 205 | - |
| ML-DSA-44 | +50 | FIPS 204 Level 2 | - |
| SLH-DSA-SHA2-128s/f | +45 | FIPS 205 | - |
| ECDSA-384 | +40 | classical | - |
| ECDSA-256 | +35 | classical | - |
| RSA-4096 | +30 | classical | - |
| RSA-3072 | +25 | classical | - |
| RSA-2048 | +20 | classical | - |
| RSA-1024 | +0 | deprecated | - |

### Clean legacy bonus (max +30)

| Weak ciphers | Points |
|---|---|
| 0 with a scored cipher suite | +30 |
| No measured suites or unavailable legacy sweep | +0 |
| 1-3 | +15 |
| 4+ | +0 |

The scorer and scanner use the [same weak cipher classifier](../src/qureddy/core/ciphers.py).
A negotiated weakness supersedes the offer of the same family. For example,
IDEA-CBC-SHA incurs a penalty and prevents the full bonus.

## 7. Example scores

The following loopback cases each used TLS 1.3 with no accepted legacy
versions. The first four used an observed leaf. The issuer and handshake
signature matched the leaf key in each of these examples.

| KEX | Cipher | Signature | Raw | Score | Rating |
|---|---|---|---|---|---|
| ML-KEM-1024 | AES-256-GCM | ML-DSA-87 | 850 | 850 | A+ |
| ML-KEM-768 | AES-256-GCM | ML-DSA-87 | 800 | 799 | A |
| ML-KEM-1024 | AES-128-GCM | ML-DSA-87 | 815 | 799 | A |
| ML-KEM-1024 | AES-256-GCM | ML-DSA-65 | 825 | 799 | A |
| ML-KEM-1024 | AES-256-GCM | Leaf unavailable | 760 | 760 | A |

## 8. CLI usage

Inspect a saved TLS scan bundle with `jq`.

```bash
jq '.summary.quscore | {raw_score, score, rating, rating_description, factors}' result/scan.json
```

## 9. Rich output

The assessment displays the published score and rating together, such as
`799 (A)`. JSON retains individual factors and the reason for any grade cap.

## 10. Integration

`build_scan_summary` calls `scan_quscore` in
[`scanners/common/rollup.py`](../src/qureddy/scanners/common/rollup.py).
The rollup filters unsupported scans before invoking
[`calculate_quscore`](../src/qureddy/core/quscore.py). All renderers read the
same optional `ScanSummary.quscore`.

The scorer reads the negotiated group, protocol version, cipher suite and
handshake signature from session evidence. It reads the leaf issuer signature
from `certificate.signature_algorithm` and the subject key type from
`certificate.public_key_algorithm`. Factor sources refer to evidence IDs.
