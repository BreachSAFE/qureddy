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

QuScore measures an endpoint's post-quantum cryptography readiness as a 300-850 numeric score. QuRating (A+ to F) provides quick classification.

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
| `score` | `int` | 300-850 numeric, higher is better |
| `rating` | `QuRating` | A+ / A / B / C / D / F |
| `rating_description` | `str` | Human-readable meaning |
| `factors` | `list[ScoreFactor]` | Itemized breakdown by pillar |

## 3. Score range and QuRating

Base: 300. Maximum: 850. Range: 550 points distributed across five pillars.

| Rating | Range | Description |
|---|---|---|
| A+ | 800-850 | CNSA 2.0 compliant: ML-KEM-1024, ML-DSA-87, AES-256, TLS 1.3 only |
| A | 750-799 | PQ-capable with CNSA-approved KEX, minor gaps |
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
| 0 | +30 |
| 1-3 | +15 |
| 4+ | +0 |

## 7. Example scores

| Target | Score | Rating | PQ KEX | Protocol | Weak |
|---|---|---|---|---|---|
| Perfect CNSA | 850 | A+ | ML-KEM-1024 | TLS 1.3 only | 0 |
| Hybrid (Cat 3) | 670 | C | X25519MLKEM768 | TLS 1.3 (1.0/1.1 offered) | 1 |
| Cloudflare | 650 | C | X25519MLKEM768 | TLS 1.3 (1.0/1.1 offered) | 1 |
| badssl.com | 430 | F | X25519 | TLS 1.0 negotiated | 12+ |

## 8. CLI usage

```bash
python -m qureddy.core.quscore /tmp/scan_google.json
```

Output:

```
QuScore: 670 (C)
Rating: Classical-secure, PQ upgrade needed

Breakdown:
  pq_kex: X25519MLKEM768 +125
  protocol: TLS 1.3 +140
  protocol: Legacy protocol penalty -25
  cipher: Strong AEAD +95
  certificate: ECDSA-256 +35

PQ Groups: ['X25519MLKEM768']
Protocols: ['TLSv1.3', 'TLSv1.2', 'TLSv1.1', 'TLSv1']
Weak Ciphers: ['3DES']
```

## 9. Rich output

The scorer integrates with Rich for formatted terminal output:

```
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃                     QuScore™ Report                         ┃
┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛

  Target: google.com
  Score:  670 / 850
  Rating: C — Classical-secure, PQ upgrade needed

┌─────────────────────────────────────────────────────────────┐
│ Breakdown                                                   │
├──────────────────┬────────────────────────────┬─────────────┤
│ Pillar           │ Factor                     │ Points      │
├──────────────────┼────────────────────────────┼─────────────┤
│ 🔐 PQ KEX        │ X25519MLKEM768             │ +125        │
│ 📡 Protocol      │ TLS 1.3                    │ +140        │
│ ⚠️  Protocol      │ Legacy penalty             │ -25         │
│ 🔒 Cipher        │ Strong AEAD                │ +95         │
│ 📜 Certificate   │ ECDSA-256                  │ +35         │
│ ✨ Clean Legacy  │ Few weak ciphers           │ +15         │
└──────────────────┴────────────────────────────┴─────────────┘

┌─────────────────────────────────────────────────────────────┐
│ Evidence                                                    │
├─────────────────────────────────────────────────────────────┤
│ PQ Groups:    X25519MLKEM768                                │
│ Protocols:    TLSv1.3, TLSv1.2, TLSv1.1, TLSv1              │
│ Weak Ciphers: 3DES (offered)                                │
│ Certificate:  ECDSA-256                                     │
└─────────────────────────────────────────────────────────────┘

  300 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━●━━━━━━━━━━━━━━━━ 850
      F        D        C     ▲      B       A       A+
                              670
```

Color key:

- 🟢 Green: PQ-capable factors (ML-KEM, ML-DSA)
- 🟡 Yellow: Classical-secure factors (ECDSA, AES-GCM)
- 🔴 Red: Penalties (legacy protocols, weak ciphers)

## 10. Integration

### Data flow

```
┌─────────────────────────────────────────────────────────────────────┐
│                           SCAN PHASE                                │
└─────────────────────────────────────────────────────────────────────┘
                                 │
                                 ▼
┌─────────────────────────────────────────────────────────────────────┐
│  TLS Scanner                                                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐              │
│  │ hybrid_probe │  │ legacy_probe │  │ cipher_probe │              │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘              │
│         │                 │                 │                       │
│         └────────────┬────┴─────────────────┘                       │
│                      ▼                                              │
│            ┌─────────────────┐                                      │
│            │ Evidence[ ]    │                                       │
│            │ .expected_group │                                      │
│            │ .protocol_ver   │                                      │
│            │ .cipher_suite   │                                      │
│            │ .observation    │                                      │
│            └────────┬────────┘                                      │
└─────────────────────┼───────────────────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────────────────┐
│                        SCORING PHASE                                │
└─────────────────────────────────────────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────────────────┐
│  calculate_quscore(evidence)                                        │
│  ┌────────────┐ ┌────────────┐ ┌────────────┐ ┌────────────┐       │
│  │ PQ KEX     │ │ Protocol   │ │ Cipher     │ │ Certificate│       │
│  │ +180 max   │ │ +140 max   │ │ +110 max   │ │ +90 max    │       │
│  └─────┬──────┘ └─────┬──────┘ └─────┬──────┘ └─────┬──────┘       │
│        │              │              │              │               │
│        │   ┌──────────┴──────────────┴──────────────┘               │
│        │   │  Legacy penalties (negotiated/offered)                 │
│        │   │  -60 to -10 per weak protocol/cipher                   │
│        │   └──────────┬─────────────────────────────                │
│        │              │                                             │
│        └──────┬───────┴───────┬─────────────────────                │
│               ▼               ▼                                     │
│        ┌────────────┐  ┌────────────┐                               │
│        │ 300 + sum  │  │ Clean Leg. │                               │
│        │ = raw      │  │ +30 bonus  │                               │
│        └─────┬──────┘  └─────┬──────┘                               │
│              └───────┬───────┘                                      │
│                      ▼                                              │
│            ┌─────────────────┐                                      │
│            │ QuScoreResult   │                                      │
│            │ .score = 705    │                                      │
│            │ .rating = B     │                                      │
│            │ .factors[ ]     │                                      │
│            └────────┬────────┘                                      │
└─────────────────────┼───────────────────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────────────────┐
│                        OUTPUT PHASE                                 │
└─────────────────────────────────────────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────────────────┐
│  ScanResult                                                         │
│  ├── target: ScanTarget                                             │
│  ├── evidence: tuple[Evidence, ...]                                 │
│  ├── findings: tuple[Finding, ...]                                  │
│  └── summary: ScanSummary                                           │
│        ├── readiness: Readiness                                     │
│        ├── interpretation: ScanInterpretation                       │
│        └── quscore: QuScoreResult  ◄─────────────────────────────── │
│              ├── score: 705                                         │
│              ├── rating: B                                          │
│              └── factors: [...]                                     │
└─────────────────────────────────────────────────────────────────────┘
                      │
         ┌────────────┼────────────┬────────────┐
         ▼            ▼            ▼            ▼
    ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐
    │  JSON   │ │  Rich   │ │  CBOM   │ │   MCP   │
    │ output  │ │ console │ │ export  │ │ server  │
    └─────────┘ └─────────┘ └─────────┘ └─────────┘
```

### Where QuScore lives

```python
# In core/models.py - add to ScanSummary
class ScanSummary(BaseModel):
    target: str
    finding_count: int
    highest_severity: Severity | None
    readiness: Readiness
    nist_quantum_security_levels: tuple[int, ...] | None
    nist_quantum_security_level_max: int | None
    failure_category: FailureCategory | None
    interpretation: ScanInterpretation | None
    quscore: QuScoreResult | None = None  # ← NEW
```

### Calculation point

QuScore is calculated when building `ScanSummary` from evidence:

```python
# In scanner or summary builder
from qureddy.core.quscore import calculate_quscore

def build_summary(result: ScanResult) -> ScanSummary:
    # Convert Evidence models to dicts for scorer
    evidence_dicts = [e.model_dump() for e in result.evidence]
    quscore = calculate_quscore(evidence_dicts)

    return ScanSummary(
        target=result.target.locator,
        finding_count=len(result.findings),
        # ... existing fields ...
        quscore=quscore,
    )
```

### Access from CLI/JSON

```python
# From ScanResult
scan_result.summary.quscore.score        # 705
scan_result.summary.quscore.rating.value # "B"

# From JSON output
{
  "summary": {
    "target": "google.com:443",
    "quscore": {
      "score": 705,
      "rating": "B",
      "rating_description": "Strong classical, PQ-capable",
      "pq_kex_points": 155,
      "protocol_points": 140,
      "legacy_penalty": -25,
      "cipher_points": 110,
      "certificate_points": 40,
      "factors": [...]
    }
  }
}
```

### Evidence fields consumed

| Field | Type | Example |
|---|---|---|
| `expected_group` | `str` | `"X25519MLKEM768"` |
| `observation_type` | `str` | `"negotiated"` or `"offered"` |
| `protocol_version` | `str` | `"TLSv1.3"` |
| `cipher_suite` | `str` | `"TLS_AES_256_GCM_SHA384"` |
| `signature_algorithm` | `str` | `"ECDSA-256"` |
