# QuScore™ for TLS, SSH, IKEv1, email, certificates and DNS

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../README.md) › [Documentation](README.md) › [Example reports](how-to/sample-output.md)

## Contents

1. [Overview](#1-overview)
2. [NIST categories and QuScore](#2-nist-categories-and-quscore)
3. [Score range and QuRating](#3-score-range-and-qurating)
4. [Scoring pillars](#4-scoring-pillars)
5. [Negotiated vs offered](#5-negotiated-vs-offered)
6. [Point tables](#6-point-tables)
7. [Example scores](#7-example-scores)
8. [CLI usage](#8-cli-usage)
9. [Rich output](#9-rich-output)
10. [Integration](#10-integration)
11. [SSH offers](#11-ssh-offers)
12. [Email](#12-email)
13. [Offline certificates](#13-offline-certificates)
14. [Standalone DNS](#14-standalone-dns)
15. [IKEv1 exposure](#15-ikev1-exposure)

## 1. Overview

Compare grades within the same **method and scope**. A certificate grade
describes one key and its permitted use. A TLS grade describes a measured
transport path with separate credit for the endpoint leaf and
deductions for confirmed exposures across the endpoint. Check the
findings, severity and key exchange floor for weaker alternatives.

[![TLS scores range from 300 to 820. BadSSL scored 398 F, BreachSAFE 680 B and the local PQC lab 820 A+.](diagrams/reporting/read-quscore.svg)](#7-example-scores)

<details>
<summary>Read a score in context</summary>

```mermaid
flowchart TD
    accTitle: Read a score in context
    accDescr: Identify the subject and the evidence first. Compare grades only for the same scope and method. For an ungraded scan, separate incomplete evidence from an inventory.
    Report["Read the subject and scope"]:::focus --> Type{"Does this scope have a grade?"}
    Type -->|Inventory only| Inventory["Review assets and observations"]
    Type -->|Yes| Evidence{"Required evidence present?"}
    Evidence -->|No| Gap["Check unresolved controls and coverage"]:::result
    Evidence -->|Yes| Breakdown["Trace each factor to evidence"]
    Breakdown --> Compare["Compare the same scope and method"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

| Command | What the assessment covers | Eligibility or limit |
| --- | --- | --- |
| `scan tls` | One path, `quscore-tls-v2` | A recorded negotiation or accepted suite. An unambiguous endpoint leaf is required for a letter grade. |
| [`scan ssh`](#11-ssh-offers) | Offered algorithms, `ssh-offers-v1` | One server must offer a classifiable host key and at least one exchange with a recorded level, including classical level 0. |
| [`scan cert`](#13-offline-certificates) | One certificate, `certificate-v2` | Subject key, issuer signature, permitted use and validity. Directories and bundles retain their inventory. |
| [`scan email`](#12-email) | Published policy, `email-policy-v3`, or message, transport, delivery or provider evidence, `email-v2` | A domain policy cannot establish a delivery. Check the scope and unresolved controls on each assessment. |
| [`scan dns`](#14-standalone-dns) | Direct mail-domain publications, `dns-policy-v1` | All seven controls must be measurable. A saved snapshot can establish at most five. |
| [`scan ike`](#15-ikev1-exposure) | IKEv1 exposure, `ike-exposure-v1` | Confirmed IKEv1 support scores 300 (F), even alongside IKEv2. Other IKE observations remain ungraded. |
| `scan wallet` | Public account and signing evidence | An address or balance cannot establish custody or how a key was used. |
| `scan dir` | Cryptographic assets in files | Theia returns the original CycloneDX inventory. Assess individual certificates with `scan cert`. |
| `scan image` | Cryptographic assets in a container image | An inventory cannot establish which algorithms a running service negotiates. |

Sections 2–9 describe TLS. DNSSEC is part of DNS evidence. A certificate’s
subject key is assessed in its own role. There are no standalone `scan dnssec`
or `scan key` commands.

### How to read signature risk

A TLS session can protect recorded traffic against future decryption while
the server still signs with RSA. Read **Signature forgery** alongside
**Harvest-now exposure**. They answer different questions.

| Evidence | What it establishes | What remains open |
|---|---|---|
| Hybrid TLS exchange with an RSA handshake | The observed exchange has a post-quantum component. RSA signatures face future quantum forgery risk. | Other routes and fallback behavior |
| RSA-2048 DKIM pass | The signature verified for this message. Its algorithm is classical. | SMTP encryption and the identity of the human sender |
| SSH host key offer | The server advertised the method. | Which host key a client selected |
| DNSSEC RRSIG | The record names a signing method. | Chain validation is a separate result. |
| Wallet signing scheme | The scheme follows from the account or address type. | Whether a particular signature was made |
| IKE transforms alone | The responder listed exchange and integrity methods. | The signing method used in authentication |

For a verified RSA-2048 DKIM signature with 20 method points and 30 coverage
points, the message grade is `300 + round(550 × 50 / 90) = 606 (C)`.
The warning adds no second penalty. [RFC 8301 §3.2](https://www.rfc-editor.org/rfc/rfc8301.html#section-3.2)
recommends at least 2048 bits for RSA. A [post-quantum migration concern](https://csrc.nist.gov/pubs/ir/8547/final)
alone does not establish a present vulnerability. QuReddy assigns no CWE,
CVSS score or [EPSS probability](https://www.first.org/epss/) solely from this observation.

## 2. NIST categories and QuScore

NIST security categories apply to individual parameter sets.
[QuScore](#3-score-range-and-qurating) scores one TLS path using its measured parameters and the endpoint leaf.

| Role | NIST source | Parameter sets and claimed categories |
|---|---|---|
| Key establishment | [FIPS 203 §8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=49) | ML-KEM-512 → 1, ML-KEM-768 → 3, ML-KEM-1024 → 5 |
| Digital signature | [FIPS 204 §4, Table 1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=25) | ML-DSA-44 → 2, ML-DSA-65 → 3, ML-DSA-87 → 5 |
| Digital signature | [FIPS 205, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53) | SLH-DSA (SHA2 and SHAKE) 128s/f → 1, 192s/f → 3, 256s/f → 5 |

The [PostgreSQL lab](reference/starttls-profiles.md#32-postgresql-comparison)
kept the ML-DSA-87 certificate throughout. The issuer signature put category
5 in **every** report, including the one with classical key exchange.

| Key exchange in the scored handshake | Levels across exchanges and signatures | Highest level | Exchange floor |
| --- | --- | ---: | ---: |
| [X25519](samples/tls/postgres-before.cdx.json) | `[0, 5]` | 5 | 0 |
| [X25519MLKEM768](samples/tls/postgres-after.cdx.json) | `[0, 3, 5]` | 5 | 0 |
| [ML-KEM-1024](samples/tls/postgres-pure.cdx.json) | `[5]` | 5 | 5 |

In [JSON](reference/json-schema.md), read `nist_quantum_security_level` on each
evidence record. Check `negotiated_group` on `tls.negotiation` and
`certificate.signature_algorithm` on `tls.cert.signature`. The latter identifies
the issuer's signature on the leaf. For a hybrid group, the category applies
to its post-quantum component.

The [CBOM](reference/cbom.md) scan properties and JSON summary collect distinct
levels across recognized key exchanges and signatures. A [CycloneDX level](https://cyclonedx.org/docs/1.7/json/)
of `0` means no category is met. QuReddy uses it for
known classical observations in this summary. NIST's post-quantum categories
start at 1. If no level is established, the JSON summary uses `null` and the
CBOM omits the scan properties.

For key exchange alone, read `summary.nist_levels`. In the hybrid run,
`negotiated` and `best_offered` were both 3. The server also accepted
X25519, so `floor` was 0. In the pure ML-KEM run, `best_offered` and
`floor` were both 5. The pure PQ probe negotiated ML-KEM-1024, but
`negotiated` stayed `null` because only the primary hybrid-readiness
probe sets that field for a TLS endpoint.

### FIPS references and module validation

FIPS 203 specifies ML-KEM and FIPS 204 specifies ML-DSA. To verify FIPS 140-2
or 140-3 module validation, match the deployed module, version and operating
environment to a [NIST CMVP record](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules).

### QuScore fields

| Output | Type | Description |
|---|---|---|
| `raw_score` | `int` | 300 plus the signed factor points before limits |
| `score` | `int` | Published value after limits and the A+ eligibility check |
| `rating` | `QuRating` or `null` | A+ / A / B+ / B / C / D / F, or a provisional subtotal |
| `rating_description` | `str` | Human-readable meaning |
| `status` | `str` | `assessed`, `limited` when capped, or `provisional` when the leaf is unresolved |
| `factors` | `list[ScoreFactor]` | Itemized breakdown by pillar |

## 3. Score range and QuRating

QuScore uses a 300–850 scale. The four TLS factors can add up to 520
points. The highest attainable TLS score is 820. These thresholds are
BreachSAFE policy. Other scanner methods keep their own grade bands.

| TLS rating | Published score | Evidence required in addition to the points |
| --- | --- | --- |
| A+ | 800–820 | All A requirements, pure ML-KEM-1024, AES-256-GCM and confirmed rejection of TLS 1.0, 1.1 and 1.2 |
| A | 750–799 | All B+ requirements plus ML-DSA-87 for the handshake signature, leaf key and issuer signature |
| B+ | 690–749 | A TLS 1.3 negotiation with a matching category 3 or 5 exchange and AES-GCM or ChaCha20-Poly1305, with no confirmed standalone classical TLS 1.3 alternative |
| B | 650–689 | Observed leaf |
| C | 600–649 | Observed leaf |
| D | 450–599 | Observed leaf |
| F | 300–449 | Observed leaf |

Each letter requires one identifiable, non-CA endpoint leaf. A missing
or ambiguous leaf leaves a transport subtotal with `rating: null`.

HTML and PDF use the published grade to color the score, letter, meter and
total. A+ and A are green, B+ and B are amber, C is orange, and D and F are
red. Provisional subtotals and ungraded results stay gray. A certificate
warning is independent of the transport grade.
When a requirement prevents a higher grade, `ceiling` limits the score to
the top of the eligible band. `raw_score` preserves the arithmetic and
`summary.quscore_reason` explains the limit.

## 4. Scoring pillars

| Factor | Max | Source |
| --- | ---: | --- |
| Key exchange | +180 | Negotiated group |
| Protocol | +140 | Measured protocol version |
| Cipher | +110 | Suite from the same transport observation |
| Certificate | +90 | Issuer signature on the separately observed endpoint leaf |

Each factor cites an evidence ID. Check the certificate source separately.
An observed, registered group without a policy weight contributes zero
exchange points. The measured protocol and cipher still count. The
endpoint certificate requires an explicit leaf role even if the server
sends other certificates. A local cipher enumeration failure leaves
older protocol support undetermined and cannot establish A+ eligibility.
The leaf fetch can use a different connection to the same asset.

## 5. Negotiated vs offered

A `negotiated` observation records parameters used on one connection.
An `offered` observation records a suite the server accepted in a probe.
QuReddy selects one path in this order.

1. `session` uses the primary hybrid readiness negotiation. The probe
   requests a specific group. A browser may negotiate a different group.
2. `tls_probe` uses the highest-scoring complete alternate negotiation
   when the primary provides no usable path.
3. `tls_offer` uses an accepted legacy suite when no usable negotiation
   exists. The suite earns 80% of its positive weight, rounded down.
   The exchange earns zero points because the collector did not measure it.

The selected path supplies transport points. QuReddy checks successful
observations across the endpoint and deducts points once per category,
even when several suites or runtimes confirm the same exposure.

| Confirmed exposure | Points | Example evidence |
| --- | ---: | --- |
| Deprecated protocol | -20 | SSLv3, TLS 1.0 or TLS 1.1 accepted |
| Weak cipher suite | -35 | Triple DES (3DES) accepted |
| Obsolete TLS 1.2 key exchange | -25 | Static RSA accepted |
| Classical TLS 1.3 fallback | -30 | A separate connection to the same endpoint negotiated a classical group such as standalone X25519 alongside a scored hybrid or post-quantum exchange |

An existing negative factor on the selected path takes the category weight.
Otherwise an `exposure` factor cites a successful probe. A timeout after a
confirmed acceptance preserves that observation. Failed checks alone leave
support undetermined.

For example, 300 + 125 for X25519MLKEM768 + 140 for TLS 1.3 + 110 for
AES-256-GCM + 35 for an ECDSA-256 issuer gives **710 (B+)**. If a separate
TLS 1.3 session negotiated standalone X25519, the score becomes **680 (B)**.
The fallback deduction cites that second handshake. Rejections and inconclusive
checks earn no deduction. A classical-only path receives no fallback deduction.

Confirmed classical TLS 1.3 fallback also limits the grade to **B**.
For example, a 765-point path with the same fallback has a raw score of 735
and a published score of 689. A missing leaf still leaves the subtotal ungraded.
The deduction and grade ceiling are BreachSAFE policy. [RFC 10024 §4](https://www.rfc-editor.org/rfc/rfc10024.html#section-4)
defines the hybrid groups. A successful standalone handshake demonstrates
server support. It does not establish that an attacker forced a downgrade.

For a **TLS 1.3 minimum**, verify a successful TLS 1.3 handshake and explicit
rejection of TLS 1.0, 1.1 and 1.2. With the same handshake and issuer and
no confirmed exposures, the example stays at 710. Check the negotiated group
separately. A TLS 1.3 connection can still use classical X25519.

`pq_groups_accepted` lists negotiated pure and hybrid PQ groups across probes.
For example, a server accepting both X25519MLKEM768 and X25519 lists only
X25519MLKEM768 there. Both negotiations remain in `evidence`.
`protocols_offered` and `weak_ciphers_found` span all successful probes.
A B+ session can coexist with critical findings.
Check the full endpoint findings before making an acceptance decision.
Legacy coverage affects A+ eligibility and earns no bonus.

The following weights rank alternate paths before the endpoint deductions
above. Email transport also uses these weights.

| Legacy protocol | Negotiated | Offered |
|---|---|---|
| SSLv3 | -60 | -40 |
| TLSv1 | -30 | -15 |
| TLSv1.1 | -20 | -10 |

| Weak cipher | Negotiated | Offered |
|---|---|---|
| NULL | -60 | -40 |
| EXPORT | -60 | -40 |
| RC4 | -50 | -25 |
| Anonymous (ANON, ADH or AECDH) | -50 | -25 |
| DES | -40 | -20 |
| 3DES | -30 | -15 |
| Other recognized weak families, including IDEA | -20 | -10 |

## 6. Point tables

### PQ Key Exchange (max +180)

| Algorithm | Points | NIST category of KEM |
|---|---|---|
| ML-KEM-1024 | +180 | 5 |
| SecP384r1MLKEM1024 | +175 | 5 (hybrid) |
| ML-KEM-768 | +130 | 3 |
| X25519MLKEM768 | +125 | 3 (hybrid) |
| SecP256r1MLKEM768 | +120 | 3 (hybrid) |
| ML-KEM-512 | +90 | 1 |
| X25519 | +40 | classical |
| secp384r1 | +40 | classical |
| secp256r1 | +35 | classical |
| ffdhe3072 | +30 | classical |
| ffdhe2048 | +25 | classical |

### Protocol (max +140)

| Protocol | Points |
|---|---|
| TLS 1.3 | +140 |
| TLS 1.2 | +70 |
| TLS 1.1 | +30 |
| TLS 1.0 / SSLv3 | +0 |

### Cipher (max +110)

| Cipher | Points |
|---|---|
| AES-256-GCM | +110 |
| AES-256-CCM | +100 |
| ChaCha20-Poly1305 | +95 |
| AES-128-GCM | +75 |
| AES-256-CBC | +70 |
| AES-128-CCM | +65 |
| AES-128-CBC | +50 |

### Certificate (max +90)

The issuer signature on an identifiable server leaf contributes up to 90
points. A handshake signature alone earns no certificate credit. A weak
signature digest earns zero.

**RSA and ECDSA signing keys.** QuReddy verifies the leaf signature against
the captured chain, including a possible self-signature. A verified RSA-3072
signer earns 25 points even when the subject key is P-256. The SHA-256
in `sha256WithRSAEncryption` identifies the digest. An unverified issuer
size earns zero points. Trust and validity are separate checks. The
[offline certificate method](#13-offline-certificates) has its own
40-point tier for an unknown issuer size.

| Leaf issuer signature | Points |
| --- | ---: |
| ML-DSA-87 | +90 |
| SLH-DSA SHA2 or SHAKE, 256s/f | +75 |
| ML-DSA-65 | +65 |
| SLH-DSA SHA2 or SHAKE, 192s/f | +60 |
| ML-DSA-44 | +50 |
| SLH-DSA SHA2 or SHAKE, 128s/f | +45 |
| Verified ECDSA-384 | +40 |
| Verified ECDSA-256 | +35 |
| Verified RSA-4096 | +30 |
| Verified RSA-3072 | +25 |
| EdDSA | +25 |
| Verified RSA-2048 | +20 |
| RSA-1024, unknown RSA or ECDSA size, or unclassified | 0 |

### Clean legacy bonus (max +30)

This table explains the bonus in archived endpoint reports. Current TLS
scores exclude it. The [A+ eligibility check](#3-score-range-and-qurating) still
requires evidence of rejection for the three earlier TLS versions.

| Weak cipher families | Points |
|---|---|
| 0 with a scored cipher suite | +30 |
| No measured suites or unavailable legacy sweep | +0 |
| 1–3 with a completed sweep | +15 |
| 4+ | +0 |

The archived [BadSSL report](samples/badssl/scan.json) lists 12 findings
for 3DES. The archived method counted them as one weak family.

The [PostgreSQL lab](reference/starttls-profiles.md#32-postgresql-comparison)
earned the bonus because the primary OpenSSL runtime recorded three
separate rejections. The helper could not perform the PostgreSQL upgrade.
For current TLS scores, the same [STARTTLS coverage checks](reference/starttls-profiles.md#5-failure-and-coverage-states)
can establish A+ eligibility. They add no points.

## 7. Example scores

### Trace each score to a report

| Report | Scored path | Base + transport + issuer − exposures | QuScore |
| --- | --- | --- | ---: |
| [BadSSL](samples/tls/badssl.com.pdf) | Accepted TLS 1.2 offer | 300 + 70 + 88 + 20 − 20 − 35 − 25 | **398 (F)** |
| [BreachSAFE](samples/tls/breachsafe.io.pdf) | Primary TLS 1.3 session | 300 + 125 + 140 + 110 + 35 − 30 | **680 (B)** |
| [Local PQC lab](samples/tls/pqc-lab.pdf) | Alternate TLS 1.3 probe | 300 + 180 + 140 + 110 + 90 | **820 (A+)** |

- **BadSSL** accepted AES-256-GCM in a probe, worth 80% of 110 points.
  The [offer](samples/tls/badssl.com.cdx.json) earned no key exchange points.
  Deprecated TLS, 3DES and static RSA each triggered one deduction.
- **BreachSAFE** negotiated X25519MLKEM768 in the primary session. The
  [fallback probe](samples/tls/breachsafe.io.cdx.json) negotiated standalone
  X25519 on a second connection, costing 30 points.
- **Local PQC lab** used ML-KEM-1024 and ML-DSA-87 with an explicitly trusted
  lab certificate. The [CBOM](samples/tls/pqc-lab.cdx.json) also records
  rejection of standalone X25519 and TLS 1.0, 1.1 and 1.2.

### Measure one change on PostgreSQL

These archived reports used the endpoint scoring method on one listener.

Each run earned **670 points before key exchange**.
The base contributed 300, TLS 1.3 added 140, AES-256-GCM added 110, the
ML-DSA-87 leaf signature added 90 and the clean legacy sweep added 30.

| Saved CBOM | Exchange points | Calculation | QuScore | Change |
| --- | ---: | --- | ---: | ---: |
| [X25519](samples/tls/postgres-before.cdx.json) | 40 | 670 + 40 | 710 (B) | — |
| [X25519MLKEM768](samples/tls/postgres-after.cdx.json) | 125 | 670 + 125 | 795 (A) | +85 |
| [ML-KEM-1024](samples/tls/postgres-pure.cdx.json) | 180 | 670 + 180 | 850 (A+) | +55 |

The hybrid configuration still allowed X25519 alone. The last run
accepted only ML-KEM-1024 and earned A+ under that method.

### Check a grade cap

These worked examples use TLS 1.3. The RSA and
ECDSA rows specify the verified signing key. In the mixed example, the
primary handshake used X25519MLKEM768. A separate ML-KEM-1024 handshake
contributes no extra points. The A+ example includes the required
ML-DSA-87 signatures, leaf key and three confirmed protocol rejections.

| Exchange | Cipher | Issuer | Raw | Published | Grade |
| --- | --- | --- | ---: | ---: | --- |
| X25519MLKEM768 | AES-256-GCM | RSA-2048 | 695 | 695 | B+ |
| X25519MLKEM768 | AES-256-GCM | ECDSA-256 | 710 | 710 | B+ |
| X25519MLKEM768 | AES-128-GCM | RSA-2048 | 660 | 660 | B |
| X25519MLKEM768 (mixed server) | AES-256-GCM | ML-DSA-87 | 765 | 765 | A |
| ML-KEM-768 | AES-256-GCM | ML-DSA-87 | 770 | 770 | A |
| ML-KEM-1024 | AES-256-GCM | RSA-2048 | 750 | 749 | B+ |
| ML-KEM-1024 | AES-256-GCM | ML-DSA-87 | 820 | 820 | A+ |
| X25519MLKEM768 | AES-256-GCM | RSA size unknown | 675 | 675 | B |
| X25519MLKEM768 | AES-256-GCM | No eligible leaf | 675 | 675 | Provisional |

## 8. CLI usage

From the repository root, verify the [BreachSAFE result](samples/tls/breachsafe.io.json).
For your own bundle, substitute the path to `scan.json`.

```bash
jq '.summary.quscore | {scope, status, score, rating, ceiling,
    raw_score, check: (300 + ([.factors[].points] | add))}' docs/samples/tls/breachsafe.io.json
```

The sum of the signed factors plus 300 should match `raw_score`. A ceiling
can lower the published `score`. For BreachSAFE, both values are **680**.

## 9. Rich output

Read the scope next to the grade. In the [BreachSAFE report](samples/tls/breachsafe.io.pdf),
`680 (B) · TLS session` grades the primary handshake and accounts for a
separate classical fallback. The factor table shows which probe cost 30 points.

In the [Caddy example](../README.md#21-run-a-self-contained-tls-assessment),
`610 (provisional) · TLS session` is the transport subtotal. The report
explains why the certificate could not be scored.

## 10. Integration

`build_scan_summary` calls `scan_quscore` in
[`scanners/common/rollup.py`](../src/qureddy/scanners/common/rollup.py).
The rollup selects [TLS path scoring](../src/qureddy/core/quscore.py),
[certificate assessment](../src/qureddy/core/certificate_score.py),
[SSH offer scoring](../src/qureddy/core/ssh_score.py),
[IKEv1 exposure](../src/qureddy/core/protocol_score.py) or
[email scoring](../src/qureddy/core/email_score.py).
The [DNS report](../src/qureddy/scanners/dns/report.py) calls
[DNS scoring](../src/qureddy/core/dns_score.py) with the source of the
observations, live or imported. The
[scope matrix](../src/qureddy/core/score_policy.py) checks the selected
method against the scanner when constructing `ScanResult`. It also drives
the CLI scoring summary and bundle validation. Adding a command requires an
explicit decision about which subjects it can grade.

```text
Evidence + findings → scoped assessment → ScanSummary.quscore
                                           ├─ Rich, JSON, JSONL, Markdown
                                           └─ quscore_metadata()
                                              ├─ SARIF run
                                              └─ CBOM properties → HTML and PDF
ScanResult.quscore_metadata_for(finding) → CSV, Nuclei, SARIF, OCSF, CBOM findings
```

Only findings citing the selected TLS transport observation receive
its grade. A finding that cites only the leaf certificate has no TLS
grade. The run metadata still carries the assessment.

Keep the calculation in the assessment. Link contributions to evidence IDs
and expose limitations through `summary.quscore_reason`. CBOM stores the
product assessment as `qureddy:scan.quscore*` properties. A higher score
means stronger evidence within that scope. It is separate from both the
NIST categories of the algorithms and a higher-is-worse risk score.

When loading a report, the source build checks a recorded TLS score
against the measured suites, factor sources and A+ requirements. It
rebuilds the SSH grade from successful offers and linked findings,
including whether the server supplied enough evidence for any grade.

The TLS scorer reads the negotiated group, protocol version, cipher suite and
handshake signature from session evidence. It reads the leaf issuer signature
from `certificate.signature_algorithm` and the subject key type from
`certificate.public_key_algorithm`. Factor sources refer to evidence IDs.

## 11. SSH offers

The grade describes algorithms advertised by one server. The client’s
selection remains unknown. QuReddy needs a classifiable host key and at
least one `ssh.kex` record with a non-null `nist_quantum_security_level`.
QuReddy uses `0` for a classical exchange. The source build counts
successful `offered` records only. A failed probe or an inferred
exchange cannot supply that required level.

Start at **300** and add the five factors below.

| Factor | Points |
| --- | --- |
| Best key exchange | 125 for a positive PQ category or a recognized hybrid, 50 for classical |
| Lowest-rated key exchange | Same scale as the best exchange |
| Lowest-rated host key | 150 for a positive PQ category, 75 for classical |
| Lowest-rated cipher | 100 |
| Lowest-rated MAC | 50 |

A linked `classically_weak` finding gives that offer zero points. Repeated
names count once per role. Missing cipher or MAC evidence earns zero.
Unknown algorithms earn no credit and stay outside the ranked offers.

For example, `sntrup761x25519-sha512` is a recognized hybrid without a
NIST category. As the only exchange it leaves the scan ungraded. If the
server also offers `curve25519-sha256`, the classical exchange satisfies
the level requirement and sets the floor at 50. The hybrid earns 125.
With `ssh-ed25519`, `aes128-ctr` and `hmac-sha2-256`, the result is
**700 (B)** from `300 + 125 + 50 + 75 + 100 + 50`.

JSON and JSONL expose `method` (`ssh-offers-v1`), `scope` (`offered`) and
the factors with evidence references. The CBOM records the score, rating,
method and scope. When a required role is missing, the summary reports
`quscore_reason` and omits the grade.

## 12. Email

BreachSAFE uses `email-policy-v3` for publication assessments. Delivery,
transport, message and provider assessments retain their `email-v2` weights.
The RFCs define protocol behavior. BreachSAFE assigns the weights and caps.
Use the locator to identify the domain, message or SMTP server.
A [live SMTP check](reference/cli.md#smtp-server-targets) grades only the
verified connection. It cannot establish domain readiness or DKIM coverage.
If the server omits required STARTTLS or its certificate fails verification,
the result is `adverse`. A connection failure gives `insufficient`. Both
leave the score and letter unset. A peer can pass verification even if the
local parser cannot inventory the leaf. See the
[live example](how-to/scan/masterclass/email-security.md#check-a-live-smtp-connection).

| Component | Available points | Required evidence |
| --- | ---: | --- |
| SMTP exchange, version and cipher | 180 + 140 + 110 | One negotiation with all three recognized factors |
| Peer check | 30 | A recorded certificate validation pass on that hop |
| Signing method and key | 60 | One eligible verified signature earns 20. The other 40 are reserved for future standardized PQ signatures. |
| DKIM coverage | 30 | The same signature earns 20 for an exact signed From domain match and 10 for a complete canonicalized body without `l=`. |

Start a delivery or transport grade at 300. Add the measured factors, including
negative TLS penalties. In a saved negotiation, a failed peer check caps
that grade at 599. Saved evidence cannot earn A+.
Neither the TLS handshake signature nor the issuer
signature follows from a peer check. The [SMTP hop](https://www.rfc-editor.org/rfc/rfc3207.html#section-6)
can protect just one connection.

Without a complete exchange, an eligible message earns
`300 + round(550 × message points / 90)`. Compare grades within one scope.
A supplied key establishes a local check. Its publication and the sender's
authorization remain unknown. Keep each [DKIM result](https://www.rfc-editor.org/rfc/rfc6376.html#section-4.2)
and use only the strongest eligible signature. A failed signature receives
no credit. A known problem elsewhere still appears as `adverse`.

A recognized, unchecked RSA-SHA256 or Ed25519-SHA256 declaration earns
10 declaration points out of 90, giving **361 (F)** with status `limited`.
It earns no verification or signed coverage credit. An examined unsigned
message, failed verification or [prohibited RSA-SHA1](https://www.rfc-editor.org/rfc/rfc8301.html#section-3.1)
earns zero signing points. A declared MD5 or SHA-1 MIME digest earns no
credit and remains unverified. Zero observed points yield **300 (F)**.
An unexamined message with no usable evidence stays insufficient.

A partial saved SMTP record earns only the recognized parameter weights. Plaintext,
a failed upgrade or an unavailable upgrade earns zero transport points.
Advertising STARTTLS alone cannot establish a negotiated session.

**Reading a mixed report.** Both cases use the same
[saved DNS records](../tests/fixtures/email/profiles/qureddy.test.json).
The [summary fields](reference/json-schema.md) keep
each assessment tied to the evidence that earned it.

| Recorded SMTP evidence | Primary QuScore | Separate assessment |
| --- | --- | --- |
| No measured SMTP session | 750 (A) for published policy | SMTP ungraded |
| Verified TLS 1.3, X25519MLKEM768 and AES-256-GCM | 705 (B) for that connection | 750 (A) for published policy |

The connection earned `300 + 125 + 140 + 110 + 30 = 705`. The final 30
points came from the recorded peer certificate check.

**Domain policy.** Begin at 300 when at least one control can be assessed.
Add each control once. Confirmed missing or invalid controls earn zero.
An unavailable lookup leaves the control unresolved. Compare reports with
the same scope and coverage. Policy points alone cannot establish delivery
protection or post-quantum readiness.

| Published evidence | Points |
| --- | ---: |
| Effective DMARC request of reject, quarantine or none | 150, 100 or 0 |
| SPF has a hard-fail fallback | 100 |
| Valid TLS reporting destination | 50 |
| MTA-STS indicator, including a matching saved policy with unverified origin | 25 |
| MTA-STS indicator with an authenticated `enforce` policy, positive lifetime and matching MX coverage | 125 total, replacing the 25 |
| Reported DNSSEC-secure DANE associations across routes | 125 |

**DMARC.** Saved receipts and DNS records use the same rule to select `p`, `sp`
or `np`. Domain names compare [without regard to ASCII case](https://www.rfc-editor.org/rfc/rfc4343.html#section-3).
When the subdomain’s existence is unknown, compare the effective requests for
both cases. Under
[RFC 9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7),
`t=y` lowers reject to quarantine and quarantine to none. None stays none.
For example, `p=reject; t=y` earns the same 100 points as `p=quarantine`.
For an inherited `p=quarantine; np=none; t=y`, both paths request none.
This earns zero points and gives 300 (F) alone. If the requests differ,
the score credits their common minimum and leaves only the difference open.
For example, quarantine or reject guarantees 100 points with 50 unresolved.
The report preserves unknown author existence in either case.
A receiver's actual decision remains separate.

**When a policy score is provisional.** If any attempted policy check remains
unresolved, QuReddy shows the measured subtotal and its possible range without
a letter. This applies even when the entire range falls within a single band.
Read `policy_gaps` to identify each unresolved control. A confirmed absence earns
zero. Omitted and inapplicable checks add no uncertainty. SMTP transport and
message signatures have separate assessments when evidence is available.
For example, a failed SPF lookup or an unevaluated
[redirect](https://www.rfc-editor.org/rfc/rfc7208.html#section-6.1) leaves
100 points open. A definitive answer without an SPF record closes that gap.

| Example subtotal | Unresolved points | Report |
| --- | ---: | --- |
| 325 | 100 for SPF | 325 provisional. The range is 325 to 425. |
| 325 | None, SPF absence confirmed | 325 (F) for the published controls only. |
| 425 | 125 for a saved TLSA peer check | 425 provisional. A mismatch keeps 425 (F), a match gives 550 (D). |
| 625 | 125 for DANE | 625 provisional. The upper bound of 750 reaches A. |
| 750 | MTA-STS can lose 25 or gain 100 | 750 provisional. The range of 725 to 799 spans B and A. |
| No measured control | 100 for SPF | Insufficient evidence for a score or letter. |

The upper bound uses the email cap of 799. A provisional policy assessment
keeps `score`, sets `rating` to `null` and sets `status` to `provisional`.
The [local example](how-to/scan/masterclass/email-security.md#4-check-published-policy)
shows how to trace the unresolved DANE finding.

**Collection scope.** The four scored TXT controls can add 325 points
(150 + 100 + 50 + 25) to the base of 300. For ordinary domains, a valid
MTA-STS indicator and applicable MX route trigger verified HTTPS retrieval
on port 443. Loopback labs require an explicit `sts_port` in `test-dns.json`.
A failed fetch or an authenticated `enforce` policy with unknown MX coverage
retains 25 indicator points. Confirmed enforcement can add 100. A known
mismatch or inactive policy removes the 25. With no retrieval attempt,
the indicator earns 25 without opening that gap.

A saved route uses the same range when it records a failed or unavailable
fetch, or a valid, active enforcement policy with unknown MX coverage.
For example, a recorded reject request and an indicator total 475.
If the fetch fails, the report shows a provisional 475 and a range of
450 to 575. The unresolved check belongs only to that receipt.

[DANE publication](architecture/dns-evidence.md#reading-smtp-dane-coverage)
requires a DNSSEC-secure MX selection and secure, supported TLSA associations
for every applicable SMTP route. QuReddy counts usages 2 and 3 with
selector 0 (certificate) or 1 (public key) and a SHA-256 or SHA-512 digest.
See [RFC 7672 §3.1](https://www.rfc-editor.org/rfc/rfc7672.html#section-3.1).
Plain system DNS leaves trust indeterminate, even when a TLSA answer
contains a supported digest. Publication cannot establish a peer certificate match.

**Saved evidence.** A saved policy with reported secure DANE publication
can earn up to 750 (A) without an authenticated MTA-STS retrieval.
Saved policy text alone cannot prove origin or freshness. Testing, disabled
mode, zero lifetime and known MX mismatch earn zero. An unresolved match
retains only indicator credit. A separately recorded TLSA match concerns that route.

`summary.quscore` carries the primary assessment. A distinct publisher assessment
uses `summary.policy_score`, even if both scopes say policy. A publisher
finding cannot inherit a receipt grade. An unknown SMTP session cannot inherit
a Postmaster score. Follow each factor's evidence ID to see what earned points.

**Reading coverage.** Rich, JSON, JSONL and CBOM share the first three DNS
coverage facts in `summary.interpretation.display.evaluation.observed_facts`.

| Scope | How to read it |
| --- | --- |
| DNS policy | The count includes confirmed missing controls. An unresolved SPF redirect or MTA-STS indicator alone leaves that control incomplete. Null MX excludes both inbound controls. |
| DNSSEC | The counts describe source labels for individual DNS questions. Local chain validation has its own coverage status. |
| SMTP transport | A live or recorded exchange describes that session. A domain check alone leaves transport unassessed. A declared Null MX makes inbound transport inapplicable. |

**Provider reports.** Add the lowest reported daily TLS encryption fraction
times 550, rounded down. Without a measured rate, an explicit encryption
compliance pass earns 100 and needs-work earns zero. An attributed Microsoft
receiver DKIM pass earns 100, while fail or none earns zero. These decisions
supply no local signature or key strength credit. No email scope can exceed
799. A measured delivery takes precedence over a provider or policy grade.

```sh
sh scripts/repro-email-quscore.sh
qureddy scan email tests/fixtures/email/delivery.json --format json | jq '.summary.quscore'
```

The [saved delivery](../tests/artifacts/reports/delivery.json) earns
**725 (B)** from `300 + 125 + 140 + 110 + 20 + 20 + 10`. The SMTP hop
accounts for 375 points and DKIM for 50. The receipt records no peer
certificate check.

| Change to the fixture | Scope | QuScore |
| --- | --- | --- |
| Replace X25519MLKEM768 with X25519 | Delivery | 640 (C) |
| Record a failed DKIM check | Delivery | 675 (C) |
| Record a failed SMTP peer check | Delivery | 599 (D), capped |
| Verify the message alone with the supplied key | Message | 606 (C) |
| Read the message without a key | Message | 361 (F) |

## 13. Offline certificates

Use `scan cert` to answer a narrow question. **Are the algorithms and uses
on this certificate suitable for its role at the time of the scan?** The
assessment covers one PEM or DER certificate. It cannot establish a trust
path, revocation status, service identity or a live TLS handshake.

### Where the points come from

Start at 300. Add the four measured contributions. BreachSAFE defines the
[weights](../src/qureddy/core/certificate_strength.py) and
[limits](../src/qureddy/core/certificate_score.py). The RFCs define the
certificate fields and permitted uses.

| Factor | Maximum | How it earns credit |
| --- | ---: | --- |
| [Subject key](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.7) | 200 | The public key algorithm identifier and its parameters identify the subject’s key. |
| [Issuer signature](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.1.2) | 150 | The signature algorithm identifies what the issuer used to sign the certificate. |
| [Permitted use](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.12) | 100 | The subject algorithm, key usage, extended purposes and CA constraints admit a compatible use. |
| [Validity](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.5) | 100 | The scan start time falls within the validity interval, including both endpoints. |

| Recognized algorithm or tier | Subject | Issuer |
| --- | ---: | ---: |
| PQ category 5 | 200 | 150 |
| PQ category 3 | 175 | 125 |
| PQ category 2 | 155 | 110 |
| PQ category 1 | 140 | 100 |
| RSA ≥3072 bits, EC ≥256 bits or EdDSA | 110 | 80 |
| RSA 2048–3071 bits or EC 224–255 bits | 85 | 60 |
| X25519 or X448 agreement key | 110 | Inapplicable |
| Recognized RSA or ECDSA signature with a supported hash and unknown issuer key size | Inapplicable | 40, limited |

Only a verified self-signature binds the measured subject size to the
signer in a single-certificate input. A digest name cannot supply a modulus
size. A recognized weak key, MD5 or SHA-1 issuer signature, incompatible
usage or invalid dates earn zero for that check and cap a grade at **449/F**.
A+ requires category 5 for both the subject and the issuer. Otherwise the
ceiling is 799. Missing or unsupported checks leave the score and rating
null. Their absence is distinct from an observed zero.

### Two different uses can earn the same grade

[ML-DSA](https://www.rfc-editor.org/rfc/rfc9881.html#section-5) permits
signing uses. [ML-KEM](https://www.rfc-editor.org/rfc/rfc9935.html#section-5)
permits encapsulation. When `keyUsage` is present, an ML-KEM subject must
have only `keyEncipherment`. A permitted signing key needs no encapsulation
capability. A missing key usage extension on a leaf leaves the algorithm’s
ordinary uses available. Unreadable extensions cannot earn usage credit.

We issued these certificates locally and ran `scan cert` on each public
certificate separately.

| Subject and issuer | Calculation | Result |
| --- | --- | --- |
| ML-DSA-87, signed with ML-DSA-87 | 300 + 200 + 150 + 100 + 100 | 850 A+ |
| ML-KEM-1024, signed with ML-DSA-87, `keyEncipherment` | 300 + 200 + 150 + 100 + 100 | 850 A+ |
| Same recipient key, `digitalSignature` | 300 + 200 + 150 + 0 + 100 = 750, capped | 449 F |
| RSA-2048, signed with ML-DSA-87 | 300 + 85 + 150 + 100 + 100 | 735 B |
| ML-DSA-87, signed with RSA and SHA-256, issuer size unknown | 300 + 200 + 40 + 100 + 100 | 740 B, limited |
| RSA-2048, verified SHA-256 self-signature | 300 + 85 + 60 + 100 + 100 | 645 C |

To inspect a captured public leaf, run this from the TLS bundle
directory. Docker mounts only the public certificate. Compare each
factor’s `source` with the certificate evidence ID.

```sh
docker run --rm --network none -v "$PWD/certificate.pem:/cert.pem:ro" \
  docker.io/breachsafe/qureddy:latest scan cert /cert.pem --format json |
  jq '{id: .evidence[0].id, reason: .summary.quscore_reason, assessment: .summary.quscore}'
```

## 14. Standalone DNS

Read `summary.quscore.publication` and `coverage` together. A
[saved snapshot](reference/cli.md#saved-dns-snapshots) can earn all **375**
publication units across SPF, DMARC, the MTA-STS indicator, TLS reporting
and CAA. That covers five of the [seven controls](architecture/dns-evidence.md#standalone-dns-scoring-budget).
Imported DNSSEC labels leave `dnssec` and `dane` in `gaps`. While any gap
remains, `status` is `insufficient` and the score and rating are null.

A [live validation check](reference/email-profiles.md#use-a-trusted-dns-validator)
can establish DNSSEC for the five publication questions and MX (100 units),
and DANE for the selected SMTP routes (125 units). A proven unsigned
delegation can establish a measured zero. A missing authenticated data
flag alone leaves the result unresolved.

For example, suppose all five publications earn full credit, DNSSEC earns
100 and authenticated answers establish that the selected route has no
TLSA record. DANE earns zero and coverage is **7/7**. QuReddy scales the
475 units against the full 600, rounding once to the nearest point with
ties up. `300 + round_half_up(550 × 475 / 600)` gives **735 (B)**. This grade
describes publication. Checking the SMTP peer requires a separate
[server scan](reference/cli.md#smtp-server-targets).

## 15. IKEv1 exposure

**Confirmed IKEv1 support scores 300 (F)**, including on gateways that also
support IKEv2. The score covers protocol exposure. The probe ends before
authentication and tunnel establishment.

| Response | Evidence | Result |
| --- | --- | --- |
| [Matching Main Mode proposal](samples/ike/strongswan-confirmed.pdf) | The gateway returned IKEv1 transforms. `ike.v1.present` cites `evidence/0000` in the PDF. | **300 (F)** · CWE-327 |
| [Rejected proposals](samples/ike/strongswan-rejected.pdf) | `NO_PROPOSAL_CHOSEN` for each attempted exchange | Ungraded |
| Only IKEv2 responded, or the gateway remained silent | IKEv1 support is unresolved | Ungraded |

The [scorer](../src/qureddy/core/protocol_score.py) requires an observed
`ike.mode.responded` record for IKEv1 Main or Aggressive Mode with state
`offered` or `negotiated` and no probe failure. The
[score policy](../src/qureddy/core/score_policy.py) links that observation
to `ike.v1.present` through the same evidence ID. The protocol adds zero
points to the 300 base. Multiple replies leave the score at 300.

[Compare the two strongSwan runs](how-to/scan-ike.md#7-verify-against-a-local-responder)
