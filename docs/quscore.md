# QuScore™ for TLS endpoints, SSH offers, email, certificates and DNS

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

## 1. Overview

QuScore measures a specific **subject** on a 300–850 scale. A certificate
can earn 850 for its key, issuer signature, usage and validity while a
server presenting it accepts older protocols. Check the `scope` and
`method` before comparing scores.

The [PostgreSQL examples](#7-example-scores) use the local source build
`f413e76`. It verifies RSA and ECDSA signing keys for TLS, recognizes
[conclusive STARTTLS checks](#clean-legacy-bonus-max-30) and recalculates
TLS and SSH grades when loading a report.

[![TLS grade bands run from F at 300–449 to A+ at 800–850. BadSSL scored 453 (D), example.com 685 (C) and the PQC lab 850 (A+). TLS scores that miss an A+ check stop at 799.](diagrams/reporting/read-quscore.svg)](diagrams/reporting/read-quscore.svg)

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
| `scan tls` | Endpoint, `quscore-v1` | One successful offer or negotiation must record both the version and the suite. [A+ requires three additional checks](#3-score-range-and-qurating). |
| [`scan ssh`](#11-ssh-offers) | Offered algorithms, `ssh-offers-v1` | One server must offer a classifiable host key and at least one exchange with a recorded level, including classical level 0. |
| [`scan cert`](#13-offline-certificates) | One certificate, `certificate-v2` | Subject key, issuer signature, permitted use and validity. Directories and bundles retain their inventory. |
| [`scan email`](#12-email) | Published policy, `email-policy-v3`, or message, transport, delivery or provider evidence, `email-v2` | A domain policy cannot establish a delivery. Check the scope and unresolved controls on each assessment. |
| [`scan dns`](#14-standalone-dns) | Direct mail-domain publications, `dns-policy-v1` | All seven controls must be measurable. A saved snapshot can establish at most five. |
| [`scan ike`](how-to/scan-ike.md#5-interpret-the-result) | Reported exchange mode, replies and transforms | Ungraded. Read `summary.quscore_reason` alongside the per-probe findings. |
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
[QuScore](#3-score-range-and-qurating) grades a TLS endpoint using its
handshake, certificate and supported protocols.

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
| `rating` | `QuRating` | A+ / A / B / C / D / F |
| `rating_description` | `str` | Human-readable meaning |
| `factors` | `list[ScoreFactor]` | Itemized breakdown by pillar |

## 3. Score range and QuRating

Start at 300, add the five TLS contributions and subtract penalties.
The maximum is 850. A TLS endpoint with at least 800 raw points earns
**A+** only when the evidence passes all three checks.

1. One TLS 1.3 negotiation records pure ML-KEM-1024, `TLS_AES_256_GCM_SHA384`
   and an ML-DSA-87 handshake signature together.
2. The certificate probe observes a leaf with an ML-DSA-87 subject key and
   issuer signature on the same asset. The collector fetches the certificate
   separately. Certificate points come from the leaf evidence.
3. Completed probes confirm rejection of TLS 1.0, 1.1 and 1.2. An incomplete
   sweep or an accepted earlier protocol prevents the top grade.

A failed check caps `score` at 799. When this changes the grade, a
zero-point protocol factor names the unmet requirement and `raw_score`
preserves the arithmetic. For example, ML-KEM-768 can reach 800 raw
points and receives 799 (A).
The handshake and certificate probes can use different sessions on the same
endpoint. For a session-specific review, compare their evidence IDs and
check which certificate the client received.

| Rating | Published score |
| --- | --- |
| A+ | 800–850 |
| A | 750–799 |
| B | 700–749 |
| C | 600–699 |
| D | 450–599 |
| F | 300–449 |

Use the factors and findings to identify the cause of a low grade. Different
combinations of protocols, ciphers and keys can yield the same total.

## 4. Scoring pillars

The five maximum contributions total **550 points**. The percentages
show each contribution’s share of that total, rounded independently.

| Pillar | Max | Share | Measures |
|---|---|---|---|
| PQ Key Exchange | +180 | 33% | Pure and hybrid ML-KEM score above classical fallback |
| Protocol | +140 | 25% | TLS 1.3 earns full points. TLS 1.0 and 1.1 incur penalties |
| Cipher | +110 | 20% | AEAD suites earn points. Weak ciphers incur penalties |
| Certificate | +90 | 16% | The leaf issuer signature earns up to 90 points. A verified RSA-2048 signer earns 20 |
| Clean Legacy | +30 | 5% | Up to 30 points based on coverage and the number of weak cipher families |

## 5. Negotiated vs offered

A `negotiated` observation records the parameters a client and server
used on one connection. An `offered` observation records an option the
server accepted in a probe. A server can support both a strong default
and weaker alternatives.

`pq_groups_accepted` lists each negotiated group once in lexical order.
A recognized offered group earns 80% of its weight. Its factor carries an
`(offered)` label and references the offer. The highest-scoring group supplies
the factor and points regardless of probe order. For ciphers, a negotiated
suite takes priority over an offer. An offered suite earns 80% of its
positive weight, rounded down.

The protocol factor uses the highest-scoring negotiated version. An offer
can supply this factor only when no negotiation establishes a version.
Each legacy version incurs one penalty. If both observations exist for
the same version, the negotiated penalty applies.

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

QuReddy awards these points for the issuer signature on a server leaf
certificate with an evidence ID. An ML-DSA-87 handshake signature alone
earns no certificate points. The certificate must also be identified as
a leaf. A certificate marked `CA:TRUE` cannot earn the 90 points shown
in the [PostgreSQL lab](reference/starttls-profiles.md#32-postgresql-comparison).

**RSA and ECDSA signing keys.** The source build verifies the leaf
signature against the captured chain, including a possible self-signature.
A verified RSA-3072 signer earns 25 points even when the leaf has a
P-256 subject key. The SHA-256 in
`sha256WithRSAEncryption` identifies the digest. If the signing key cannot
be verified, the factor shows `issuer size unknown` and earns zero points.
This check establishes which key signed the leaf. Trust policy and certificate
validity are separate checks. The [offline certificate method](#13-offline-certificates)
has its own 40-point tier for an unknown issuer size.

| Algorithm | Points | Standard |
|---|---|---|
| ML-DSA-87 | +90 | FIPS 204 category 5 |
| LMS | +90 | SP 800-208 |
| XMSS | +90 | SP 800-208 |
| SLH-DSA-SHA2-256s/f | +75 | FIPS 205 |
| ML-DSA-65 | +65 | FIPS 204 category 3 |
| SLH-DSA-SHA2-192s/f | +60 | FIPS 205 |
| ML-DSA-44 | +50 | FIPS 204 category 2 |
| SLH-DSA-SHA2-128s/f | +45 | FIPS 205 |
| ECDSA-384 | +40 | classical |
| ECDSA-256 | +35 | classical |
| RSA-4096 | +30 | classical |
| RSA-3072 | +25 | classical |
| RSA-2048 | +20 | classical |
| RSA-1024 | +0 | deprecated |

### Clean legacy bonus (max +30)

| Weak cipher families | Points |
|---|---|
| 0 with a scored cipher suite | +30 |
| No measured suites or unavailable legacy sweep | +0 |
| 1–3 with a completed sweep | +15 |
| 4+ | +0 |

The scorer and scanner use the [same weak cipher classifier](../src/qureddy/core/ciphers.py).
A negotiated weakness supersedes the offer of the same family. For example,
IDEA-CBC-SHA incurs a penalty and prevents the full bonus.

The [BadSSL report](samples/badssl/scan.json) lists 12 findings for 3DES.
They count as one weak family. The score includes a 15-point penalty for
the offered family and a 15-point bonus for finding one to three families.

**When the helper cannot perform STARTTLS.** The
[PostgreSQL lab](reference/starttls-profiles.md#32-postgresql-comparison)
used a local source build. All three runs earned 30 points. The primary
OpenSSL runtime negotiated TLS 1.3 and recorded separate rejections for
TLS 1.0, 1.1 and 1.2 on the same endpoint using the same STARTTLS mode.
The legacy helper recorded `starttls_unsupported_by_runtime` because it
lacks the PostgreSQL upgrade mode.

Each rejection needs its own evidence ID. If the helper’s unsupported
upgrade is the only gap, the scorer can award the bonus and evaluate
[A+ eligibility](#3-score-range-and-qurating). A timeout, a missing
rejection or acceptance of an older version blocks this exception. A
missing or disabled helper also leaves the STARTTLS bonus at zero.

## 7. Example scores

### Measure one change on PostgreSQL

On the same listener, **670 points** stayed constant across three runs.
The base contributed 300, TLS 1.3 added 140, AES-256-GCM added 110, the
ML-DSA-87 leaf signature added 90 and the clean legacy sweep added 30.

| Saved CBOM | Exchange points | Calculation | QuScore | Change |
| --- | ---: | --- | ---: | ---: |
| [X25519](samples/tls/postgres-before.cdx.json) | 40 | 670 + 40 | 710 (B) | — |
| [X25519MLKEM768](samples/tls/postgres-after.cdx.json) | 125 | 670 + 125 | 795 (A) | +85 |
| [ML-KEM-1024](samples/tls/postgres-pure.cdx.json) | 180 | 670 + 180 | 850 (A+) | +55 |

The hybrid configuration still allowed X25519 alone. The last run
accepted only ML-KEM-1024 and met all three [A+ checks](#3-score-range-and-qurating).

### Check a grade cap

These worked examples use TLS 1.3, confirmed rejections of older versions
and no weak cipher families. In the first four cases the handshake
signature, leaf key and issuer signature use the same algorithm.

| KEX | Cipher | Signature | Raw | Score | Rating |
|---|---|---|---|---|---|
| ML-KEM-1024 | AES-256-GCM | ML-DSA-87 | 850 | 850 | A+ |
| ML-KEM-768 | AES-256-GCM | ML-DSA-87 | 800 | 799 | A |
| ML-KEM-1024 | AES-128-GCM | ML-DSA-87 | 815 | 799 | A |
| ML-KEM-1024 | AES-256-GCM | ML-DSA-65 | 825 | 799 | A |
| ML-KEM-1024 | AES-256-GCM | Leaf unavailable | 760 | 760 | A |

## 8. CLI usage

From the repository root, inspect the [saved BadSSL scan](samples/badssl/scan.json)
with `jq`. Sum the signed factors once. They already include both penalties.

```bash
jq '.summary.quscore | {scope, method, raw_score, score, rating,
    check: (300 + ([.factors[].points] | add)), factors}' docs/samples/badssl/scan.json
```

## 9. Rich output

The [BadSSL assessment](how-to/sample-output.md) shows **453 (D)**.
The TLS 1.2 offer earned 70 points. Offered AES-256-GCM earned 88
(80% of 110), and the RSA-2048 signer earned 20. QuReddy recorded no
scored key exchange. TLS 1.0 and 1.1 cost 25 points in total. The 3DES
penalty and the 15-point bonus offset each other.

`300 + 70 + 88 + 20 − 25 − 15 + 15 = 453`

## 10. Integration

`build_scan_summary` calls `scan_quscore` in
[`scanners/common/rollup.py`](../src/qureddy/scanners/common/rollup.py).
The rollup selects [TLS endpoint scoring](../src/qureddy/core/quscore.py),
[certificate assessment](../src/qureddy/core/certificate_score.py),
[SSH offer scoring](../src/qureddy/core/ssh_score.py) or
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
                                              ├─ CSV, Nuclei, SARIF, OCSF
                                              └─ CBOM properties → HTML and PDF
```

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
