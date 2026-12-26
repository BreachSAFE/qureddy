# QuScore™ for TLS endpoints, SSH offers, email and certificates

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

## 1. Overview

TLS and SSH share the 300–850 scale and letter grades. TLS requires a measured
protocol version and a negotiated or accepted cipher suite. [SSH](#11-ssh-offers)
grades the algorithms a server advertises. See [email](#12-email) for message and delivery scopes. Sections 2–9 describe TLS.

## 2. NIST categories and QuScore

NIST security categories apply to individual parameter sets.
[QuScore](#3-score-range-and-qurating) grades a TLS endpoint using its
handshake, certificate and supported protocols.

| Role | NIST source | Parameter sets and claimed categories |
|---|---|---|
| Key establishment | [FIPS 203 §8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=49) | ML-KEM-512 → 1, ML-KEM-768 → 3, ML-KEM-1024 → 5 |
| Digital signature | [FIPS 204 §4, Table 1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=25) | ML-DSA-44 → 2, ML-DSA-65 → 3, ML-DSA-87 → 5 |
| Digital signature | [FIPS 205, Table 2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=53) | SLH-DSA (SHA2 and SHAKE) 128s/f → 1, 192s/f → 3, 256s/f → 5 |

Both loopback scans reached category 5. In the first, the signature reached
5. In the second, the key exchange did.

| Negotiated group | Leaf certificate signature | Summary levels | Maximum |
|---|---|---|---|
| ML-KEM-768 (3) | ML-DSA-87 (5) | `[3, 5]` | 5 |
| ML-KEM-1024 (5) | ML-DSA-65 (3) | `[3, 5]` | 5 |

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

For key exchange alone, read `summary.nist_levels`. In these examples
only the pure PQ coverage probe completed. The best and lowest observed
levels were both 3 in the first scan and both 5 in the second. The
`negotiated` field stays `null` when the primary handshake is missing.
An alternate probe can establish support without identifying the primary
handshake's group.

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

The five pillars contribute up to 550 points above the 300 base.
A raw sum of 800 or higher requires all three checks for A+.

1. One TLS 1.3 negotiation records pure ML-KEM-1024, `TLS_AES_256_GCM_SHA384`
   and an ML-DSA-87 handshake signature together.
2. The certificate probe observes a leaf with an ML-DSA-87 subject key and
   issuer signature on the same asset. The collector fetches the certificate
   separately. Certificate points come from the leaf evidence.
3. Completed probes confirm rejection of TLS 1.0, 1.1 and 1.2. An incomplete
   sweep or an accepted earlier protocol prevents the top grade.

If any check fails, `score` is capped at 799. A zero-point protocol factor
names the unmet requirement and `raw_score` preserves the arithmetic. For
example, ML-KEM-768 can reach 800 raw points and receives 799 (A).
The handshake and certificate probes can use different sessions on the same
endpoint. For a session-specific review, compare their evidence IDs and
check which certificate the client received.

| Rating | Range | Description |
|---|---|---|
| A+ | 800-850 | Meets all three QuScore eligibility checks |
| A | 750-799 | Includes high raw totals with an unmet A+ requirement |
| B | 700-749 | Below the A threshold, inspect the scoring factors |
| C | 600-699 | Classical-secure, PQ upgrade needed |
| D | 450-599 | Weak ciphers or protocols present |
| F | 300-449 | Broken crypto, immediate action required |

## 4. Scoring pillars

| Pillar | Max | Weight | Measures |
|---|---|---|---|
| PQ Key Exchange | +180 | 33% | Pure and hybrid ML-KEM score above classical fallback |
| Protocol | +140 | 25% | TLS 1.3 earns full points. TLS 1.0 and 1.1 incur penalties |
| Cipher | +110 | 20% | AEAD suites earn points. Weak ciphers incur penalties |
| Certificate | +90 | 16% | ML-DSA-87 earns 90 points. RSA-2048 earns 20 |
| Clean Legacy | +30 | 5% | Bonus for zero weak ciphers |

## 5. Negotiated vs offered

| Observation | Meaning | Penalty |
|---|---|---|
| `negotiated` | Server used this protocol/cipher with modern client | Full |
| `offered` | Server accepts this (downgrade risk) | Reduced as shown below |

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
The rollup selects [TLS endpoint scoring](../src/qureddy/core/quscore.py),
[certificate assessment](../src/qureddy/core/certificate_score.py),
[SSH offer scoring](../src/qureddy/core/ssh_score.py) or
[saved email scoring](../src/qureddy/core/email_score.py). Renderers read
`ScanSummary.quscore`.

The TLS scorer reads the negotiated group, protocol version, cipher suite and
handshake signature from session evidence. It reads the leaf issuer signature
from `certificate.signature_algorithm` and the subject key type from
`certificate.public_key_algorithm`. Factor sources refer to evidence IDs.

## 11. SSH offers

QuReddy needs a classified key exchange and host key from the same SSH offer.
The grade describes the advertised configuration. The client’s selection
remains unknown.

Start at **300** and add these draft BreachSAFE weights.

| Factor | Points |
| --- | --- |
| Best key exchange | 125 for a positive PQ category, 50 for classical |
| Lowest-rated key exchange | Same scale as the best exchange |
| Lowest-rated host key | 150 for a positive PQ category, 75 for classical |
| Lowest-rated cipher | 100 |
| Lowest-rated MAC | 50 |

A linked `classically_weak` finding gives that offer zero points. Repeated
names count once per role. Missing cipher or MAC evidence earns zero.
Unknown algorithms earn no credit and stay outside the ranked offers.

For example, a mixed exchange list with a classified PQ option and a
classical option, a classical host key and full transport credit earns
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
If the connection or peer verification fails, the report gives the reason
and leaves the transport score unset.

| Component | Available points | Required evidence |
| --- | ---: | --- |
| SMTP exchange, version and cipher | 180 + 140 + 110 | One negotiation with all three recognized factors |
| Peer check | 30 | A recorded certificate validation pass on that hop |
| Signing method and key | 60 | One eligible verified signature earns 20. The other 40 are reserved for future standardized PQ signatures. |
| DKIM coverage | 30 | The same signature earns 20 for an exact signed From domain match and 10 for a complete canonicalized body without `l=`. |

Start a delivery or transport grade at 300. Add the measured factors, including
negative TLS penalties. A failed peer check caps that grade at 599. Saved
evidence cannot earn A+. Neither the TLS handshake signature nor the issuer
signature follows from a peer check. The [SMTP hop](https://www.rfc-editor.org/rfc/rfc3207.html#section-6)
can protect just one connection.

Without a complete exchange, an eligible message earns
`300 + round(550 × message points / 90)`. Compare grades within one scope.
A supplied key establishes a local check. Its publication and the sender's
authorization remain unknown. Keep each [DKIM result](https://www.rfc-editor.org/rfc/rfc6376.html#section-4.2)
and use only the strongest eligible signature. A failed signature receives
no credit. A known problem elsewhere still appears as `adverse`.

A recognized, unchecked RSA-SHA256 or Ed25519-SHA256 declaration earns
10 provisional points out of 90, giving **361**. It earns no verification
or signed coverage credit. An examined unsigned message, failed verification
or [prohibited RSA-SHA1](https://www.rfc-editor.org/rfc/rfc8301.html#section-3.1)
earns zero signing points. A declared MD5 or SHA-1 MIME digest earns no
credit and remains unverified. Zero observed points yields **300**.
An unexamined message with no usable evidence stays insufficient.

A partial SMTP record earns only the recognized parameter weights. Plaintext,
a failed upgrade or an unavailable upgrade earns zero transport points.
Advertising STARTTLS alone cannot establish a negotiated session.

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

**When a policy score is provisional.** QuReddy checks whether resolving
the gaps in `policy_gaps` could change the grade. It counts each applicable
control once and compares both ends of the possible range. Omitted checks and controls
marked inapplicable add no uncertainty. A confirmed absence earns zero.
For example, a failed SPF lookup or an unevaluated
[redirect](https://www.rfc-editor.org/rfc/rfc7208.html#section-6.1) leaves
100 points open. A definitive answer without an SPF record closes that gap.

| Example subtotal | Unresolved points | Report |
| --- | ---: | --- |
| 325 | 100 for SPF | 325 (F). Even 425 stays in F. |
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
If the fetch fails, the range becomes 450–575. Both ends fall in D, so
the report keeps D and lists the unresolved check on that receipt.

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
| SMTP transport | A recorded exchange describes that session. Without one, transport stays unassessed. A declared Null MX makes inbound transport inapplicable. |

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

The saved fixture earns **725 (B)** from `300 + 125 + 140 + 110 + 20 + 20 + 10`.
Changing only the negotiated group to X25519 yields **640 (C)**.
The verified message alone earns **606 (C)** from 50 of 90 message points.

## 13. Offline certificates

`scan cert` reads the [issuer signature](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.1.2)
and [subject public key](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2.7)
separately. The `certificate-v1` assessment uses the issuer-signature weight
from the [shared points table](../src/qureddy/core/_quscore_tables.py).
These points describe the algorithm. They do not establish certificate trust.

| Observed certificate | Issuer signature points | Explanation |
| --- | --- | --- |
| ML-DSA-87 issuer, RSA subject | 90/90 | The [ML-DSA identifier](https://www.rfc-editor.org/rfc/rfc9881.html#section-2) establishes the issuer’s parameter set. The subject key remains RSA. |
| Verified self-signature with RSA-2048 and SHA-256 | 20/90 | Verification binds the signing key to the measured 2048-bit key. |
| RSA issuer, ML-DSA-87 subject, no issuer key size | Unrated | The subject key and signature digest cannot supply the issuer’s RSA modulus size. |
| Multiple certificates | Unrated | Each observation remains in the report. The scan does not assign one signature to the whole input. |

To compare a captured leaf with its live TLS assessment, use the public
`certificate.pem` from a TLS output bundle. Run this in the bundle directory
with OpenSSL 3.5 available on your path.

```sh
qureddy scan cert certificate.pem --openssl "$(command -v openssl)" --format json |
  jq '.summary.quscore | {scope, status, certificate_algorithm, certificate_points, certificate_max, rating}'
```

A measured zero differs from an unrated signature, whose `certificate_points`
is `null`. The 300–850 score and letter are absent from the assessment of the
signature itself. TLS version, key exchange, cipher and
[CertificateVerify](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.2)
require session evidence.
