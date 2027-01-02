# QuScore scoring rules by assessment

[Reports](README.md) › [QuScore](quscore.md) · [Read and verify a report](quscore-usage.md)

Start with `summary.quscore.scope` and `summary.quscore.method` in the JSON report. A TLS assessment adds points for the selected path and deducts points for confirmed exposures. DNS converts policy units into a score. A missing DNS control can leave that score provisional.

## Contents

1. [Assessment scope and NIST categories](#1-assessment-scope-and-nist-categories)
2. [TLS and STARTTLS](#2-tls-and-starttls)
3. [SSH offers](#3-ssh-offers)
4. [Email](#4-email)
5. [Offline certificates](#5-offline-certificates)
6. [Standalone DNS](#6-standalone-dns)
7. [IKE exposure](#7-ike-exposure)
8. [Archived scoring](#8-archived-scoring)

## 1. Assessment scope and NIST categories

### What did QuReddy grade?

Each score answers one question. A TLS session can show which exchange
protected a connection. A DNS or email policy score shows which controls
a domain publishes. Neither policy score establishes that a message
traveled over a quantum-resistant connection.

| Command | Scored evidence | Method |
| --- | --- | --- |
| [TLS and STARTTLS](#2-tls-and-starttls) | One transport path, the endpoint leaf and confirmed exposures | `quscore-tls-v2` |
| [SSH](#3-ssh-offers) | Algorithms one server advertised before login | `ssh-offers-v1` |
| [Email policy](#4-email) | Controls published for a domain | `email-policy-v3` |
| [Email evidence](#4-email) | One message, SMTP hop, delivery or provider report | `email-v2` |
| [Certificate](#5-offline-certificates) | One certificate and its permitted uses | `certificate-v2` |
| [DNS](#6-standalone-dns) | Seven publication and authentication controls | `dns-policy-v2` |
| [IKE](#7-ike-exposure) | Gateway reply or established session | `ike-exposure-v2` |

Compare runs with the same **target, method, scope and coverage**.
A score can change because a different probe completed. Check the
observations before attributing a change to the server.

### When a grade is missing or limited

| Report | What it means | What to inspect |
| --- | --- | --- |
| **689 B · Limited** | A TLS ceiling reduced the published score. | Compare `raw_score` and `ceiling`. |
| **610 · Provisional** | The [Caddy scan](../samples/tls/caddy-local.cdx.json) measured transport but could not identify a unique endpoint leaf. | Check certificate evidence. The rating is `null`. |
| **506 · Provisional DNS** | [Five measured controls](../masterclasses/dns-security.md#why-506-can-be-provisional) earned 225 units. DNSSEC and DANE remain open. | Check `gaps` and `completion_max`. |
| **Insufficient · DNS** | No control could be assessed. | Check `coverage`. Both `score` and `rating` are `null`. |
| **Inventory only** | Wallet, directory and image scans report evidence without a numeric grade. | Review signing evidence, components and asset locations. |

A **measured zero** and a **missing observation** have different meanings.
Confirmed IKEv1 support earns the minimum grade, **300 F**. A silent
gateway leaves support unknown.

### NIST categories and QuScore

[NIST’s post-quantum transition guidance](https://csrc.nist.gov/pubs/ir/8547/final)
covers both key establishment and digital signatures. QuReddy reports
[each algorithm’s role](../diagrams/reference/algorithm-roles.svg) separately.
A category 5 signature can appear on a connection that used classical
key exchange.

**BreachSAFE defines the QuScore weights, deductions and grade limits.**
NIST security categories describe individual algorithm parameter sets.
A QuScore does not establish FIPS validation or regulatory compliance.

| Standard | Parameter sets | Categories in the same order |
| --- | --- | --- |
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM-512, 768, 1024 | 1, 3, 5 |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA-44, 65, 87 | 2, 3, 5 |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA 128, 192, 256, including s and f variants | 1, 3, 5 |

These are the categories claimed for the parameter sets. For a hybrid
exchange, the category applies to the post-quantum component. QuReddy
uses **0** for recognized classical algorithms. NIST categories start
at **1**. An unknown level stays `null`. Verify module validation
separately against the
[NIST CMVP records](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules).

### How to read signature risk

Ask two questions about the connection.

- **Could recorded traffic be decrypted later?** Inspect the negotiated
  exchange and the classical alternatives the server accepted.
- **Which signatures would need migration?** Check the handshake signature,
  the leaf public key and the issuer signature independently.

[![X25519 and ML-KEM-768 form one hybrid exchange. The certificate issuer signature is a separate observation.](../diagrams/explanation/hybrid-session.svg)](../diagrams/explanation/hybrid-session.svg)

In the [PostgreSQL comparison](../reference/starttls-profiles.md#32-postgresql-comparison),
the ML-DSA-87 certificate contributed category 5 on every run. The floor is the lowest
exchange category the server accepted.

| Scored exchange | Primary | Best offered | Floor |
| --- | ---: | ---: | ---: |
| [X25519](../samples/tls/postgres-before.cdx.json) | `null` | 0 | 0 |
| [X25519MLKEM768](../samples/tls/postgres-after.cdx.json) | 3 | 3 | 0 |
| [ML-KEM-1024](../samples/tls/postgres-pure.cdx.json) | `null` | 5 | 5 |

Read `summary.nist_levels` for exchanges. Only the primary hybrid-readiness
probe sets `negotiated`. An alternate probe can succeed while that field
remains null. The broader `nist_quantum_security_levels` inventory includes
signatures.

## 2. TLS and STARTTLS

Start with the [grade bands](quscore.md#2-how-do-i-read-my-grade).
A TLS path can earn up to 820 points. Check the evidence requirements
below before assigning a letter.

### What qualifies a TLS path for a higher grade?

Every letter requires an identifiable non-CA endpoint leaf. Each higher
band also requires the points for that band and all preceding conditions.

| Grade | Additional evidence |
| --- | --- |
| **B+** | TLS 1.3, an exchange matching category 3 or 5, AES-GCM or ChaCha20-Poly1305, and no confirmed standalone classical TLS 1.3 alternative. |
| **A** | ML-DSA-87 for the handshake signature, leaf public key and issuer signature. |
| **A+** | Pure ML-KEM-1024, AES-256-GCM and confirmed rejection of TLS 1.0, 1.1 and 1.2. |

[FIPS 203 §8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=49)
recommends ML-KEM-768 as the default parameter set. Requiring pure
ML-KEM-1024 for an A+ is BreachSAFE’s grading policy.

**Does A+ prove that X25519 was rejected?** No. The current method
deducts points for confirmed classical acceptance. A missing classical
control can leave fallback unknown even at 820 A+. Look for an explicit
rejection of the tested group before claiming the server refused it.

### Scoring pillars

Start at **300**. QuReddy takes the exchange, version and cipher from
one connection. It scores the issuer signature on the endpoint leaf
separately. The leaf can come from another connection to the same asset.

| Factor | Maximum | Example |
| --- | ---: | --- |
| Key exchange | +180 | X25519MLKEM768 earns 125 |
| Protocol | +140 | TLS 1.3 earns 140 |
| Cipher | +110 | AES-256-GCM earns 110 |
| Leaf issuer signature | +90 | ML-DSA-87 earns 90 |

The maximum is **300 + 180 + 140 + 110 + 90 = 820**.
A successful handshake alone earns no issuer points. Read the trust
check separately. A high transport grade can coexist with a chain
verification failure.

#### Why 735 points can produce 689 B

In this worked PostgreSQL example, a second connection succeeded with
X25519 alone. That observation changes both the arithmetic and the
highest eligible grade.

| Step | Calculation | Result |
| --- | --- | ---: |
| Add the four contributions | 300 + 125 + 140 + 110 + 90 | 765 |
| Deduct for confirmed fallback | 765 − 30 | 735 raw |
| Apply the B ceiling | min(735, 689) | **689 B** |

The ceiling limits the published score. The factor table still adds
up to the raw score when you include the base. The same deduction on
a 710-point path gives **680 B** because 680 already falls below 689.

### Negotiated paths and offers

QuReddy selects the first usable path in this order.

1. **TLS session** (`session`). The primary probe requests a particular
   group. A browser may select another group.
2. **Alternate TLS probe** (`tls_probe`). If the primary probe supplies
   no usable path, the highest-scoring complete alternate negotiation wins.
3. **TLS offer** (`tls_offer`). An accepted legacy suite supplies the
   version and 80% of positive cipher points, rounded down. The exchange
   earns zero because the probe did not measure it.

[![Two TLS 1.3 connections to the same server. One used X25519MLKEM768 and the control used X25519 alone.](../diagrams/reporting/tls-control-probes.svg)](../diagrams/reporting/tls-control-probes.svg)

### What costs points?

Successful probes across the endpoint can lower the selected path’s
score. Each category counts once, even if multiple suites or runtimes
confirm it.

| Confirmed exposure | Deduction |
| --- | ---: |
| SSLv3, TLS 1.0 or TLS 1.1 accepted | −20 |
| A weak cipher suite such as 3DES accepted | −35 |
| An obsolete TLS 1.2 exchange such as static RSA or finite-field DHE accepted | −25 |
| Standalone classical TLS 1.3 alongside a scored hybrid or pure PQ exchange | −30 and a B ceiling when graded |

If the selected path already has a negative factor for that category,
the category deduction replaces it. A timeout preserves earlier
successful observations. A failed check alone establishes no exposure.

A classical-only path earns the points for its own group. The fallback
penalty requires a separate successful classical connection alongside a
post-quantum exchange. The two connections show what the server accepts.
They cannot tell you how often clients use X25519 alone or whether an
attacker could force a downgrade. The
[hybrid session](https://www.rfc-editor.org/rfc/rfc9954.html#section-1.2)
retains its own protection.

For long-lived data, identify clients that still need classical fallback.
Once those clients support hybrid exchange, require it on the server.
Repeat the assessment to verify that the hybrid connection succeeds and
the server rejects X25519 alone.

### TLS point tables

These [weights](../../src/qureddy/core/_quscore_tables.py) apply to TLS
transport. Email uses the transport weights for a measured SMTP hop and
has its own [peer and signing rules](#4-email).

#### Key exchange (max +180)

| Group | Points | KEM category |
| --- | ---: | --- |
| ML-KEM-1024 | 180 | 5 |
| SecP384r1MLKEM1024 | 175 | 5, hybrid |
| ML-KEM-768 | 130 | 3 |
| X25519MLKEM768 | 125 | 3, hybrid |
| SecP256r1MLKEM768 | 120 | 3, hybrid |
| ML-KEM-512 | 90 | 1 |
| X25519 or secp384r1 | 40 | Classical |
| secp256r1 | 35 | Classical |
| ffdhe3072 | 30 | Classical |
| ffdhe2048 | 25 | Classical |

A registered group without a weight earns zero exchange points. The
protocol and cipher can still earn credit. [RFC 10024 §4](https://www.rfc-editor.org/rfc/rfc10024.html#section-4)
defines the hybrid groups. BreachSAFE assigns the points.

#### Protocol (max +140)

| Protocol | Base credit | Negotiated penalty | Offered penalty |
| --- | ---: | ---: | ---: |
| TLS 1.3 | 140 | — | — |
| TLS 1.2 | 70 | — | — |
| TLS 1.1 | 30 | −20 | −10 |
| TLS 1.0 | 0 | −30 | −15 |
| SSLv3 | 0 | −60 | −40 |

#### Cipher (max +110)

| Cipher | AES-256 | AES-128 |
| --- | ---: | ---: |
| GCM | 110 | 75 |
| CCM | 100 | 65 |
| CBC | 70 | 50 |

ChaCha20-Poly1305 earns 95. A recognized weak suite takes a penalty
instead of positive cipher credit.

<details>
<summary>How QuReddy ranks weak suites before endpoint deductions</summary>

| Family | Negotiated | Offered |
| --- | ---: | ---: |
| NULL or EXPORT | −60 | −40 |
| RC4 or anonymous | −50 | −25 |
| DES | −40 | −20 |
| 3DES | −30 | −15 |
| Other recognized weak families, including IDEA | −20 | −10 |

These weights and the legacy protocol penalties rank candidate paths.
After selection, apply the [endpoint deductions](#what-costs-points)
once per confirmed category.

</details>

#### Leaf issuer signature (max +90)

| Issuer signature on the leaf | Points |
| --- | ---: |
| ML-DSA-87 / 65 / 44 | 90 / 65 / 50 |
| SLH-DSA 256 / 192 / 128, SHA2 or SHAKE, s or f | 75 / 60 / 45 |
| Verified ECDSA-384 / 256 | 40 / 35 |
| Verified RSA-4096 / 3072 / 2048 | 30 / 25 / 20 |
| EdDSA | 25 |
| Weak digest, RSA-1024, unknown RSA or ECDSA signer size, or unclassified signature | 0 |

For RSA and ECDSA, QuReddy verifies the leaf signature against the captured
chain or a possible self-signature. A P-256 leaf signed by a verified
RSA-3072 issuer earns **25**. The digest name alone cannot establish
the signer’s key size. [Offline certificates](#5-offline-certificates)
use a separate rubric.

### Check a grade cap

Hold TLS 1.3, X25519MLKEM768 and AES-256-GCM fixed. These worked examples
assume no other deductions. The first three use an ML-DSA-87 leaf key
and issuer signature.

| Change | Raw | Published | Reason |
| --- | ---: | --- | --- |
| ML-DSA-87 handshake, no confirmed fallback | 765 | **765 A** | All three A requirements met |
| Handshake signature unknown | 765 | **749 B+** | A requires the handshake signature too |
| ML-DSA-87 handshake, X25519 also accepted | 735 | **689 B** | Fallback deduction and ceiling |
| Identifiable leaf, RSA issuer size unknown | 675 | **675 B** | Zero issuer points |
| No identifiable leaf | 675 | **675 provisional** | Transport subtotal only |

## 3. SSH offers

**What can a client choose before login?** QuReddy reads the
[server’s algorithm lists](../scans/ssh.md) and closes the
connection before either side selects a session algorithm.

The [SSH scorer](../../src/qureddy/core/ssh_score.py) starts at 300.
It needs a classifiable host key and at least one offered exchange with
a recorded level. Classical level 0 counts.

| Factor | Available points |
| --- | ---: |
| Best exchange | 125 PQ or recognized hybrid, 50 classical |
| Weakest exchange | 125 PQ or recognized hybrid, 50 classical |
| Weakest host key | 150 PQ, 75 classical |
| Weakest cipher | 100 |
| Weakest MAC | 50 |

A linked `classically_weak` finding gives that offer zero. Missing cipher
or MAC evidence earns zero. Unknown algorithms stay outside the ranking.
Repeated names count once per role.

For example, `sntrup761x25519-sha512` is a recognized hybrid with no NIST
category. Alone, it cannot satisfy the exchange-level requirement.
Adding `curve25519-sha256` supplies level 0 and sets the floor. With
`ssh-ed25519`, `aes128-ctr` and `hmac-sha2-256`, the result is
**300 + 125 + 50 + 75 + 100 + 50 = 700 B**.

## 4. Email

**Which part of the delivery did you observe?** A domain lookup establishes
published controls. A message can establish signature evidence. An SMTP
connection measures one hop. Each [type of email evidence](../masterclasses/email-security.md#1-choose-the-evidence)
has its own score.

### Domain policy

Start at 300 when at least one applicable control can be assessed.
Each control contributes once. All email grades stop at **799**.

| Control | Credit |
| --- | ---: |
| DMARC reject / quarantine / none | 150 / 100 / 0 |
| [SPF hard-fail fallback](../concepts/dns-score.md#spf) without an earlier catch-all pass | 100 |
| TLS reporting destination | 50 |
| MTA-STS indicator alone | 25 |
| Authenticated, active MTA-STS enforce policy covering the MX routes | 125 total, replacing 25 |
| DNSSEC-secure DANE publication across applicable routes | 125 |

**Why can 725 appear with or without a B?** DMARC reject, SPF hard fail,
TLS reporting and enforced MTA-STS give `300 + 150 + 100 + 50 + 125 = 725`.

- If DANE is conclusively absent, it earns zero. The result is **725 B**.
- If the DANE check is unresolved, 125 points remain open. The result is
  **725 provisional**, with a possible range of **725–799** after the cap.

Read `policy_gaps`. A confirmed absence, an unresolved lookup and an
inapplicable control have different effects. When no control can be
assessed, both score and rating remain null.

<details>
<summary>How DMARC, MTA-STS and DANE affect the range</summary>

**DMARC.** QuReddy selects the effective `p`, `sp` or `np` policy.
Under [RFC 9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7),
`t=y` lowers reject to quarantine and quarantine to none. When domain
existence is unknown, a possible quarantine or reject earns the common
100 points and leaves 50 unresolved.

**MTA-STS.** A saved policy alone cannot prove its origin. If a retrieval
fails or MX coverage is unknown, retain the indicator’s 25 points and
show the range. An inactive policy or a confirmed mismatch earns zero.
With no retrieval attempt the indicator earns 25 without opening a gap.

**DANE.** QuReddy checks the MX selection and each applicable route.
The [supported TLSA associations](../concepts/smtp-dane.md#reading-smtp-dane-coverage)
use usage 2 or 3, selector 0 or 1, and a SHA-256 or SHA-512 digest.
A published association alone cannot establish a peer certificate match.

</details>

### Message, transport and delivery

[![One delivery scored 725 B. Its SMTP hop used hybrid exchange and its DKIM signature used RSA-2048. Other hops and the peer certificate check remain unresolved.](../diagrams/explanation/delivery-risks.svg)](../../tests/artifacts/reports/delivery.json)

The [recorded delivery](../../tests/artifacts/reports/delivery.json) earned
**725 B** for a different reason than the policy example. SMTP contributed
375 points and DKIM contributed 50.

| Evidence | Calculation | Points |
| --- | --- | ---: |
| X25519MLKEM768, TLS 1.3, AES-256-GCM | 125 + 140 + 110 | 375 |
| Verified DKIM, exact signed From domain, full body coverage | 20 + 20 + 10 | 50 |
| Recorded peer validation | No check supplied | 0 |

A recorded peer pass adds 30. A failed peer check in a saved transport
or delivery caps the score at 599. A [live SMTP check](../reference/cli/smtp.md#smtp-server-targets)
that cannot verify the peer or establish required STARTTLS has no transport
grade. The outcome distinguishes a missing upgrade, a failed negotiation
and a connection failure.

A message alone uses `300 + round(550 × signing points / 90)`, subject
to the email ceiling. The strongest eligible signature supplies the points.
The method reserves 40 of the 90 points for future PQ signatures.

| Change to the recorded evidence | Scope | QuScore |
| --- | --- | ---: |
| Use X25519 alone | Delivery | 640 C |
| Record a failed DKIM check | Delivery | 675 C |
| Record a failed SMTP peer check | Delivery | 599 D |
| Verify the original message using the supplied key | Message | 606 C |
| Read the supported DKIM declaration without a key | Message | 361 F |
| Examine an unsigned message or a failed signature alone | Message | 300 F |

A supplied key establishes local verification. Its publication and sender
authorization remain separate questions. For a mixed report, inspect
`summary.policy_score` alongside `summary.quscore`.

### Provider reports

QuReddy uses the lowest reported daily TLS fraction times
550, rounded down, plus the base. Without a measured rate, an explicit
encryption compliance pass earns 100. An attributed Microsoft receiver
DKIM pass also earns 100. A provider verdict supplies no local key-strength
credit.

### Reproduce an email score

Run the saved examples from the repository root.

```sh
sh scripts/repro-email-quscore.sh
qureddy scan email tests/fixtures/email/delivery.json --format json | jq '.summary.quscore'
```

## 5. Offline certificates

**Is this certificate suitable for its stated use?** QuReddy examines
one PEM or DER certificate. A certificate grade cannot establish a
trusted chain, revocation status, a hostname match or the key exchange
a service negotiates.

### Where the points come from

Start at 300. The [algorithm weights](../../src/qureddy/core/certificate_strength.py)
contribute up to 200 for the subject key and 150 for the issuer signature.
Compatible usage and validity at scan time each add 100.

| Algorithm or tier | Subject | Issuer |
| --- | ---: | ---: |
| PQ category 5 | 200 | 150 |
| PQ category 3 | 175 | 125 |
| PQ category 2 | 155 | 110 |
| PQ category 1 | 140 | 100 |
| RSA ≥3072, EC ≥256 or EdDSA | 110 | 80 |
| RSA 2048–3071 or EC 224–255 | 85 | 60 |
| X25519 or X448 agreement key | 110 | — |
| Supported RSA or ECDSA signature, issuer size unknown | — | 40, limited |

A verified self-signature can establish the issuer size from the subject
key. A+ requires category 5 for both subject and issuer. Otherwise the
ceiling is 799. A known weak key, MD5 or SHA-1 issuer signature, incompatible
use or invalid dates caps the grade at **449 F**. Missing required evidence
leaves the grade unresolved.

### Why a post-quantum certificate can earn F

An ML-DSA-87 signing key and an ML-KEM-1024 recipient key can each earn
850 when signed with ML-DSA-87, valid and used correctly. The same usage
bit has different consequences for the two keys.

| Certificate | Calculation | Result |
| --- | --- | ---: |
| ML-DSA-87 with digital signature usage | 300 + 200 + 150 + 100 + 100 | 850 A+ |
| ML-KEM-1024 with key encipherment only | 300 + 200 + 150 + 100 + 100 | 850 A+ |
| ML-DSA-87 with key encipherment enabled | 300 + 200 + 150 + 0 + 100 | 750 raw → 449 F |
| RSA-4096 with verified SHA-256 self-signature | 300 + 110 + 80 + 100 + 100 | 690 C |

[ML-DSA usage rules](https://www.rfc-editor.org/rfc/rfc9881.html#section-5)
prohibit `keyEncipherment`. For [ML-KEM](https://www.rfc-editor.org/rfc/rfc9935.html#section-5),
a present `keyUsage` extension must contain only `keyEncipherment`.

To inspect certificates from a TLS bundle, run this in the directory
containing `certificates.pem`. The file can hold the full presented chain.

```sh
docker run --rm --network none -v "$PWD/certificates.pem:/cert.pem:ro" \
  docker.io/breachsafe/qureddy:latest scan cert /cert.pem --format json |
  jq '{id: .evidence[0].id, reason: .summary.quscore_reason, assessment: .summary.quscore}'
```

## 6. Standalone DNS

**Why can two domains earn 550 units and only one receive a grade?**
One has a measured zero. The other has an unresolved control.

[![With all seven controls measured, 550 of 600 units earns 804 A+. With CAA unresolved, the same 550 units leave the grade open.](../diagrams/architecture/dns-score.svg)](../concepts/dns-score.md#standalone-dns-scoring-budget)

| Publication control | Maximum units |
| --- | ---: |
| DMARC | 150 |
| SPF | 100 |
| TLS reporting | 50 |
| CAA | 50 |
| MTA-STS indicator | 25 |
| DNSSEC | 100 |
| DANE | 125 |
| **Total** | **600** |

[Saved snapshots](../reference/cli/dns.md#saved-dns-snapshots) can establish
up to **375 publication units**. The remaining 225 require live evidence.
A proven unsigned delegation can establish a zero. A missing authenticated
data flag alone leaves trust unresolved.

With at least one control measured, scale earned units against the full
budget and round once, with ties up.

```text
QuScore = 300 + round_half_up(550 × earned units / 600)
```

Full publication credit with measured zeros for DNSSEC and DANE gives
**300 + round_half_up(550 × 375 / 600) = 644 C**.
With five controls assessed, 375 units give **644 provisional**. The two
unresolved controls can add up to 225 units. Only complete coverage earns a
letter grade. Check `coverage` and `gaps` before comparing results.

[Diagnose an ungraded DNS report](../diagrams/reference/ungraded-dns.svg) · [Configure a validating resolver](../reference/email-profiles.md#use-a-trusted-dns-validator) · [Check an SMTP peer](../reference/cli/smtp.md#smtp-server-targets)

## 7. IKE exposure

**Did the gateway reply, and what did it disclose?** QuReddy adds one
contribution to the 300-point base. The lowest applicable score wins across
attempts, transports and installed sessions. Repeated replies earn the same
score as one reply.

| Evidence | Points | Limited QuScore | Scored rule |
| --- | ---: | ---: | --- |
| [Libreswan rejected the IKEv2 proposal](../samples/ike/libreswan-reply.pdf) | +300 | **600 C** | `ike.proposal.rejected` |
| [OpenIKED reported MODP 1024, group 2](../samples/ike/openiked-weak.pdf) | +150 | **450 D** | `ike.dh.weak` |
| [strongSwan accepted IKEv1 Main Mode](../samples/ike/strongswan-main-replay.pdf) | +0 | **300 F** | `ike.v1.present` |
| Silence or collection failure alone | | Unscored | |

The [registry](../../src/qureddy/data/registry.json) assigns **600 C** to a
valid notification, an IKEv2 handshake reply or an established IKEv2 session.
A weak group, prohibited transform or 3DES lowers the score to **450 D**.
Confirmed IKEv1 support sets **300 F** even when the gateway also supports IKEv2.
The [scorer](../../src/qureddy/core/protocol_score.py) keeps one evidence ID
on the factor. The first matching rule in each band resolves ties.

BreachSAFE sets the points. [RFC 7296 §2.7](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.7)
defines proposal selection, [RFC 8247 §2.4](https://www.rfc-editor.org/rfc/rfc8247.html#section-2.4)
discourages group 2, and [RFC 9395 §3](https://www.rfc-editor.org/rfc/rfc9395.html#section-3)
deprecates IKEv1. A rejection establishes reachability from this client.
Check peer authentication and ESP protection in the [session records](../scans/ike.md#81-review-strongswan-sessions-offline).

## 8. Archived scoring

### Clean legacy bonus (max +30)

Earlier `quscore-v1` reports graded the endpoint. The current
`quscore-tls-v2` method grades one path and accounts for confirmed
exposures. Legacy protocol rejection contributes to A+ eligibility
and adds **zero bonus points** today.

<details>
<summary>Read the historical PostgreSQL and BadSSL calculations</summary>

[![Archived PostgreSQL scores. Changing X25519 to X25519MLKEM768 increased the old endpoint score from 710 to 795. Both runs included a 30-point bonus.](../diagrams/architecture/postgres-quscore.svg)](../reference/starttls-profiles.md#32-postgresql-comparison)

Under the earlier method, the PostgreSQL listener earned 670 points
before exchange credit. The base, protocol, cipher, issuer and clean
sweep contributed `300 + 140 + 110 + 90 + 30`.

| Archived CBOM | Calculation | Historical grade |
| --- | --- | ---: |
| [X25519](../samples/tls/postgres-before.cdx.json) | 670 + 40 | 710 B |
| [X25519MLKEM768](../samples/tls/postgres-after.cdx.json) | 670 + 125 | 795 A |
| [ML-KEM-1024](../samples/tls/postgres-pure.cdx.json) | 670 + 180 | 850 A+ |

A clean sweep with a scored suite added 30. A completed sweep with one
to three weak families added 15. Four or more families, no measured
suites or an unavailable sweep added zero. The [archived BadSSL scan](../samples/badssl/scan.json)
counted repeated 3DES findings as one family.

</details>

[Return to the grade table](quscore.md#2-how-do-i-read-my-grade) · [Browse sample reports](sample-output.md) · [CLI reference](../reference/cli.md)
