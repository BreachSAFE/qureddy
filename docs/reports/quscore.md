# QuScore™ — Quantum Threat Exposure Score

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reports](README.md)

A service can negotiate hybrid TLS and still accept a connection that uses X25519 alone. In the [Cloudflare PQ test report](#cloudflare-pq-test-600-c), that second handshake cost 30 points. QuScore shows which protections earned credit and which exposures reduced the grade.

## Contents

1. [What does QuScore measure?](#1-what-does-quscore-measure)
2. [How do I read my grade?](#2-how-do-i-read-my-grade)
   - [Missing or limited grade](#what-if-a-grade-is-missing-or-limited)
3. [What changes my score?](#3-what-changes-my-score)
   - [Add the contributions](#add-the-contributions-from-the-report)
   - [Hybrid TLS and fallback](#why-can-hybrid-tls-13-still-earn-a-b)
   - [Deductions and grade limits](#apply-deductions-and-grade-limits)
4. [What do the reports show?](#4-what-do-the-reports-show)
   - [BadSSL](#badssl-398-f)
   - [Cloudflare PQ test](#cloudflare-pq-test-600-c)
   - [PQC lab](#pqc-lab-820-a)
5. [Where can I find the scoring rules?](#5-where-can-i-find-the-scoring-rules)

## 1. What does QuScore measure?

QuScore uses a **300–850 scale**. A higher score means the measured subject met more of its assessment criteria. A certificate can earn 850 for its keys, signature, permitted use and validity. To measure protection for data in transit, read the TLS session result for the service that presents it.

Start with the **scope** beside the number. A negotiated session shows what
protected one connection. An offer shows what a server made available.
A policy assessment describes published controls. Compare results only
when the target, scope, method and coverage match.

[![Three recorded TLS results. BadSSL scored 398 F for an offer, Cloudflare’s PQ test endpoint 600 C for a hybrid session with fallback and legacy exposures, and the local PQC lab 820 A+ for an alternate probe.](../diagrams/reporting/read-quscore.svg)](#4-what-do-the-reports-show)

## 2. How do I read my grade?

**680 earns B for TLS and C for a certificate.** TLS has a B+ band and
a maximum of 820. Other methods use the second set of thresholds below.
Each method also has its own eligibility rules.

| QuRating | TLS | Other methods |
| :---: | ---: | ---: |
| 🟢 **A+** | 800–820 | 800–850 |
| 🟢 **A** | 750–799 | 750–799 |
| 🟡 **B+** | 690–749 | — |
| 🟡 **B** | 650–689 | 700–749 |
| 🟠 **C** | 600–649 | 600–699 |
| 🔴 **D** | 450–599 | 450–599 |
| 🔴 **F** | 300–449 | 300–449 |

**Why does the meter reach 850 if TLS stops at 820?** All scored assessments
share a scale. Each method has its own factors and maximum. A qualifying
certificate can earn 850. The four TLS factors can add at most 520 to the base of 300.

### What if a grade is missing or limited?

| Status | What to check |
| --- | --- |
| **Limited** | A ceiling reduced the score. Compare the raw total with the published grade. |
| **Provisional** | Some points are known. Required evidence is still missing. |
| **Ungraded** | Check which required observations remain unresolved. |
| **Inventory only** | The report lists assets and evidence without assigning a grade. |

BreachSAFE defines the points and grade limits. NIST security categories
describe individual algorithms. A grade does not establish compliance.

## 3. What changes my score?

Each assessment has its own rules. The [Cloudflare report](#cloudflare-pq-test-600-c)
shows how a TLS grade combines evidence from a connection, its certificate
and other connections the server accepted.

### Add the contributions from the report

| Factor | Observed in the report | Points |
| --- | --- | ---: |
| Base | Starting score | 300 |
| Key exchange | X25519MLKEM768 | +125 |
| Protocol | TLS 1.3 | +140 |
| Cipher | AES-256-GCM | +110 |
| Leaf issuer signature | ECDSA-256 | +35 |
| **Subtotal** | | **710** |

### Why can hybrid TLS 1.3 still earn a B?

One client negotiated X25519MLKEM768. A second client offered only
X25519 and also connected. Only the first session used ML-KEM.

[![Two TLS 1.3 connections to the same server. One used X25519MLKEM768 and the control used X25519 alone.](../diagrams/reporting/tls-control-probes.svg)](../diagrams/reporting/tls-control-probes.svg)

If a medical record must stay private for 20 years, a recording of the
second session could still be sensitive when a sufficiently powerful
quantum computer becomes available. This is the
[harvest now, decrypt later](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography)
risk. The two connections establish that fallback is available. They do
not establish how often clients use it or that anyone forced a downgrade.

### Apply deductions and grade limits

Standalone X25519 cost **30 points** and capped the TLS grade at **689 B**.
With fallback alone the result would be **710 − 30 = 680 B**. The ceiling
does not reduce 680 further.

The test endpoint also accepted deprecated TLS (−20), 3DES (−35) and
static RSA (−25). Each category counts once. The complete result was
**710 − 30 − 20 − 35 − 25 = 600 C**.

A high grade can still accompany a failed certificate check. Read the
trust result separately before relying on a connection.

<!-- begin tls-policy:scores -->

**What happens when the ceiling binds?** In the [three-policy lab](../masterclasses/tls-security.md#6-from-post-quantum-support-to-enforcement),
the two hybrid runs had the same exchange, protocol, cipher and leaf issuer.

| TLS lab | Signed contributions | Raw | Ceiling | QuScore |
| --- | --- | ---: | ---: | ---: |
| Hybrid preferred | 300 + 125 + 140 + 110 + 90 - 30 | 735 | 689 | **689 B** |
| Hybrid required | 300 + 125 + 140 + 110 + 90 | 765 | 850 | **765 A** |
| Pure ML-KEM | 300 + 180 + 140 + 110 + 90 | 820 | 850 | **820 A+** |

With hybrid preferred, the listener accepted X25519 alone (`evidence/0006`).
That cost **30 points**. The fallback ceiling reduced
the raw score of **735** to **689 B**.
Both hybrid runs earned **125 points** for key exchange.
The ML-KEM-1024 exchange earned **180**.

[![CLI showing the 689 B assessment with X25519 accepted.](../samples/tls/policy/optional.svg)](../samples/tls/policy/optional.pdf)

<!-- end tls-policy:scores -->

## 4. What do the reports show?

These three assessments date from December 29 and 30, 2026.
Each preview shows the first page of a Quantum Threat Exposure Report.
Select a page to open the full PDF with its findings. The CycloneDX
cryptography bill of materials (CBOM) links each factor to its evidence.

| Jump to the report | Calculation | Evidence |
| --- | --- | --- |
| [BadSSL · 398 F](#badssl-398-f) | 300 + 70 + 88 + 20 − 20 − 35 − 25 | [TLS offer](../samples/tls/badssl.com.cdx.json) |
| [Cloudflare PQ test · 600 C](#cloudflare-pq-test-600-c) | 300 + 125 + 140 + 110 + 35 − 30 − 20 − 35 − 25 | [TLS session](../samples/tls/pq.cloudflareresearch.com.cdx.json) |
| [PQC lab · 820 A+](#pqc-lab-820-a) | 300 + 180 + 140 + 110 + 90 | [Alternate TLS probe](../samples/tls/pqc-lab.cdx.json) |

### BadSSL (398 F)

**Why did 22 findings produce only three deductions?** QuReddy deducts
points once per category. All the 3DES findings on page two cost 35
points together. The TLS offer earned 88 cipher points, 80% of the
110 points available for AES-256-GCM in a negotiated session.

[![BadSSL PDF, page one. The TLS offer scored 398 F after deductions for deprecated TLS, 3DES and static RSA.](../images/badssl-pdf.png)](../samples/tls/badssl.com.pdf)

### Cloudflare PQ test (600 C)

**Why did a hybrid session earn a C?** On
[Cloudflare’s test endpoint](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-and-zero-trust/),
`evidence/0000` shows X25519MLKEM768. A separate connection used X25519
alone (`evidence/0006`). That cost 30 points. Deprecated TLS, 3DES and
static RSA cost another 80, bringing **710 down to 600**.

[![Cloudflare PQ test PDF, page one. The TLS 1.3 session scored 600 C. The breakdown separates the X25519 fallback from three legacy exposures.](../images/cloudflare-pq-pdf.png)](../samples/tls/pq.cloudflareresearch.com.pdf)

<details>
<summary>Trace the Cloudflare score by evidence ID</summary>

| What the report shows | Points | Evidence ID |
| --- | ---: | --- |
| Base, hybrid exchange, TLS 1.3, AES-256-GCM and ECDSA-256 issuer | 710 | `evidence/0000`, `evidence/0069` |
| A second TLS 1.3 connection used X25519 alone | −30 | `evidence/0006` |
| Deprecated TLS accepted | −20 | `evidence/0016` |
| 3DES accepted | −35 | `evidence/0046` |
| TLS 1.2 static RSA accepted | −25 | `evidence/0059` |
| **Published TLS session score (710 − 30 − 80)** | **600 C** | — |

</details>

[View the same report in HTML](../samples/tls/pq.cloudflareresearch.com.html)

### PQC lab (820 A+)

**What earned the highest TLS grade?** The alternate probe negotiated
ML-KEM-1024 and AES-256-GCM. The handshake signature, leaf key and issuer
signature all used ML-DSA-87. The lab rejected X25519 alone and TLS 1.0,
1.1 and 1.2. QuReddy trusted the lab certificate only for this run.

[![Local PQC lab PDF, page one. The alternate TLS probe earned 820 A+ with ML-KEM-1024, ML-DSA-87 and explicit rejection of standalone X25519.](../images/pqc-lab-pdf.png)](../samples/tls/pqc-lab.pdf)

[Back to the comparison](#4-what-do-the-reports-show)

## 5. Where can I find the scoring rules?

- [Scoring rules by assessment](quscore-methods.md) lists the factors,
  point values, deductions and grade limits for each method.
- [Read and verify a report](quscore-usage.md) explains how to interpret
  terminal output, verify a saved score and use the result in automation.
