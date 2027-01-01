<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# DNS policy score

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Concepts](README.md)

A measured failure contributes zero units. A partial assessment shows the points earned so far and reserves the letter grade for complete coverage. Compare [two results with 550 units](#a-zero-and-a-gap) to see why.

## Contents

1. [Standalone DNS scoring budget](#standalone-dns-scoring-budget)
2. [SPF](#spf)
3. [DMARC](#dmarc)
4. [MTA-STS](#mta-sts)
5. [TLS-RPT](#tls-rpt)
6. [CAA](#caa)
7. [DNSSEC control](#dnssec-control)
8. [A zero and a gap](#a-zero-and-a-gap)
9. [Normalize a complete assessment](#normalize-a-complete-assessment)
10. [Quantum readiness](#quantum-readiness)

## Standalone DNS scoring budget

`dns-policy-v2` has seven controls worth **600 units**. `summary.quscore.publication`
reports the five direct controls (375 units). `summary.quscore.coverage`
counts measured decisions across all seven, including zeros. DANE and
DNSSEC account for the other 225 units.

| Control | Question or evidence | Maximum units |
| --- | --- | ---: |
| [SPF](#spf) | TXT at the domain | 100 |
| [DMARC](#dmarc) | TXT at `_dmarc.<domain>` | 150 |
| [MTA-STS](#mta-sts) | TXT at `_mta-sts.<domain>` | 25 |
| [TLS-RPT](#tls-rpt) | TXT at `_smtp._tls.<domain>` | 50 |
| [CAA](#caa) | CAA at the domain | 50 |
| [DANE](smtp-dane.md#decide-the-dane-contribution) | MX selection and SMTP TLSA for every route | 125 |
| [DNSSEC](#dnssec-control) | Live trust for the four TXT owners, MX and CAA | 100 |

## SPF

QuReddy checks the order of literal SPF mechanisms. A hard-fail fallback
earns 100 units unless a catch-all pass takes effect first.

| TXT policy | SPF units | Reason |
| --- | ---: | --- |
| `v=spf1 ip4:192.0.2.0/24 -all` | 100 | Other senders reach the hard fail. |
| `v=spf1 ip4:0.0.0.0/0 -all` | 0 | The first mechanism authorizes every IPv4 address. |
| `v=spf1 +all` or `v=spf1 all` | 0 | The first mechanism authorizes both address families. |
| `v=spf1 -all +all` | 100 | Evaluation ends at the first `all`. |
| `v=spf1 redirect=sender.example` | Gap | The redirect target supplies the fallback. |

The DNS check flags a literal catch-all pass as [`dns.spf.broad_pass`](../scans/dns.md#reproduce-a-catch-all-spf-finding).
To evaluate an actual sender, check the receiver’s SPF result for the
connecting IP and envelope identity. See [RFC 7208 §4.6.2](https://www.rfc-editor.org/rfc/rfc7208.html#section-4.6.2)
and [§5.6](https://www.rfc-editor.org/rfc/rfc7208.html#section-5.6).

## DMARC

The direct effective request earns 150 for rejection, 100 for quarantine
or zero for monitoring. A confirmed absence at the direct owner also
earns zero. With the other six controls at full credit, that leaves
450 units and **713 B**.
[Email policy selection](email-policy.md#inherited-dmarc) also considers ancestor policies.

## MTA-STS

A valid indicator earns 25 units. For this control, the DNS assessment stops at TXT.
[Email policy retrieval](email-policy.md#mta-sts-over-https) can check the published
document and match it to the mail routes.

## TLS-RPT

A supported reporting destination earns 50 units. The report keeps the
classification and removes the destination URI.

## CAA

An ordinary issuance restriction in `issue` earns 50 units, including
explicit denial. A record with only `issuewild` or `iodef` earns zero.
A direct NODATA reply also earns zero. The
[ancestor policy](https://www.rfc-editor.org/rfc/rfc8659.html#section-3)
remains unknown. A malformed answer, an unknown critical tag or an
unusable response leaves a gap.

## DNSSEC control

The six required questions each need a live trust decision. All six secure
earn 100 units. A proven insecure path earns zero once all six decisions are
available. One unresolved decision leaves a gap. TLSA trust is evaluated
under [DANE](smtp-dane.md#decide-the-dane-contribution).

## A zero and a gap

**5/7 controls assessed** means five decisions. Read the **Result** column
to see how many earned credit. For example, DMARC reject, an MTA-STS
indicator and a TLS-RPT destination can earn 150 + 25 + 50 units. If SPF
and CAA earn zero, all five publication checks still count. The publication
subtotal is **225/375**. The overall score uses **225/600** while DANE and
DNSSEC remain unresolved. [Read the five-control PDF](../samples/dns/five-controls.pdf) or [replay the snapshot](../masterclasses/dns-security.md#why-506-can-be-provisional).

**Partial credit** also counts as assessed. DMARC quarantine earns 100 of
150 units. A dash in **Units** means QuReddy assigned no value. Follow the
[DNS observations](dnssec.md#from-dns-query-to-pdf) for an **Unresolved**
check. **Not applicable** for DANE means the domain published a Null MX.

Suppose the other six controls earned their full 550 units.
Only the CAA observation changes.

| CAA evidence | Earned | Assessed | `gaps` | `score` | `rating` |
| --- | ---: | ---: | --- | ---: | --- |
| Authenticated answer with only `issuewild` | 550 | 7/7 | `[]` | 804 | A+ |
| Authenticated answer with an unknown critical tag | 550 | 6/7 | `["caa"]` | 804 provisional | `null` |

Both answers can satisfy the **DNSSEC** check. Only the first lets
QuReddy decide whether ordinary issuance is restricted. A timeout would
also affect DNSSEC. It would change two controls.

[![Seven assessed controls produce a numeric grade. A gap preserves earned units and leaves the grade open.](../diagrams/architecture/dns-score.svg)](../diagrams/architecture/dns-score.svg)

## Normalize a complete assessment

QuReddy checks each contribution against its limit, sums the units and
rounds once, with ties rounded up.

```text
score = 300 + round_half_up(550 × earned / 600)
  804 = 300 + round_half_up(550 × 550 / 600)
```

Seven measured zeros yield 300 (F). Full credit yields 850 (A+).
For partial results, [`completion_max`](../../src/qureddy/core/dns_score.py)
holds the measured controls fixed and gives every open control full credit.
Both calculations use the same 600-unit budget.

| Evidence | Earned units | `score` | `rating` | `completion_max` |
| --- | ---: | ---: | --- | ---: |
| [Saved snapshot](dns-evidence.md) with only SPF measured | 0 | 300 | `null` | 758 |
| DANE and DNSSEC open, all other controls measured | 225 | 506 | `null` | 713 |
| All seven decisions measured with zero credit | 0 | 300 | F | `null` |

In the snapshot, SPF has already lost its 100 units. Even if the
remaining controls earn all 500 available units, the result can reach
only `300 + round_half_up(550 × 500 / 600) = 758`. Raising it further
requires a change to a measured control. If no control can be measured,
the report shows `insufficient` and leaves the number and letter empty.
Null MX makes DANE inapplicable, so QuReddy omits a numeric upper bound.

## Quantum readiness

`summary.readiness` is `not_applicable` for DNS, even with a full policy
grade. Use a [TLS assessment](../scans/tls.md) to examine the
exchange negotiated by a particular service.

[DNS evidence](dns-evidence.md) · [Check a report](../scans/dns.md#replay-a-snapshot) · [DANE contribution](smtp-dane.md#decide-the-dane-contribution)
