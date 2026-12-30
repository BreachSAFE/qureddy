<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# DNS evidence and domain reports

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

**Three usable answers, one assessed control, 300 provisional.** The
[sample snapshot](../how-to/read-dns-report.md#replay-a-snapshot) contains
TXT, MX and TLSA responses. QuReddy marks the import `complete`. The TXT
answer establishes that the domain has no SPF policy, so SPF earns zero.
The six remaining controls appear in `summary.quscore.gaps`.

Read `score` and `rating` separately. The one measured control gives this
report a numeric score of 300. The letter grade stays `null` until all
seven decisions are available. The [upper bound](dns-score.md#normalize-a-complete-assessment)
is `completion_max: 758` if the six open controls earn full credit and
SPF stays at zero. A [live check](dnssec.md#resolver-selection) is needed
to assess DNSSEC and DANE.

| Question | Start here |
| --- | --- |
| Which command checks a domain, a server or a message? | [Choose the subject](#report-subjects) |
| Why is DNSSEC `indeterminate` everywhere? | [Identify the resolver](dnssec.md#resolver-selection) |
| Why did a TLSA answer earn zero points or leave a gap? | [Trace the MX routes](smtp-dane.md#reading-smtp-dane-coverage) |
| Why is the score provisional? | [Read the example](../how-to/read-dns-report.md) or [compare two 550-unit results](dns-score.md#a-zero-and-a-gap) |
| Which lookup supports a finding? | [Resolve the evidence IDs](../reference/dns-observations.md#trace-a-finding) |
| How does a domain inherit policy? | [Email policy and signing evidence](email-policy.md#inherited-dmarc) |
| Which DNS fields survive export? | [Observation reference](../reference/dns-observations.md#public-observation-fields) |
| How do I reproduce a validation decision? | [Developer checks](../engineering/dns-verification.md#offline-regressions) |

## Contents

1. [Report subjects](#report-subjects)
2. [Shared collection](#shared-collection)
3. [Where the assessments diverge](#where-the-assessments-diverge)
4. [Question identity](#question-identity)

## Report subjects

Read `target.locator` first. The resolver supplies evidence about a domain.
Its address and port belong to the resolver connection. The domain itself
has a portless identity.

| Question | Command or input | Example report locator |
| --- | --- | --- |
| What does the domain publish directly? | [`scan dns`](../reference/cli/dns.md#mail-domain-dns) | `qureddy:dns:qureddy.test` |
| Which mail policy applies? | [`scan email` with a domain](../reference/email-profiles.md#live-domain-checks) | `email://qureddy.test` |
| What happened to a message with an unknown author domain? | [Saved message](../reference/cli/saved-email.md#saved-email-evidence) | `email:message:<run-id>` |
| Did a server complete a verified SMTP connection? | [`scan email` with a port](../reference/cli/smtp.md#smtp-server-targets) | `smtp://mx.qureddy.test:587` or `smtps://mx.qureddy.test:465` |
| What TLS parameters did the endpoint accept after STARTTLS? | [`scan tls` with `--starttls smtp`](../reference/cli/tls.md) | `tls://mx.qureddy.test:25` |

`DNSDomainTarget` uses the internal `qureddy:dns:` identifier for a set of
questions. A standard [`dns:` URI](https://www.rfc-editor.org/rfc/rfc4501.html#section-3)
identifies a record set and can name a DNS server. `EmailDomainTarget`
represents a domain or unbound message. `ScanTarget` represents a connection.

## Shared collection

[![Live responses, saved snapshots and email receipts feed DNSRecord. DNS and email apply separate assessments.](../diagrams/scanners/dns-assessment.svg)](../diagrams/scanners/dns-assessment.svg)

| Input | First step | Evidence owner |
| --- | --- | --- |
| Live domain | Resolve the policy owners and mail routes | The requested DNS or email domain |
| [Snapshot](../reference/cli/dns-snapshots.md#saved-dns-snapshots) | Validate the envelope, domain and each question | The DNS domain in the file |
| [Email receipt](../reference/email-profiles.md#interpret-combined-receipts) | Validate the receipt and read its supplied DNS records | The email asset |

One hostname can identify two assets, `dns.domain` and `email.domain`.
The caller supplies the asset to `dns_evidence`. Each observation retains
that asset's ID through report generation.

## Where the assessments diverge

| Stage | `scan dns` | `scan email` |
| --- | --- | --- |
| Collection | Direct policy TXT, CAA, MX and applicable TLSA | Mail policy, including inherited DMARC and applicable HTTPS checks |
| Evaluation | Classify publications before redaction. Score public observations. | Evaluate the receipt and link policy findings to the supporting observations. |
| Result | One DNS policy assessment | Policy, message, transport, delivery or provider assessment according to input |

Both paths produce a `ScanResult`. Canonicalization replaces temporary IDs
and updates the links that cite them. On reload, the DNS scorer recomputes
the assessment from the public observations and the collector recorded in
coverage. It rejects a mismatch. Report writers reuse the result offline.

## Question identity

The key is the normalized pair `(name, rrtype)`. Case and a trailing dot
cannot distinguish two captures. A snapshot rejects duplicate pairs and
owners outside its domain. Keep different resolvers or capture times in
separate snapshots. A live lookup can follow a hosted MX outside the domain.

[DNS command](../reference/cli/dns.md) · [Email command](../reference/cli/email.md) · [Snapshot format](../reference/cli/dns-snapshots.md#saved-dns-snapshots)
