<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Email policy and signing evidence

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Concepts](README.md)

In the [saved delivery](../../tests/artifacts/reports/delivery.json), the
sender requests rejection when a message fails DMARC. The DKIM signature
passed verification. Did the receiver accept the message? Its decision
remains unknown. The receipt records the published policy and the
signature check, while the receiver fields are empty.

## Contents

1. [Inherited DMARC](#inherited-dmarc)
2. [Publisher request and receiver action](#publisher-request-and-receiver-action)
3. [Reporting destinations](#reporting-destinations)
4. [MTA-STS over HTTPS](#mta-sts-over-https)
5. [DKIM and ARC](#dkim-and-arc)

## Inherited DMARC

Start with the domain in the visible `From` address. QuReddy compares that
author domain with the policy publisher’s domain case-insensitively.
When they match, the `p` tag gives the requested treatment for failures.
For an inherited policy, an existing subdomain uses `sp` if present and
otherwise `p`. A missing subdomain uses `np` when supplied.

In the [subdomain example](../../tests/test_email_effective_dmarc.py),
`news.qureddy.test` inherits this record from `qureddy.test`.

```text
v=DMARC1; p=none; sp=reject; t=y; psd=n
```

The subdomain selects `sp=reject`. Test mode (`t=y`) lowers the request
one step to `quarantine`. On the parent domain itself, `p=none` stays
`none`. An existing alias still counts as an existing name if its
destination returns NXDOMAIN.
See [RFC 9989 §3.2.13](https://www.rfc-editor.org/rfc/rfc9989.html#section-3.2.13)
and [§4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7).

## Publisher request and receiver action

The [policy selector](../../src/qureddy/core/email_dmarc.py) applies test
mode once. For the example above, the `email.dmarc` finding records
`dmarc_request: quarantine`. That earns [100 policy points](../reports/quscore-methods.md#4-email).

To investigate one delivery, find its `tls.negotiation` record in the
saved report. Under `email.policy`, the published `dmarc` value is
`reject`, but `receiver_dmarc` and `receiver_action` are both `null`.
Obtain the receiver’s authentication result and disposition for that
message before attributing an action to the receiver.

## Reporting destinations

The aggregate (`rua`) and failure (`ruf`) findings share the policy lookup.
Each cites only the organization and authorization questions used for
its own destinations. An existence check appears when it affected selection.

## MTA-STS over HTTPS

With a valid indicator and an applicable route, a live email check requests
the policy over verified HTTPS on port 443. An aliased
[indicator](https://www.rfc-editor.org/rfc/rfc8461.html#section-3.1)
retains the original policy host. A lab zone requires a loopback `sts_port`.

The finding links the indicator, MX and `STSObservation` on `Evidence.email`.
A validated policy adds mode, lifetime, digest and MX match to the domain,
retrieval time and outcome. Saved policies use the same parser offline.

## DKIM and ARC

Live inbox findings cite the DKIM signature or ARC delivery first, followed
by TXT answers for the exact signing owners. A saved key supplies verification
material. Only a recorded lookup supplies DNS evidence. Supporting key
lookups earn zero policy points. `ScanResult.dkim_by_evidence()` indexes
signatures on the same asset.

[DNS evidence](dns-evidence.md) · [Email input priority](../reference/cli/email.md#email-input-priority) · [Saved messages](../reference/cli/saved-email.md#saved-email-evidence)
