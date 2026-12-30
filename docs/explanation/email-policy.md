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

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

A domain scan can establish the publisher’s policy. A message, receipt or provider report supplies evidence about a particular signature or delivery.

## Contents

1. [Inherited DMARC](#inherited-dmarc)
2. [Publisher request and receiver action](#publisher-request-and-receiver-action)
3. [Reporting destinations](#reporting-destinations)
4. [MTA-STS over HTTPS](#mta-sts-over-https)
5. [DKIM and ARC](#dkim-and-arc)

## Inherited DMARC

Email compares the author and publisher domains case-insensitively. For
an inherited policy, an existing sender alias whose destination returns
NXDOMAIN follows the existing-subdomain rule (`sp`). The absent-name
rule (`np`) applies to a missing sender name when supplied.
See [RFC 9989 §3.2.13](https://www.rfc-editor.org/rfc/rfc9989.html#section-3.2.13)
and [§4.7](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.7).

## Publisher request and receiver action

The shared selector applies test mode once. For example, `p=reject; t=y`
and a direct quarantine request both yield an effective quarantine request
worth 100 units. `findings[].dmarc_request` records the publisher's request.
The receiver's action belongs to the delivery evidence.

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
