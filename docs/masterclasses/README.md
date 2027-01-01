<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy masterclasses

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Use the [email lab](email-security.md#2-verify-a-message-and-change-one-line)
to see a verified message score 606 and then 300 after a one-line edit.
For a walkthrough with no installation, start with the
[mail gateway cutover](dns-security.md).

## Contents

1. [Choose a walkthrough](#1-choose-a-walkthrough)
2. [Continue by protocol](#2-continue-by-protocol)

## 1. Choose a walkthrough

| Course | Question to answer | Material |
| --- | --- | --- |
| [Product architecture](architecture.md) | Where did a finding's six references come from? | BadSSL screenshots, a certificate bundle and field-level comparisons |
| [Understanding TLS security in an era of accelerating cryptographic threats](tls-security.md) | Which TLS connections protect sensitive data against future quantum threats? | Interception cases, TLS trust boundaries, PQC lab, Cloudflare and BadSSL reports, hybrid enforcement test |
| [TLS gateway lab](tls-policy-lab.md) | Did a request reach the origin over a second protected connection? | Run two TLS listeners in Docker, match four HTTP observations and diagnose a gateway 502 |
| [DNS security](dns-security.md) | Can the team retire a gateway that still receives mail? | DNS answers, signed routes, a certificate mismatch and a delivery investigation |
| [Email security](email-security.md) | Can a message have a classical signature and hybrid transport? | Message, DKIM key, delivery evidence and [saved exports](../../tests/artifacts/reports/) |
| [IKE and IPsec](ike.md) | How do three replies become one finding and no tunnel grade? | A strongSwan capture explained by mode, notification and confidence |

## 2. Continue by protocol

| Topic | Current guide |
| --- | --- |
| TLS versions, ciphers and hybrid negotiation | [TLS collection](../scans/tls.md) and [harvest now, decrypt later](../concepts/hndl.md) |
| DNSSEC, DANE and mail policy | [DNS evidence](../concepts/dns-evidence.md) and [mail input profiles](../reference/email-profiles.md) |
| SSH key exchange and host keys | [Read server offers](../scans/ssh.md) |
| X.509 and signature risk | [First certificate scan](../getting-started/first-scan.md) and [signing risk](../reports/quscore-methods.md#how-to-read-signature-risk) |

Use the [standards index](../reference/standards.md) for the underlying
specifications and the [CLI reference](../reference/cli.md) for supported
commands.

<details>
<summary>Earlier course manuscripts</summary>

The [original collection](https://github.com/BreachSAFE/qureddy/tree/feat/email-masterclasses/docs/masterclasses)
contains eight protocol manuscripts and the email RFC matrix. These are
historical drafts. Their examples include commands such as `scan dtls`
and `scan webrtc` that the current CLI does not implement. The older
DMARC material predates [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html).

</details>
