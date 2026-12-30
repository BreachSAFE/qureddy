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

Start with a recorded result. Each walkthrough shows what the evidence
establishes, how QuReddy represents it and where the interpretation ends.

## Contents

1. [Choose a walkthrough](#1-choose-a-walkthrough)
2. [Continue by protocol](#2-continue-by-protocol)

## 1. Choose a walkthrough

[![A ticket leads to the architecture course. A mail delivery leads to email security. An IKE notification leads to a gateway response walkthrough.](../diagrams/masterclasses/choose-a-masterclass.svg)](../diagrams/masterclasses/choose-a-masterclass.svg)

<details>
<summary>Choose a course by the evidence in hand</summary>

```mermaid
flowchart TD
    accTitle: Choose a course by the evidence in hand
    accDescr: A ticket leads to the architecture course. A mail delivery leads to email security. An IKE notification leads to a gateway response walkthrough.
    A["What are you investigating?"]:::focus
    A --> B["A BadSSL finding"]
    A --> C["A signed message"]
    A --> D["An IKE rejection"]
    B --> E["Architecture<br/>Trace the report fields"]:::result
    C --> F["Email security<br/>Separate signer and transport"]:::result
    D --> G["IKE<br/>Interpret each exchange"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

| Course | Question to answer | Material |
| --- | --- | --- |
| [Product architecture](architecture.md) | Where did a finding's six references come from? | BadSSL screenshots, a certificate bundle and field-level comparisons |
| [Email security](../how-to/scan/masterclass/email-security.md) | Can a message have a classical signature and hybrid transport? | Message, DKIM key, delivery evidence and [saved exports](../../tests/artifacts/reports/) |
| [IKE and IPsec](ike.md) | How do three replies become one finding and no tunnel grade? | A strongSwan capture explained by mode, notification and confidence |

## 2. Continue by protocol

| Topic | Current guide |
| --- | --- |
| TLS versions, ciphers and hybrid negotiation | [TLS collection](../how-to/scan-tls.md) and [harvest now, decrypt later](../explanation/hndl.md) |
| DNSSEC, DANE and mail policy | [DNS evidence](../architecture/dns-evidence.md) and [mail input profiles](../reference/email-profiles.md) |
| SSH key exchange and host keys | [Read server offers](../how-to/scan-ssh.md) |
| X.509 and signature risk | [First certificate scan](../tutorials/your-first-scan.md) and [signing risk](../quscore-methods.md#how-to-read-signature-risk) |

Use the [standards index](../references/README.md) for the underlying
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
