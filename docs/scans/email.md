<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Check email policy, signatures and delivery

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Scans](README.md)

Suppose a customer asks whether a statement arrived over an encrypted
connection. The sender’s domain scored **750 (A)** for its published
policy. To answer the customer, find a record of the connection that
carried the message.

## Contents

1. [Choose the input](#1-choose-the-input)
2. [Compare domain policy with an SMTP offer](#2-compare-domain-policy-with-an-smtp-offer)
3. [Verify the original message](#3-verify-the-original-message)
4. [Check the recorded delivery](#4-check-the-recorded-delivery)

## 1. Choose the input

Choose the input to `qureddy scan email` by the question you need to
answer. Each input has a [different scoring scope](../diagrams/masterclasses/email-inputs.svg).

| Question | Input | What to check |
| --- | --- | --- |
| What does the sender publish? | Domain from the visible `From` address | [Mail policy](../reference/cli/email.md#live-domain-policy) and reporting destinations |
| Can the receiving gateway establish TLS now? | [Mail exchanger (MX) hostname and port](../reference/cli/smtp.md#smtp-server-targets) | Negotiated TLS and peer verification on one connection |
| Does the signature verify? | Original `.eml` and the signer’s public key | [DKIM verdict](../reference/cli/saved-email.md#saved-dkim-keys) and body coverage |
| What protected this delivery? | [Saved JSON receipt](../reference/cli/saved-email.md#delivery-receipts) | Recorded SMTP session, peer check and signature result |

For live policy checks, use a terminal with no redirected input or
[configured message source](../reference/cli/email.md#email-input-priority).
Use the [DNS scan](dns.md) to find the recipient’s MX hosts. For an
authorized gateway, replace `HOST` in `qureddy scan email HOST:25`. QuReddy
requires STARTTLS and checks the peer certificate. It sends no message.
A fresh connection cannot establish what happened to an earlier delivery.

## 2. Compare domain policy with an SMTP offer

The following examples need only Docker. Pull the image once while online.
All five scans read bundled files with container networking disabled.

```sh
docker pull docker.io/breachsafe/qureddy:latest
docker run --rm --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/profiles/qureddy.test.json --offline --format rich
```

Look for **750 (A) · Email policy only**. The saved policy reports secure
TLSA records that associate the mail route with a certificate or key.
The report leaves the gateway’s certificate match unverified.

Now inspect a separate record of a server offering a TLS upgrade.

```sh
docker run --rm --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/profiles/exchange.test.json --offline --format rich
```

The report shows **STARTTLS advertised yes** and **Insufficient · SMTP
transport**. The offer tells you the upgrade was available. To establish
that it succeeded, ask for the negotiated TLS version and cipher.

## 3. Verify the original message

Read the same signed message twice. On the second run, supply the saved
public key for DomainKeys Identified Mail (DKIM). For your own message,
preserve the original bytes and obtain the matching key from a trusted source.

```sh
docker run --rm --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.eml --offline --format rich

docker run --rm --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.eml --offline \
  --dkim-key /tests/artifacts/email/delivery-key.txt --format rich
```

The first run shows **361 (F)** and `unchecked`. The header names the
signature algorithm, but verification needs a key. The second shows
**606 (C)** and **Supplied key check passed**. The signed content
verified against that key. Both reports leave SMTP transport unassessed.

## 4. Check the recorded delivery

```sh
docker run --rm --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline --format rich
```

Look for **725 (B) · Email delivery**. The receipt records one encrypted
SMTP hop using TLS 1.3 and `X25519MLKEM768`. QuReddy imports the original
verifier’s DKIM pass. The delivery score combines 300 base points, 375
for transport and 50 for signing. The **606** score covers signing alone.
Compare scores within the same scope when measuring a change.

For the customer, report that **one recorded hop used encryption**.
The **TLS peer check** is `unknown`. Obtain the sender’s certificate
validation result and records for any other relays before describing
the entire route. In the [email masterclass](../masterclasses/email-security.md),
change one line of the message and see which check fails.
