# Harvest now, decrypt later

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

A mail gateway can negotiate hybrid TLS and deliver a message signed
with RSA. The key exchange determines how well that hop protects
recorded traffic. The signing key determines the risk of future
signature forgery. The [saved delivery](#2-read-a-real-delivery-report)
shows both in one assessment.

## Contents

1. [What remains at risk](#1-what-remains-at-risk)
2. [Read a real delivery report](#2-read-a-real-delivery-report)
3. [Interpret a TLS fallback](#3-interpret-a-tls-fallback)
4. [Decide what to change first](#4-decide-what-to-change-first)

## 1. What remains at risk

Harvest now, decrypt later (HNDL) is the risk that someone stores encrypted
traffic today and can read it while the information still matters.
Consider a medical record sent through a gateway in January. Upgrading that
gateway in June can protect later connections. It cannot change the
protection on a copy of January’s traffic.

A fresh, ephemeral classical key exchange can provide forward secrecy
against later compromise of a long-term signing key. That guarantee assumes
the exchange itself remains secure. A hybrid group such as `X25519MLKEM768`
combines a classical exchange with ML-KEM. See [NIST’s explanation of HNDL](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography)
and the [TLS hybrid key agreement standard](https://www.rfc-editor.org/rfc/rfc10024.html).

## 2. Read a real delivery report

Open the [saved delivery JSON](../../tests/artifacts/reports/delivery.json)
or run this from the repository root with `jq`. It reads the recorded
evidence without contacting a mail server.

```sh
jq '{
  assessment: (.summary.quscore | {scope, status, score, rating}),
  exposure: .summary.interpretation.hndl_exposure,
  exchange: [.evidence[] | .negotiated_group | select(.)],
  signing: [.evidence[] | select(.evidence_type == "email.dkim.signature")
            | {algorithm, key_bits}]
}' tests/artifacts/reports/delivery.json
```

| Reported field | Result | What it tells you |
| --- | --- | --- |
| Delivery assessment | 725 (B), `limited` | The receipt covers one recorded delivery. It lacks the SMTP peer certificate check. |
| Negotiated group | `X25519MLKEM768` | The recorded TLS 1.3 hop used a hybrid exchange. |
| HNDL exposure | `protected` | QuReddy observed protection on that hop. Other relays and mailbox storage remain outside the measurement. |
| DKIM signing | `rsa-sha256`, 2048 bits | The saved verification passed. Future signature forgery remains a separate concern. |

The [delivery score](../quscore-methods.md#4-email) combines a base of 300,
375 points for the SMTP session and 50 for DKIM. A verified peer
certificate check would add 30 points.

[![The saved delivery scored 725 (B). The recorded SMTP hop used hybrid key exchange. An RSA signature passed verification. The report cannot establish the protection of other relays.](../diagrams/explanation/delivery-risks.svg)](../diagrams/explanation/delivery-risks.svg)

<details>
<summary>One delivery has separate transport and signing evidence</summary>

```mermaid
flowchart TD
    accTitle: One delivery has separate transport and signing evidence
    accDescr: The recorded SMTP hop used hybrid key exchange. An RSA signature passed verification. The report cannot establish the protection of other relays.
    Mail["Saved delivery · 725 B"]:::focus --> Hop["One SMTP hop"]
    Mail --> Key["DKIM signature"]
    Hop --> K["X25519MLKEM768"]
    K --> H["HNDL protected on this hop"]:::result
    Key --> DK["RSA-2048 · reported pass"]
    DK --> R["Review future forgery risk"]:::result
    Mail -.-> Unknown["Other hops unknown"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

DKIM authenticates signed message content. Replacing a signing key cannot
change an earlier TLS exchange. NIST specifies key establishment in
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and a digital signature
scheme in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
A signature standard alone does not establish support in a mail protocol.

## 3. Interpret a TLS fallback

For a TLS endpoint, compare `summary.interpretation.hndl_exposure` with
the negotiated groups and probe coverage. QuReddy can observe a hybrid
exchange on one connection and a classical exchange on another.

| TLS evidence | HNDL exposure | Decision |
| --- | --- | --- |
| Hybrid or post-quantum exchange observed, no classical path observed | `protected` | Confirm that the client paths you care about were covered. |
| Both hybrid or post-quantum and classical paths observed | `protected_defeasible` | Identify clients that still negotiate the classical option. |
| Only classical exchanges observed | `at_risk` | Prioritize paths carrying long-lived secrets. |
| No usable key exchange observation | `unknown` | Check reachability and missing probes before drawing a conclusion. |

These are [TLS decisions](../../src/qureddy/scanners/common/posture.py).
For email, an actual [recorded classical hop](../../src/qureddy/scanners/email/posture.py)
puts the delivery `at_risk` even if another hop used hybrid exchange.
A mail policy alone leaves exposure `unknown`. A standalone DNS assessment
omits the traffic interpretation altogether.

## 4. Decide what to change first

1. **Rank the data.** Record how long each class of traffic must remain
   confidential. Account for the time needed to update clients, proxies and
   partner gateways. A hardware forecast cannot supply that business deadline.
2. **Measure each path.** [Check one SMTP connection](../reference/cli/smtp.md#smtp-server-targets)
   for peer verification. [Check TLS after STARTTLS](../how-to/scan-tls.md)
   to look for fallback paths. An SSH offer alone cannot establish what a
   particular client selected.
3. **Separate the fixes.** Track key exchange migration and signing key
   replacement separately. Verify client compatibility before withdrawing a
   fallback. Compare the same targets and coverage after the change.

Continue with the [email security masterclass](../how-to/scan/masterclass/email-security.md),
the [posture fields](posture-status-model.md#5-output-contract) or
[NIST’s migration project](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc).
