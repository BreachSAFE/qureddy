# Cryptography and security concepts

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Can a client still connect without a hybrid key exchange? In the
[saved Cloudflare TLS report](../samples/tls/pq.cloudflareresearch.com.json),
one connection negotiated `X25519MLKEM768` and another negotiated
`X25519` alone. To decide whether a required client used the hybrid group,
check that client’s connection record.

## Contents

1. [Topics](#topics)
2. [From observation to decision](#from-observation-to-decision)

## Topics

| Question | Explanation |
| --- | --- |
| Where do observations come from? | [How scanner evidence reaches a report](architecture.md) and [legacy OpenSSL coverage](legacy-openssl.md) |
| Which wallet observations came from the provider? | [Wallet accounts and provider evidence](wallet-evidence.md) |
| Why can a DNS policy be ungraded? | [DNS evidence](dns-evidence.md) and [zero points versus a gap](dns-score.md#a-zero-and-a-gap) |
| How does resolver trust affect a delivery route? | [DNSSEC](dnssec.md) and [SMTP DANE](smtp-dane.md) |
| Which policy applies to a message? | [Inherited policy and signatures](email-policy.md) |
| How did a configuration change affect TLS? | [TLS and STARTTLS comparisons](../reports/compare-scans.md#3-compare-three-postgresql-configurations) |
| What changes when a signed message is available? | [Mail policy, signatures and transport](../masterclasses/email-security.md#1-choose-the-evidence) |
| When can a compromised client expose AES-encrypted traffic? | [TLS paths, trust boundaries and packet evidence](quantum-threat-to-recorded-tls.md#12-where-confidentiality-fails) |
| Can a recorded TLS session be opened later? | [What a recording keeps](quantum-threat-to-recorded-tls.md), with the lab that opened one |
| How does evidence become an assessment? | [Posture and status](posture-status-model.md) and [scoring methods](../reports/quscore-methods.md) |
| How does a report preserve evidence? | [CBOM design](cbom-design.md) and [Markdown report design](markdown-output-architecture.md) |

## From observation to decision

The [threat model](threat-model.md) defines what a collector can observe.
Use the [posture assessment](posture-status-model.md) to interpret the
connections and the [CycloneDX inventory](cbom-design.md) to locate the
cryptographic components they used.

[![The threat model defines what the collector can establish. Key exchange evidence informs the posture assessment and the inventory records what the endpoint provided.](../diagrams/explanation/readiness-and-inventory.svg)](../diagrams/explanation/readiness-and-inventory.svg)

In the Cloudflare report, `summary.readiness` is `transitional_hybrid`.
The successful classical control explains why
`summary.interpretation.hndl_exposure` is `protected_defeasible`.
[Compare the two probes](hndl.md#3-interpret-a-tls-fallback) before
claiming that every client gets hybrid protection.
