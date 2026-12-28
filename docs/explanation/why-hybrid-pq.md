# Why hybrid post-quantum key exchange

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

[![Diátaxis explanation](https://img.shields.io/badge/Di%C3%A1taxis-explanation-8250df?style=flat-square)](https://diataxis.fr/explanation/)

A server can negotiate `X25519MLKEM768` and still present an RSA-signed
certificate. The first observation describes how the peers establish a
session secret. The second describes how the issuer signed a certificate.
QuReddy reports them separately.

## Contents

1. [Why combine two mechanisms](#1-why-combine-two-mechanisms)
2. [What the TLS and SSH scans establish](#2-what-the-tls-and-ssh-scans-establish)
3. [How fallback affects readiness](#3-how-fallback-affects-readiness)
4. [Key exchange and authentication](#4-key-exchange-and-authentication)

## 1. Why combine two mechanisms

A hybrid TLS group combines a classical exchange with a post-quantum key
encapsulation mechanism. For example, `X25519MLKEM768` pairs X25519 with
ML-KEM-768, one of the [FIPS 203 parameter sets](https://csrc.nist.gov/pubs/fips/203/final).
The goal is to preserve the session secret if either contribution remains
secure. [RFC 10024, sections 2–4](https://www.rfc-editor.org/rfc/rfc10024.html#section-2)
explain the choice of groups and how TLS 1.3 combines the contributions.

[![X25519 and ML-KEM-768 contribute to the same hybrid group. A separate certificate observation records the issuer signature algorithm.](../diagrams/explanation/hybrid-session.svg)](../diagrams/explanation/hybrid-session.svg)

<details>
<summary>Key establishment and certificate signatures in a hybrid TLS session</summary>

```mermaid
flowchart TD
    accTitle: Key establishment and certificate signatures in a hybrid TLS session
    accDescr: X25519 and ML-KEM-768 contribute to the same hybrid group. A separate certificate observation records the issuer signature algorithm.
    classical["X25519"] --> group["X25519MLKEM768"]:::focus
    pq["ML-KEM-768"] --> group
    group --> session["Hybrid key establishment"]:::result
    certificate["Server certificate"] --> signature["Issuer signature algorithm"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 2. What the TLS and SSH scans establish

The [TLS scanner](../how-to/scan-tls.md) requests `X25519MLKEM768` in
its primary readiness probe. The [probe plan](../../src/qureddy/scanners/tls/_collection.py)
also tests other hybrid groups, pure ML-KEM groups and a classical
X25519 control. A negotiated group identifies the choice for one
connection. It cannot establish a remote module's FIPS validation.

The [SSH scanner](../how-to/scan-ssh.md) reads the server's advertised
algorithm lists. A hybrid offer describes an option available to clients.
The scanner stops before it can observe a client's selection.

## 3. How fallback affects readiness

Suppose a TLS server accepts the hybrid probe and the classical control.
The result can show `transitional_hybrid` readiness alongside
`protected_defeasible` exposure because clients can still take the
classical path. See the [TLS fallback examples](hndl.md#3-interpret-a-tls-fallback).

The [posture model](posture-status-model.md#1-the-status-circuit) gives
a hybrid finding backed by negotiated or observed evidence priority
over a separate classical weakness. With only an advertised hybrid
option, a `classically_weak` finding takes priority. In both cases the
weakness keeps its severity.

## 4. Key exchange and authentication

Read the certificate issuer signature separately from the signature the
server uses in the live TLS handshake. A hybrid exchange establishes
neither the certificate's trust path nor the type of signing key in use.
SSH host keys can also remain classical.

The [recorded delivery](hndl.md#2-read-a-real-delivery-report) illustrates
the same distinction for mail. One SMTP hop used hybrid key exchange
while the message carried an RSA signature. The transport and message
signature require separate migration decisions.
