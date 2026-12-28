# Harvest now, decrypt later

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

[![Diátaxis explanation](https://img.shields.io/badge/Di%C3%A1taxis-explanation-8250df?style=flat-square)](https://diataxis.fr/explanation/)
[![SCF Quantum Security](https://img.shields.io/badge/SCF-QTS%20domain-4b5563?style=flat-square)](https://securecontrolsframework.com/faqs/scf-qts-domain-quantum-security)
[![NIST PQC](https://img.shields.io/badge/NIST-PQC%20project-005ea8?style=flat-square)](https://csrc.nist.gov/projects/post-quantum-cryptography)

Harvest now, decrypt later (HNDL) is the confidentiality risk that gives
post-quantum key exchange migration its present-day timeline. An adversary can
retain encrypted traffic now and attempt decryption when a later capability
breaks the original key exchange.

## Contents

1. [Threat sequence](#1-threat-sequence)
2. [Why ephemeral classical exchange is affected](#2-why-ephemeral-classical-exchange-is-affected)
3. [Why migration cannot wait](#3-why-migration-cannot-wait)
4. [What hybrid exchange protects](#4-what-hybrid-exchange-protects)
5. [What it does not protect](#5-what-it-does-not-protect)
6. [How QuReddy uses this model](#6-how-qureddy-uses-this-model)
7. [Related documentation](#7-related-documentation)
8. [Further viewing](#8-further-viewing)

## 1. Threat sequence

The HNDL sequence is:

1. an adversary records an encrypted session and its public handshake data;
2. the adversary stores those bytes;
3. a later cryptanalytic capability breaks the classical key exchange;
4. the adversary derives the historical session secret and attempts
   decryption.

The target data must remain sensitive long enough for the later step to
matter. The required protection date therefore depends on data lifetime and
migration time, not only on a forecast for quantum hardware.

## 2. Why ephemeral classical exchange is affected

TLS 1.3 X25519 creates an ephemeral shared secret. Destroying the ephemeral
private values provides forward secrecy against later compromise of a
long-term certificate key.

A sufficiently capable quantum computer changes the assumption for the
elliptic-curve discrete logarithm problem itself. The captured public exchange
can then become useful even though the ephemeral private values were erased.
Forward secrecy against classical long-term key compromise is not the same as
post-quantum confidentiality.

## 3. Why migration cannot wait

Protection added after a session was captured cannot change that historical
session. An operator needs the post-quantum contribution in place before the
sensitive traffic crosses the network.

```mermaid
flowchart TD
    accTitle: Why the timing of a migration matters
    accDescr: A previously recorded session keeps its original protection. New traffic can benefit from a hybrid exchange once the service and its clients negotiate it.
    service["Traffic across a migration"]:::focus -->|Before| past["Recorded classical session"]
    service -->|After| future["New connection"]
    past --> exposure["Original HNDL exposure remains"]
    future -->|Classical exchange| exposure
    future -->|Hybrid exchange| hybrid["Added post-quantum protection"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

Migration also takes time across clients, servers, proxies, load balancers,
inspection systems, and operational policy. Evidence about current
negotiation is needed before scheduling that work.

## 4. What hybrid exchange protects

A correctly designed hybrid key exchange combines classical and post-quantum
secret contributions. Breaking the classical contribution later should not be
enough to derive the session key while the post-quantum contribution remains
secure.

For TLS, QuReddy requests `X25519MLKEM768` and records the negotiated group.
For SSH, it records recognized hybrid key exchanges in the server offer. These
are endpoint observations, not a proof about every connection path.

## 5. What it does not protect

Hybrid key exchange does not by itself protect:

- sessions captured before hybrid deployment;
- data available in plaintext at a compromised endpoint;
- future active impersonation through vulnerable authentication;
- certificate trust, hostname, revocation, or chain validation;
- traffic on another endpoint or path;
- application data stored outside the protected session.

Authentication migration and key exchange migration are related but separate
work.

## 6. How QuReddy uses this model

For a TLS report, read `summary.interpretation.hndl_exposure` alongside
the negotiated groups. Two scans can both show `transitional_hybrid`
readiness while the classical control changes the exposure.

| TLS key exchange evidence | HNDL exposure |
| --- | --- |
| Hybrid or pure post-quantum exchange observed, no classical path observed | `protected` |
| Hybrid or pure post-quantum exchange and a separate classical path observed | `protected_defeasible` |
| Only a classical exchange observed | `at_risk` |
| The scan cannot establish key exchange | `unknown` |

For example, if one TLS 1.3 probe negotiates `X25519MLKEM768` and a
second negotiates `X25519`, clients can still use the classical path.
Check the coverage receipts before interpreting an absent control result.

These rows describe [TLS posture](../../src/qureddy/scanners/common/posture.py).
An email policy check without an SMTP observation leaves exposure `unknown`.
A DNS report assesses publication and omits the traffic interpretation
entirely. The [posture status model](posture-status-model.md#5-output-contract)
explains how to read these fields.

## 7. Related documentation

- [Why hybrid post-quantum](why-hybrid-pq.md)
- [Threat model](threat-model.md)
- [NIST post-quantum cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography)

## 8. Further viewing

[![Your Encryption Isn't Quantum Safe, IBM Technology](https://img.youtube.com/vi/ecvCfTPRBrI/hqdefault.jpg)](https://www.youtube.com/watch?v=ecvCfTPRBrI)

- [Your Encryption Isn't Quantum Safe](https://www.youtube.com/watch?v=ecvCfTPRBrI)
  from IBM Technology explains the timing of harvest now, decrypt later.
