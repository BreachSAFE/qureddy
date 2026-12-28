<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Local TLS lab contracts

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../docs/images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../docs/images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../../docs/README.md) › [Architecture](../../docs/explanation/scan-evidence.md)

## Contents

1. [Scope](#1-scope)
2. [Contracts](#2-contracts)
3. [Profile expectations](#3-profile-expectations)
4. [Acceptance boundary](#4-acceptance-boundary)

## 1. Scope

[`tls_contracts.py`](tls_contracts.py) defines the request and profile types for
the [loopback tests](test_tls_contracts.py). These types belong to the lab.
The product scanner does not import them.

## 2. Contracts

```mermaid
flowchart TD
    accTitle: What the local TLS lab exercises
    accDescr: The request describes the client settings and a loopback listener supplies one TLS exchange. The profile catalog records expectations separately.
    Request["TLSScanRequest"]:::focus --> Setup["Host, port, mode and optional SNI"]
    Setup --> Client["Lab client"]
    Server["Ephemeral loopback server"] --> Exchange["TLS 1.3 exchange"]:::result
    Client --> Exchange
    Profiles["TLSProfileCatalog"]:::focus --> Intent["Named profile expectations"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

`TLSScanRequest` carries a host, port, protocol label, direct or STARTTLS mode,
timeouts, and optional SNI. Its protocol field is a label, so the request does
not depend on an SMTP, IMAP, or other application client implementation.

`TLSProfileCatalog` is an immutable ordered lookup of descriptive lab
expectations shared by lab tests.

## 3. Profile expectations

The catalog names `rsa-1024`, `tls1.0-1.1`, and `3des-cbc`. Each entry records
descriptive fixture intent. The catalog does not generate weak keys, enable weak
protocols, select ciphers, or run client probes.

## 4. Acceptance boundary

The acceptance test generates a fresh RSA-2048 self-signed certificate under
pytest's temporary directory and runs one TLS 1.3 server/client exchange on
`127.0.0.1` with an ephemeral port. The listener is loopback-only. The test
does not use sudo, alter the operating system, contact public targets, or leave
certificate material in the repository.
