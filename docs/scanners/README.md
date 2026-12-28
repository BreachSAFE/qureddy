<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy scanners

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Choose a scanner by what you want to measure. For example, a TLS scan
records the certificate a service presents. An image inventory can also
find certificates the service never uses.

## Contents

1. [Network services and mail](#network-services-and-mail)
2. [Certificates, wallets and software](#certificates-wallets-and-software)

## Network services and mail

| Command | Start here | More detail |
| --- | --- | --- |
| `scan tls` | [TLS and STARTTLS](tls/README.md) | [Custom SNI](tls/custom-sni.md), [14 upgrade modes](../reference/starttls-profiles.md) and [OpenSSL runtimes](tls/openssl-runtimes.md) |
| `scan ssh` | [SSH and SFTP](ssh/README.md) | [How QuReddy grades the server’s offers](../reporting/quscore.md#11-ssh-offers) |
| `scan ike` | [IKE gateways](ike/README.md) | [Read a gateway response](../masterclasses/ike.md) |
| `scan dns` | [Domain and snapshot inputs](../reference/cli.md#mail-domain-dns) | [DNSSEC, DANE and scoring](dns/evidence.md) |
| `scan email` | [Email inputs and profiles](email/profiles.md) | [Follow a delivery from signature to report](../masterclasses/email-security.md) |

## Certificates, wallets and software

| Command | Input | Result |
| --- | --- | --- |
| `scan cert` | [A certificate, chain or directory](certificates/README.md) | Public keys, issuer signatures, usage and validity |
| `scan wallet` | [A public address](../reference/cli.md#6-qureddy-scan-wallet) | [Account and provider evidence](wallet/evidence.md) |
| `scan dir` | [A local directory](../reference/cli.md#7-qureddy-scan-dir) | CycloneDX inventory of cryptographic files |
| `scan image` | [An OCI image](../reference/cli.md#8-qureddy-scan-image) | [Cryptographic files shipped in the image](../how-to/sample-output.md#6-compare-a-source-tree-and-container-images) |

[Compare report formats](../reporting/README.md) · [Browse the diagrams](../diagrams/README.md)
