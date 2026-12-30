<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Certificate and wallet scanners

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

The [self-signed fixture](../../tests/fixtures/certs/self_signed.pem)
produces one certificate observation, two findings and no grade.
Check `summary.quscore_reason` before debugging the parser. The scanner
read the certificate, but its key usage could not be rated.

## Contents

1. [Certificate capture and replay](#certificate-capture-and-replay)
2. [Wallet inventory](#wallet-inventory)

## Certificate capture and replay

`scan cert` reads local PEM or DER and preserves each certificate, even a
valid block after a malformed one. TLS records the server's presented chain
with wire positions. Neither source alone proves a trusted path.

On capture and replay, [`CertificateDetails`](../../src/qureddy/core/certificate.py)
passes each public PEM to [`certificate_fields`](../../src/qureddy/core/certificate_identity.py).
The validator requires one public `CERTIFICATE` block per observation,
derives its fingerprint and, when available, the public key digest.
Conflicting identity fields fail validation. For a single offline certificate,
only a verified self-signature establishes that the subject key signed it.

For a TLS assessment, QuReddy verifies RSA and ECDSA leaf
signatures against the captured chain. An unknown issuer key size earns
[zero TLS certificate points](../reports/quscore-methods.md#leaf-issuer-signature-max-90). A supported
signature with the same limitation can earn [40 points offline](../reports/quscore-methods.md#where-the-points-come-from).

[`score_certificate`](../../src/qureddy/core/certificate_score.py) needs
exactly one successful observation from a single file. It assesses subject
key, issuer signature, usage and validity at `scan.started_at`. An unresolved
factor, multiple observations or directory input leaves the grade empty.

Run the [offline fixture example](../reference/cli/cert.md#certificate-options).
For that file, `evidence[0].certificate.key_usage` is `null`,
`summary.quscore.status` is `insufficient` and the reason begins with
`Unrated key usage`. Two findings can cite the same certificate. Count
observations when checking eligibility.

## Wallet inventory

[`_parse_wallet_target`](../../src/qureddy/cli/wallet.py) validates the public
address and chain locally. The [indexer](../../src/qureddy/scanners/wallet/indexer.py)
receives the Bitcoin or Litecoin address. [Ethereum](../../src/qureddy/scanners/wallet/ethereum.py)
uses JSON-RPC. The [provider TLS probe](../../src/qureddy/scanners/wallet/transport.py)
opens a separate connection to the primary provider. The [account](../../src/qureddy/core/asset_identity.py)
remains the single asset, even after an indexer fallback. See
[certificate and wallet identities](../masterclasses/architecture.md#certificate-and-wallet-identities).
Wallet scans are ungraded.

[Certificate input](../reference/cli/cert.md#offline-certificates) · [Wallet provider evidence](../concepts/wallet-evidence.md) · [Scan identity](../architecture/scan-identity.md)
