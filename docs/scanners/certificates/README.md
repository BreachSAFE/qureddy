<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Certificate evidence

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Scanners](../README.md)

Use [`scan cert`](../../reference/cli.md#offline-certificates) to inspect a
local certificate. Use [`scan tls`](../tls/README.md) to identify the
chain a service presents to a client.

## Contents

1. [Choose an input](#choose-an-input)
2. [Read the certificate fields](#read-the-certificate-fields)

## Choose an input

| Input | What QuReddy reports |
| --- | --- |
| [A single certificate](../../../README.md#22-offline-certificate) | A certificate QuScore when the required evidence is available |
| A PEM bundle or certificate directory | Individual certificate observations and an inventory |
| A TLS endpoint | The presented chain and an endpoint assessment that also considers protocol and cipher support |

## Read the certificate fields

In the [saved certificate comparison](../../how-to/sample-output.md#5-compare-certificate-and-tls-results),
the two certificates have different subject keys and the same issuer
signature algorithm. Compare these fields in [native JSON](../../reference/json-schema.md).

- `evidence[].certificate.public_key_algorithm` identifies the subject’s key algorithm.
- `evidence[].certificate.signature_algorithm` identifies the algorithm used to sign the certificate.

[Review the scoring factors](../../reporting/quscore.md#13-offline-certificates) ·
[Trace a certificate into CycloneDX](../../masterclasses/architecture.md#6-follow-the-certificate-into-cyclonedx)
