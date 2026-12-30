<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# `qureddy scan wallet`

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

```text
qureddy scan wallet [OPTIONS] ADDRESS
```

## Contents

1. [Public addresses](#public-addresses)
2. [Provider access](#provider-access)
3. [Account and key evidence](#account-and-key-evidence)

## Public addresses

Supply a public Bitcoin, Litecoin or Ethereum address. QuReddy infers the
chain. `--type bitcoin`, `--type litecoin` or `--type ethereum` requires
the address to match that chain. Set `PUBLIC_ADDRESS` to a public address you
intend to disclose to the provider.

```sh
qureddy scan wallet "$PUBLIC_ADDRESS" --format json
```

## Provider access

An indexer or RPC endpoint receives the address. Each provider request or
certificate lookup uses a fixed 12-second socket timeout. Multiple calls
or fallback providers can extend the run. The command accepts the
[wallet subset of shared options](../cli.md#shared-scan-options). Timeout and retry
overrides are unavailable.

## Account and key evidence

`target.subject` names the account. `target.locator` names the primary
provider. A different provider can supply the account data. See
[account evidence](../../explanation/wallet-evidence.md#2-account-evidence-and-coverage).

Bitcoin and Litecoin inputs can reveal public key bytes. Ethereum account
state supports an inference about publication. When the signing scheme is unresolved,
the algorithm and NIST level remain unassessed. Public observations leave ownership
and custody unknown. `summary.quscore_reason` explains the ungraded result.

[Shared options](../cli.md#shared-scan-options) · [Account and provider evidence](../../explanation/wallet-evidence.md) · [Output formats](output.md)
