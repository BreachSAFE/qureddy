<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Scan a public wallet address

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Scans](README.md)

A Bitcoin address can reveal its script type before a provider answers.
To check whether QuReddy found evidence of public key publication on the
ledger, trace the `wallet.key.published` finding to its source.

## Contents

1. [Scan a Bitcoin test address](#1-scan-a-bitcoin-test-address)
2. [Trace the publication finding](#2-trace-the-publication-finding)
3. [Check provider and transaction coverage](#3-check-provider-and-transaction-coverage)

## 1. Scan a Bitcoin test address

Use Docker, `jq` and a fresh writable directory. This example uses a
[Bitcoin mainnet test vector from BIP 350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki#test-vectors-for-v0-v16-native-segregated-witness-addresses)
in QuReddy’s [address examples](../../src/qureddy/scanners/wallet/profiles.py).
Each indexer contacted receives the address. Supply only a public address
you intend to disclose. Never enter a private key or recovery phrase.

```sh
address=bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
status=0
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan wallet "$address" --format json > wallet.json 2> wallet.log || status=$?
printf 'Exit %s\n' "$status"
```

Exit `0` can include partial results. If every attempted lookup fails,
exit `2` retains the local observations in `wallet.json`. For exit `4`,
check the address, chain and options in `wallet.log` before continuing.

## 2. Trace the publication finding

Use the finding’s evidence IDs to look up the observation and its source.
This query also prints the [locally decoded](../../src/qureddy/scanners/wallet/address.py)
address fields so you can distinguish them from the lookup result.

```sh
jq '. as $report | .findings[]
    | select(.rule_id == "wallet.script.type" or
             .rule_id == "wallet.address.encoding" or
             .rule_id == "wallet.key.published")
    | .title as $title | .evidence_ids[] as $id
    | $report.evidence[] | select(.id == $id)
    | {title: $title, observation_type, notes}' wallet.json
```

Expect `script.type: v1_p2tr` (Taproot) and `address.encoding: bech32m`.
Both observations have `lane=offline` in `notes`. The publication finding
depends on [what the indexer returned](../../src/qureddy/scanners/wallet/bitcoin_records.py).

| Publication evidence | How to read it |
| --- | --- |
| `observed` with `yes` | QuReddy read public key bytes in a transaction input or identified an output type that carries a key. Check `notes` for which one. |
| `inferred` with `yes` | The summary showed spent outputs, but QuReddy did not read the key in the page examined. |
| `observed` with `no` | The available address history showed no publication. Other uses of the same key can fall outside this lookup. |
| `not_testable` | The summary or transaction page was unavailable. Publication remains unknown. |

To reproduce the last case, add `--network none` before the Docker image
name and repeat in a fresh directory. Expect exit `2` and
`key.published: not tested` alongside the same two address observations.

## 3. Check provider and transaction coverage

Check `target.subject` for the account and `target.locator` for the primary
provider. A fallback indexer can supply the account data.

[![An indexer supplies the Bitcoin summary and one transaction page. A separate TLS connection checks the primary provider’s certificate.](../diagrams/scanners/wallet-provider.svg)](../diagrams/scanners/wallet-provider.svg)

Inspect `wallet.http` evidence to identify the responding provider.
For Bitcoin and Litecoin, `summary.truncated: true` means the page
covered only part of the reported history. Read the `scan.coverage`
finding for counts. A failed page can leave a balance but no coverage count.

Ethereum uses account state to infer publication. Public account evidence
cannot establish custody or signing practices, so wallets receive no QuScore.
See [wallet evidence](../concepts/wallet-evidence.md) and the
[wallet CLI reference](../reference/cli/wallet.md) for provider settings and limits.
