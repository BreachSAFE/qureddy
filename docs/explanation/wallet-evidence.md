<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Wallet accounts and provider evidence

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

A [wallet scan](../reference/cli.md#6-qureddy-scan-wallet) has two identities.
`target.subject` names the public account. `target.locator` names the
configured primary provider. After a failed request, a different provider
can supply the account data. Check the HTTP evidence to identify each one.

## Contents

1. [Collection sequence](#1-collection-sequence)
2. [Account evidence and coverage](#2-account-evidence-and-coverage)
3. [HTTP transcripts](#3-http-transcripts)
4. [Trust boundaries](#4-trust-boundaries)

## 1. Collection sequence

The [CLI](../../src/qureddy/cli/wallet.py) checks the address and chain
locally. An invalid checksum exits `4` before any provider lookup.
For Bitcoin, the [scanner](../../src/qureddy/scanners/wallet/scanner.py)
requests a summary and then one transaction page from the first indexer
that returns a usable summary.

[![The indexer receives the validated Bitcoin address. A separate connection to the primary host collects certificate evidence, even when a different provider supplied the account data.](../diagrams/scanners/wallet-provider.svg)](../diagrams/scanners/wallet-provider.svg)

<details>
<summary>Follow the requests and responses in sequence</summary>

```mermaid
sequenceDiagram
    accTitle: Bitcoin address lookup and separate certificate probe
    accDescr: QuReddy validates the address locally. Each attempted indexer receives the address. A valid summary leads to one transaction page. A separate OpenSSL probe targets the primary host.
    participant User as Operator
    participant Q as QuReddy
    participant I as Indexer
    participant P as Primary host
    User->>Q: Public Bitcoin address
    Q->>Q: Validate address and chain
    loop Until a usable summary or no providers remain
        Q->>I: Request address summary
        I-->>Q: Summary or error
    end
    opt Usable summary
        Q->>I: Request first transaction page
        I-->>Q: Page or error
    end
    opt Supported OpenSSL available
        Q->>P: Request certificate chain
        P-->>Q: Presented certificates or error
    end
    Q-->>User: Report with observations and gaps
```

</details>

The [certificate probe](../../src/qureddy/scanners/wallet/transport.py)
uses the primary host and port even after a fallback. The
`indexer.certificate` finding describes that separate connection.
It cannot establish account ownership or identify the certificate used
on an earlier HTTP request.

## 2. Account evidence and coverage

Match `findings[].evidence_ids` to `evidence[].id` in
[the native JSON report](../reference/json-schema.md).
Read `observation_type` and `notes` before interpreting a finding.

| Input | What QuReddy records | Limit |
| --- | --- | --- |
| [Bitcoin or Litecoin address](../../src/qureddy/scanners/wallet/address.py) | Chain, network, encoding and script type | Local decoding survives a failed lookup. |
| [Esplora summary](../../src/qureddy/scanners/wallet/indexer.py) | Funded outputs, spent outputs and balance | These totals cover confirmed transactions. |
| [Transaction page](../../src/qureddy/scanners/wallet/bitcoin_records.py) | Matching inputs, output script types and public keys | An inferred publication based on spent outputs differs from reading key bytes. |
| [Ethereum account](../../src/qureddy/scanners/wallet/eth_records.py) | Account kind, nonce and balance when available | Key publication is inferred from account state. The scanner reads no signing keys or signatures over RPC. |

For Bitcoin and Litecoin, `summary.truncated` appears only after a usable
page. A value of `true` means the reported transaction count exceeds the
number examined. The `scan.coverage` finding gives the counts. If the page
fails, the summary values survive and page-dependent checks remain
`not_testable`. A negative result covers only the available address data.

The [Ethereum collector](../../src/qureddy/scanners/wallet/ethereum.py)
requests `eth_getCode` first. It requests `eth_getTransactionCount` after
receiving code and `eth_getBalance` after receiving a usable nonce. A
missing nonce can leave only an account classification. Missing values
remain untested. Ethereum has no transaction page or `summary.truncated`.

If every attempted lookup fails to supply usable account data, the command
returns [exit 2](../reference/exit-codes.md#2-the-codes) and retains local
observations. Partial account data can produce exit `0`.

## 3. HTTP transcripts

Each attempted request yields a `wallet.http` evidence record with a
`probe_result`. A received HTTP status counts as `observed` even on an
error response. Without a status, the record reads `no_response`. Check
the account findings separately to see which values the scanner could use.

Three limits apply to both the indexer and RPC requests.

| Stage | Limit and effect |
| --- | --- |
| [Response read](../../src/qureddy/scanners/wallet/indexer.py) | QuReddy rejects a body over 8 MiB before JSON decoding. |
| [Transcript](../../src/qureddy/scanners/wallet/transport.py) | QuReddy keeps up to 40,000 characters of the formatted response body and adds a truncation notice if needed. |
| [Report excerpt](../../src/qureddy/scanners/tls/openssl_probe/_results.py) | `stdout_excerpt` contains up to the first 4,096 characters of the transcript. The truncation notice can fall outside the excerpt. |

`stdout_sha256` covers the constructed transcript, including any shortening.
It cannot verify the original HTTP response bytes. QuReddy does not capture
network packets.

## 4. Trust boundaries

| Boundary | Data crossing it |
| --- | --- |
| Operator to CLI | Supply only a public address. Keep private keys and recovery phrases out of command arguments. |
| Scanner to provider | Each attempted provider receives the address in a request path or JSON-RPC body. `QUREDDY_ESPLORA_URL` and `QUREDDY_ETH_RPC` each replace the corresponding default list, including fallback destinations. |
| Scanner to OpenSSL | A separate subprocess requests the primary provider's certificates when a supported executable is available. |
| Scanner to disk | [Saved reports](../reference/cli.md#10-output-formats) can include the address, URLs, request details, response excerpts and provider certificates. Review those fields before sharing. |

See the [data model](../architecture/data-model.md) for the shared evidence and finding
types and [scan identity](../architecture/scan-identity.md) for matching records across runs.
