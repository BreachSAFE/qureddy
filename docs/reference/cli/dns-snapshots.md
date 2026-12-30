<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# DNS snapshot input and validation

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

Replay a capture with `qureddy scan dns FILE --offline`. Keep one response per question in each file.

## Contents

1. [Saved DNS snapshots](#saved-dns-snapshots)
2. [Snapshot envelope](#snapshot-envelope)
3. [Snapshot record fields](#snapshot-record-fields)
4. [Snapshot diagnostics](#snapshot-diagnostics)

## Saved DNS snapshots

From the repository root, use the [sample input](../../../tests/fixtures/dns/snapshot.json)
and `jq`. Choose a fresh output file.

```sh
qureddy scan dns tests/fixtures/dns/snapshot.json --offline --format json -o dns-report.json
jq '.summary.quscore | {coverage, units, gaps, status, score, rating, completion_max}' dns-report.json
```

Expect exit `0` and `1/7 controls assessed`. The
[missing SPF policy](../../how-to/read-dns-report.md#trace-a-score-factor)
earns zero units. With six gaps, `status` is `provisional`, `score` is
`300` and `rating` is null. The `completion_max` of `758` shows what
full credit on those six controls would yield. A report with no measured
controls has an [insufficient assessment](../json-schema.md#10-summary)
and a null score.

## Snapshot envelope

A UTF-8 JSON file up to 4 MiB contains exactly two fields, `domain` (an
ASCII domain) and `dns` (an array of 1 to 256 records). Use each normalized
owner and type pair once. Duplicate JSON keys are invalid.

Each owner must equal the domain or one of its descendants. For `example.org`,
`mx.example.org` qualifies. The importer rejects `otherexample.org`. This
rule also applies to TLSA owners for hosted mail.

## Snapshot record fields

| Field | Accepted input |
| --- | --- |
| `name`, `rrtype` | Owner and one of `TXT`, `CAA`, `MX`, `TLSA` or `RRSIG` |
| `source` | 1 to 128 ASCII letters, digits, dots, underscores or hyphens |
| `observed_at` | Timestamp with a UTC offset |
| `status` | `answer` (default), `nodata`, `nxdomain` or `error` |
| `values` | For `answer`, 1 to 256 strings. For all other states, omit or use `[]`. |
| `ttl` | Optional integer seconds from 0 to 2147483647 |
| `dnssec` | `secure`, `insecure`, `bogus` or `indeterminate` (default). An error permits only the last two. |

## Snapshot diagnostics

| Optional field | Constraint |
| --- | --- |
| `alias_target_missing` | True only for NXDOMAIN at an alias destination |
| `ede_codes` | Up to 32 integers from 0 to 65535 on a failed lookup. Omit resolver text. |
| `unsigned_delegation` or `optout_span` | One enclosing normalized name for an insecure path. An Opt-Out interval leaves child existence unknown. |
| `ds_queries`, `dnskey_queries` | Up to eight combined attempts per row. Each DNSKEY query requires its own listed DS question for a direct child. |

[DNS exit codes](dns.md#dns-report-and-exits) · [Response fields](../dns-observations.md#public-observation-fields) · [Read a report](../../how-to/read-dns-report.md)
