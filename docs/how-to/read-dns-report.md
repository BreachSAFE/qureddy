<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Read a DNS report

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

Use one offline capture to distinguish import success, response coverage, DNSSEC validation and the policy score. You can trace the measured control even when the report has zero findings.

## Contents

1. [Replay a snapshot](#replay-a-snapshot)
2. [Read the four outcomes](#read-the-four-outcomes)
3. [Inspect each question](#inspect-each-question)
4. [Trace a score factor](#trace-a-score-factor)

## Replay a snapshot

From the repository root, run the installed CLI against the
[sample snapshot](../../tests/fixtures/dns/snapshot.json). The file contains
three observations. The commands below use `jq` and a fresh output path.

```sh
qureddy scan dns tests/fixtures/dns/snapshot.json --offline --format json -o dns-report.json
jq '{target: .target.locator, attempts: .scan.total_attempts,
     checks: [.coverage[] | {scope, state}],
     policy: (.summary.quscore | {coverage, units, gaps, score, status})}' dns-report.json
```

## Read the four outcomes

| Field | Sample value | What it establishes |
| --- | --- | --- |
| `scan.total_attempts` | `0` | The importer read a file. |
| `coverage[]` for `DNS snapshot` | `complete` | All three supplied questions have usable responses. |
| `coverage[]` for `Local chain validation` | `not_run` | Trust labels came from the file. |
| `summary.quscore` | `1/7 controls assessed`, `units: 0`, `score: 300`, `status: provisional` | The apex TXT answer establishes a missing SPF policy. Six decisions remain open. |

Exit `0` confirms the import succeeded. A valid snapshot containing only
lookup errors also exits `0`, with response coverage `failed`. A **live**
scan with every response unusable writes a report and exits `2`.

## Inspect each question

```sh
jq -r '.evidence[] | .dns | select(. != null) |
  [.name, .rrtype, .status, .dnssec, .source] | @tsv' dns-report.json
```

| Owner | Type | Response | DNSSEC reported by the file |
| --- | --- | --- | --- |
| `_25._tcp.mx.qureddy.test` | TLSA | `nodata` | `insecure` |
| `qureddy.test` | MX | `answer` | `indeterminate` |
| `qureddy.test` | TXT | `answer` | `secure` |

The last row is a usable TXT answer. Its contents determine the SPF
result. The `secure` label records the source's verdict. The importer leaves
live DNSSEC checks open.

## Trace a score factor

Join each factor's `source` to `evidence[].id` in the same report. This
query also works when the scan produced zero findings.

```sh
jq '.evidence as $rows | .summary.quscore.factors[] as $f |
    $rows[] | select(.id == $f.source) |
    {control: $f.category, points: $f.points, name: .dns.name, type: .dns.rrtype}' dns-report.json
```

```json
{"control":"spf","points":0,"name":"qureddy.test","type":"TXT"}
```

A measured zero has a factor and a source. An unresolved control appears in
`summary.quscore.gaps`. The sample has six gaps, including `dnssec` and `dane`.

[DNS evidence](../explanation/dns-evidence.md) · [Score calculations](../explanation/dns-score.md#a-zero-and-a-gap) · [Observation fields](../reference/dns-observations.md#public-observation-fields)
