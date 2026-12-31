<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Scan a mail domain and check DNSSEC

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Scans](README.md)

Start with **Coverage**. A control can earn zero because the answer shows
a policy gap. If the answer is missing or inconclusive, QuReddy leaves that
decision open. Use the evidence ID to see which happened.

| What you see | First check |
| --- | --- |
| **Provisional** score | [Compare coverage and credit](../masterclasses/dns-security.md#why-506-can-be-provisional), then repeat the lookups in `summary.quscore.gaps` with a [validating resolver](../reference/email-profiles.md#use-a-trusted-dns-validator). |
| **SPF permits a catch-all pass** | Read the domain’s SPF mechanisms in order. A broad pass can take effect before `-all`. |
| **No direct DMARC policy found** | Check for an [inherited policy](../concepts/email-policy.md#inherited-dmarc) before editing DNS. |
| **CWE-327 or CWE-328** | [Trace the finding](../masterclasses/dns-security.md#trace-a-weak-signature-to-a-cwe) to the signing method or delegation digest before planning a rollover. |
| **Signed TLSA records** | Compare each gateway’s certificate with its [authenticated associations](../masterclasses/dns-security.md#when-an-a-mail-route-fails-authentication). |

## Contents

1. [Check a live domain](#check-a-live-domain)
2. [Replay a snapshot](#replay-a-snapshot)
3. [Read the four outcomes](#read-the-four-outcomes)
4. [Inspect each question](#inspect-each-question)
5. [Trace a score factor](#trace-a-score-factor)
6. [Reproduce a catch-all SPF finding](#reproduce-a-catch-all-spf-finding)

## Check a live domain

```sh
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest scan dns cloudflare.com --format rich
```

In the recorded run, QuReddy assessed **7/7 controls** and found signed TLSA records on **all four mail routes**. The DNS policy earned **600/600 units**, or **850 (A+)**. Compare your own coverage and route count with the records returned by your resolver.

[![How seven DNS controls share 600 units and why a missing response leaves a provisional score.](../diagrams/architecture/dns-score.svg)](../diagrams/architecture/dns-score.svg)

To check the certificate a gateway presents, follow the [SMTP procedure](../reference/cli/smtp.md). To see what happens when six controls remain open, replay the small snapshot below.

## Replay a snapshot

From the repository root, run the installed CLI against the
[sample snapshot](../../tests/fixtures/dns/snapshot.json). The file contains
three observations. The commands below use `jq` and a fresh output path.

```sh
qureddy scan dns tests/fixtures/dns/snapshot.json --offline --format json -o dns-report.json
jq '{target: .target.locator, attempts: .scan.total_attempts,
     checks: [.coverage[] | {scope, state}],
     policy: (.summary.quscore |
       {coverage, units, gaps, score, rating, status, completion_max})}' dns-report.json
```

## Read the four outcomes

| Field | Sample value | What it establishes |
| --- | --- | --- |
| `scan.total_attempts` | `0` | The importer read a file. |
| `coverage[]` for `DNS snapshot` | `complete` | All three supplied questions have usable responses. |
| `coverage[]` for `Local chain validation` | `not_run` | Trust labels came from the file. |
| `summary.quscore` | `1/7 controls assessed`, `units: 0`, `score: 300`, `status: provisional` | The apex TXT answer establishes a missing SPF policy. Six decisions remain open. |

The sample’s `rating` is `null`. The **300** is the provisional score
with the evidence supplied. The [completion maximum](../reference/json-schema.md)
of **758** assumes full credit for all six open controls. Collect the
missing evidence before assigning a letter grade.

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
query works for every measured control.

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

## Reproduce a catch-all SPF finding

Keep the sample’s apex TXT question and replace its answer with an SPF
policy that accepts every IPv4 and IPv6 address. Run from the repository
root. The original fixture stays intact.

```sh
jq '.dns = [.dns[0] | .values = ["v=spf1 ip4:0.0.0.0/0 ip6:::/0 -all"]]' \
  tests/fixtures/dns/snapshot.json > sender-policy.json
qureddy scan dns sender-policy.json --offline --format rich
```

Look for **300 provisional**, **1/7 controls assessed** and the Medium
finding `dns.spf.broad_pass`. Both address families match before `-all`,
so SPF earns zero. Compare this with the [same policy in a fully signed
lab](../masterclasses/dns-security.md#how-can-an-a-rated-domain-authorize-every-sender),
where the other six controls bring the score to **758 A**.

[DNS evidence](../concepts/dns-evidence.md) · [Score calculations](../concepts/dns-score.md#a-zero-and-a-gap) · [Observation fields](../reference/dns-observations.md#public-observation-fields)
