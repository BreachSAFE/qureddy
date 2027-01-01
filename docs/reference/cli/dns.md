<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# `qureddy scan dns`

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

```text
qureddy scan dns [OPTIONS] SOURCE
```

Accepts a domain, HTTP(S) origin or saved snapshot. The default report is
`rich4`. See [shared options](../cli.md#shared-scan-options) and [`--offline`](#offline-input).

## Contents

1. [Mail domain DNS](#mail-domain-dns)
2. [Domain or file](#domain-or-file)
3. [Resolver configuration](#resolver-configuration)
4. [Local mail DNS](#local-mail-dns)
5. [Offline input](#offline-input)
   - [Saved DNS snapshots](#saved-dns-snapshots)
   - [Snapshot envelope](#snapshot-envelope)
   - [Snapshot record fields](#snapshot-record-fields)
   - [Snapshot diagnostics](#snapshot-diagnostics)
6. [DNS report and exits](#dns-report-and-exits)

## Mail domain DNS

Use the domain after `@`. A resolver IP is invalid as the subject.
The requested domain remains the subject when another provider handles mail.

```sh
qureddy scan dns example.org --format rich -vvv
qureddy scan dns https://example.org/ --format json
```

QuReddy queries direct TXT records for SPF, DMARC, MTA-STS and TLS-RPT,
plus CAA and MX. It then queries SMTP TLSA for up to eight eligible routes,
including third-party hosts. The [DNS guide](../../concepts/smtp-dane.md#reading-smtp-dane-coverage)
explains which routes count toward DANE. With a validating resolver for an
ordinary domain, `scan dns` also collects DNSKEY, DS, CDS and CDNSKEY for
the [DNSSEC key inventory](../../concepts/dnssec.md#how-dnssec-authenticates-mail-routes).

## Domain or file

| Source | Behavior |
| --- | --- |
| `https://example.org/` or `http://example.org` | Select that exact host for live DNS, even if a file has the same name. QuReddy never visits this URL. |
| `./NAME`, a path, a name ending in `.json`, an existing file or a dangling symlink | Select the offline importer. A missing file stays a file error. |
| Bare domain without a matching path | Select live DNS. |
| `--offline` | Require a snapshot. A web origin exits `4`. |

Both DNS and email accept web origins with an optional single trailing slash.
Omit credentials, ports, other paths, query strings and fragments.

## Resolver configuration

Docker uses Unbound for public DNS. For private zones, set
`QUREDDY_DNS_MODE=forward` when starting the container. Native scans
in `auto` mode use Unbound with the network’s DNS servers when installed.
Without Unbound, `auto` uses system DNS and leaves trust indeterminate. An explicit
`dns-validator.json` overrides the [resolver mode](../email-profiles.md#use-a-trusted-dns-validator)
for ordinary domains. Look for `loopback-validating-resolver` in
`evidence[].dns.source` and `Validating resolver` in `coverage[]`.
Failures stay with that resolver.

## Local mail DNS

For `.test`, [configure a loopback zone](../email-profiles.md#configure-a-loopback-mail-zone)
in `test-dns.json`. Use the exact configured apex for `scan dns`.
Email can use the closest enclosing zone for policy and signing key
lookups. Only its apex receives MX and SMTP TLSA checks.

```sh
qureddy scan dns qureddy.test -vvv
qureddy scan email qureddy.test -vvv
```

Run from a terminal with the lab running, profiles and inbox settings unset
and no file named `qureddy.test`. Level `-vvv` shows full TLSA digests.
See the [signed lab checks](../../engineering/dns-verification.md#live-mail-dns-trust).

## Offline input

Use `qureddy scan dns FILE --offline` to assess saved answers. Each file
represents one domain. Save one response per question. Use a live domain
with a validating resolver to assess DNSSEC and DANE.

### Saved DNS snapshots

From the repository root, use the [sample input](../../../tests/fixtures/dns/snapshot.json)
and `jq`. Choose a fresh output file.

```sh
qureddy scan dns tests/fixtures/dns/snapshot.json --offline --format json -o dns-report.json
jq '.summary.quscore | {coverage, units, gaps, status, score, rating, completion_max}' dns-report.json
```

Expect exit `0` and `1/7 controls assessed`. The
[missing SPF policy](../../scans/dns.md#trace-a-score-factor)
earns zero units. With six gaps, `status` is `provisional`, `score` is
`300` and `rating` is null. The `completion_max` of `758` shows what
full credit on those six controls would yield. A report with no measured
controls has an [insufficient assessment](../json-schema.md#10-summary)
and a null score. Compare the [five-control replay](../../masterclasses/dns-security.md#why-506-can-be-provisional)
and the [signature-only replay](../../masterclasses/dns-security.md#trace-a-weak-signature-to-a-cwe).

### Snapshot envelope

A UTF-8 JSON file up to 4 MiB contains exactly two fields, `domain` (an
ASCII domain) and `dns` (an array of 1 to 256 records). Use each normalized
owner and type pair once. Duplicate JSON keys are invalid.

Each owner must equal the domain or one of its descendants. For `example.org`,
`mx.example.org` qualifies. The importer rejects `otherexample.org`. This
rule also applies to TLSA owners for hosted mail.

### Snapshot record fields

| Field | Accepted input |
| --- | --- |
| `name`, `rrtype` | Owner and one of `TXT`, `CAA`, `MX`, `TLSA` or `RRSIG` |
| `source` | 1 to 128 ASCII letters, digits, dots, underscores or hyphens |
| `observed_at` | Timestamp with a UTC offset |
| `status` | `answer` (default), `nodata`, `nxdomain` or `error` |
| `values` | For `answer`, 1 to 256 strings. For all other states, omit or use `[]`. |
| `ttl` | Optional integer seconds from 0 to 2147483647 |
| `dnssec` | `secure`, `insecure`, `bogus` or `indeterminate` (default). An error permits only the last two. |

### Snapshot diagnostics

| Optional field | Constraint |
| --- | --- |
| `alias_target_missing` | True only for NXDOMAIN at an alias destination |
| `ede_codes` | Up to 32 integers from 0 to 65535 on a failed lookup. Omit resolver text. |
| `unsigned_delegation` or `optout_span` | One enclosing normalized name for an insecure path. An Opt-Out interval leaves child existence unknown. |
| `ds_queries`, `dnskey_queries` | Up to eight combined attempts per row. Each DNSKEY query requires its own listed DS question for a direct child. |

## DNS report and exits

Inspect `coverage[]` for response availability and `evidence[].dns` for
each source and verdict. Owners and answer digests remain visible.
The DNS projection removes raw values and the snapshot filename.
RRSIG `details[].time_state` records timing at capture.
[Signature replay](../dns-observations.md#signature-replay) explains the limit.

| Exit | Interpretation |
| --- | --- |
| `0` | Valid import, even if all original lookups failed. A live scan can also succeed with partial coverage. |
| `2` | Live collection returned zero usable responses. Inspect the report. |
| `4` | Invalid source, malformed file or output that would replace the input |

A snapshot leaves local chain validation `not_run`. Up to five of the
[seven controls](../../concepts/dns-score.md#standalone-dns-scoring-budget)
can earn publication credit from a file.

[Read a DNS report](../../scans/dns.md) · [DNS evidence](../../concepts/dns-evidence.md) · [Choose a mail check](email.md#choose-the-mail-check)
