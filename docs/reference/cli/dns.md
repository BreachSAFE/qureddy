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
use Unbound with the network's DNS servers when installed. An explicit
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

Run `qureddy scan dns FILE --offline` to [replay a snapshot](../../scans/dns.md#replay-a-snapshot).
The [sample input](../../../tests/fixtures/dns/snapshot.json) contains a
`domain` and a `dns` array. Each record identifies the question with
`name` and `rrtype`, records the `source` and `observed_at` timestamp,
and stores the response in `status` and `values`. Use one record per
question. Owners must belong to the domain or one of its subdomains.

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

A snapshot leaves local chain validation `not_run`. The
[seven-control assessment](../../concepts/dns-score.md#standalone-dns-scoring-budget)
requires live evidence for DNSSEC and DANE.

[Read a DNS report](../../scans/dns.md) · [DNS evidence](../../concepts/dns-evidence.md) · [Choose a mail check](email.md#choose-the-mail-check)
