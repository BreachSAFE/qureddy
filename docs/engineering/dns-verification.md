<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Verify DNS collection and assessment

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

The [DNS snapshot](../../tests/fixtures/dns/snapshot.json) imports with
`complete` coverage and only one of seven controls assessed. To debug
this combination, check the imported responses first, then the scoring
decisions. The mail lab exercises resolver trust separately.

## Contents

1. [Collection and validation](#collection-and-validation)
2. [Assessment and reporting](#assessment-and-reporting)
3. [Offline regressions](#offline-regressions)
4. [Live mail DNS trust](#live-mail-dns-trust)
5. [Compare trust decisions](#compare-trust-decisions)
6. [Verify hosted routes and delegation](#verify-hosted-routes-and-delegation)
7. [Compare the proxy certificate](#compare-the-proxy-certificate)

## Collection and validation

| Investigate | Start in | Continue in |
| --- | --- | --- |
| Domain or file selection | [DNS CLI](../../src/qureddy/cli/dns.py) | [Snapshot validation and report assembly](../../src/qureddy/scanners/dns/report.py) |
| Missing questions | [Route selection](../../src/qureddy/scanners/common/dns_routes.py) | [Query status](../../src/qureddy/scanners/common/dns_query.py) |
| Unexpected DNSSEC decision | [Resolver selection](../../src/qureddy/scanners/common/dns_resolver.py) | [Validator](../../src/qureddy/scanners/common/dns_validator.py) or [direct signature](../../src/qureddy/scanners/common/dns_verify.py) |
| Insecure path | [Delegation proof](../../src/qureddy/scanners/common/dns_delegation.py) | [Opt-Out](../../src/qureddy/scanners/common/dns_optout.py) |
| Missing or private fields | [Record model](../../src/qureddy/core/dns.py) | [Projection and coverage](../../src/qureddy/scanners/common/dns_evidence.py) |

## Assessment and reporting

| Investigate | Start in | Continue in |
| --- | --- | --- |
| Missing factor | [Publication classification](../../src/qureddy/scanners/common/dns_publication.py) | [Decisions](../../src/qureddy/core/dns_score.py) and [weights](../../src/qureddy/core/dns_budget.py) |
| Route eligibility | [SMTP selection](../../src/qureddy/core/email_routes.py) | [TLSA parsing](../../src/qureddy/core/dns_tlsa.py) |
| Different email outcome | [Domain findings](../../src/qureddy/scanners/email/domain_report.py) | [DMARC](../../src/qureddy/core/email_dmarc.py) and [email scoring](../../src/qureddy/core/email_policy_score.py) |
| Broken evidence links | [DNS findings](../../src/qureddy/scanners/common/dns_findings.py) | [Canonical IDs](../../src/qureddy/core/ids.py) and [score replay](../../src/qureddy/core/score_policy.py) |
| Missing Rich table | [Table selection](../../src/qureddy/output/rich4/render.py) | [DNS rows](../../src/qureddy/output/rich4/domain.py) |

## Offline regressions

From the repository root, use the installed CLI and `jq` to inspect the
same [snapshot used in the report guide](../how-to/read-dns-report.md#replay-a-snapshot).

```sh
qureddy scan dns tests/fixtures/dns/snapshot.json --offline --format json |
  jq '{checks: [.coverage[] | {scope, state}],
       policy: (.summary.quscore | {coverage, units, score, rating, status, completion_max, gaps})}'
```

Expect `DNS snapshot` to be `complete` and `Local chain validation` to be
`not_run`. The missing SPF policy earns zero units. A score of 300 with
`status: provisional` and `rating: null` preserves that measured zero.
The six open controls could still raise the total to `completion_max: 758`.
If SPF appears in `gaps`, inspect the TXT classification. If DNSSEC earns
credit on replay, inspect how the scorer identifies the collector.

Run these checks from a development checkout with the locked development
dependencies. They exercise import, redaction, coverage, signature replay,
budget boundaries and [saved routes](../../tests/test_email_dane_coverage.py).

```sh
uv run --locked pytest -q -o addopts= tests/test_dns*.py tests/test_email_dane_coverage.py
```

## Live mail DNS trust

The remaining checks require an existing mail lab. The
[trust script](../../scripts/check-live-dnssec-trust.sh) expects
`qureddy-mail-test-dns` on Docker's default bridge, `qureddy.test` on
loopback port 15553 and a matching MailHog original on port 8025.
It uses `jq`, OpenSSL, Unbound and a cached CoreDNS image. It leaves mail
delivery and image acquisition to the lab operator.

```sh
uv run --locked bash scripts/check-live-dnssec-trust.sh
uv run --locked bash scripts/check-live-dnssec-trust.sh --signature-errors
```

## Compare trust decisions

The script compares the original TXT digest with the same data signed by a
temporary [CoreDNS signer](https://coredns.io/plugins/dnssec/). It checks
the direct pin separately from an [Unbound validator](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html)
anchored at `test.` and serving DNS over TLS.

| Scenario | Expected result |
| --- | --- |
| Plain DNS | Trust stays indeterminate. |
| Matching pin, then unrelated pin | The first verifies the TXT answer. The second produces a critical bogus finding. |
| Signed negative answer | Authenticated absence of SMTP TLSA with local chain validation `not_run`. |
| Wrong TLS name | Lookup error without a DNSSEC finding. |
| Expired, future and missing signatures | EDE 7, 8 and 10 with separate evidence links. |
| Wrong anchor | EDE 6 per affected question. OCSF keeps message scores separate. |

## Verify hosted routes and delegation

[Hosted mail](../../scripts/check-live-dns-validator.sh) checks two digests
behind a CNAME, a second alias without TLSA data, the selected owner, TTL,
DANE units and CBOM algorithms. The [delegation check](../../scripts/check-live-unsigned-delegation.sh)
changes the trust anchor and checks the TXT digest stays constant.

```sh
uv run --locked bash scripts/check-live-dns-validator.sh
uv run --locked bash scripts/check-live-unsigned-delegation.sh
uv run --locked pytest -q -o addopts= tests/live/test_dns_optout.py
```

## Compare the proxy certificate

The [mail trust check](../../scripts/check-live-mail-trust.sh) places a
temporary NGINX STARTTLS proxy in front of MailHog. OpenSSL verifies its
certificate. The lab publishes certificate and public key digests in a signed
zone and compares both with the reports. This exercises publication under
a private anchor. Delivery to an MX and public chain validation remain
outside the lab's scope.

[DNS evidence](../explanation/dns-evidence.md) · [Mail scanner implementation](mail-scanners.md) · [DNSSEC trust](../explanation/dnssec.md#resolver-selection)
