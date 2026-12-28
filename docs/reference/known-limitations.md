# Known limitations

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

Before treating an empty field as a clean result, check the target, what
the collector reached and which evidence the [scoring method](../quscore.md#1-overview)
requires. A completed command can report a gap.

## Contents

1. [OpenSSL 3.x cipher coverage](#1-openssl-3x-cipher-coverage)
2. [DNS and mail](#2-dns-and-mail)
3. [What each scan can establish](#3-what-each-scan-can-establish)
4. [Missing results in an export](#4-missing-results-in-an-export)

## 1. OpenSSL 3.x cipher coverage

An OpenSSL build can only offer the suites it supports. A modern client may
miss a legacy suite that the server still accepts. QuReddy runs bounded probes
in parallel and combines the results. If the compatibility helper is unavailable,
the report warns that legacy coverage is incomplete.

The [container](../how-to/docker.md) includes both runtimes. For a native
installation with a separate helper, point `QUREDDY_LEGACY_OPENSSL` at its
executable. Keep `QUREDDY_OPENSSL` for the modern runtime.

```sh
QUREDDY_LEGACY_OPENSSL=/opt/openssl-legacy/bin/openssl   qureddy scan tls www.example.org:443 --format rich4 -vvv
```

The [legacy helper](../architecture/legacy-openssl.md#coverage-and-limits)
also supports fewer STARTTLS modes. A successful modern handshake cannot
rule out every legacy option.

## 2. DNS and mail

[![A missing answer can result from a failed lookup. An answer can lack authenticated provenance. Look for a trust decision and whether each control applies before interpreting a grade.](../diagrams/reference/ungraded-dns.svg)](../diagrams/reference/ungraded-dns.svg)

<details>
<summary>How to investigate an ungraded DNS report</summary>

```mermaid
flowchart TD
    accTitle: How to investigate an ungraded DNS report
    accDescr: A missing answer can result from a failed lookup. An answer can lack authenticated provenance. Look for a trust decision and whether each control applies before interpreting a grade.
    U["Ungraded DNS policy"]:::focus --> Q{"Which control is unresolved?"}
    Q --> L["Lookup error"]
    Q --> T["DNSSEC indeterminate"]
    Q --> N["Null MX"]
    L --> R["Check resolver access"]:::result
    T --> V["Check the trust source"]:::result
    N --> D["No SMTP route to assess"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

| What you see | What to check next |
| --- | --- |
| SPF or DMARC missing | Check the DNS question and response in `evidence[].dns`. A confirmed absence can earn zero. A lookup error leaves a gap. |
| DNSSEC `indeterminate` | The default resolver path supplies no trusted verdict. [Configure a trusted validator](email-profiles.md#use-a-trusted-dns-validator) before concluding that a zone is unsigned. |
| TLSA records with no DANE credit | Check [MX selection and TLSA trust](../architecture/dns-evidence.md#reading-smtp-dane-coverage) for each selected route. Publication alone cannot prove that a server presented a matching certificate. |
| Units earned without a grade | Read `summary.quscore.gaps`. The [DNS method](../architecture/dns-evidence.md#standalone-dns-scoring-budget) needs seven measurable controls. A null MX leaves DANE inapplicable. |
| A domain grade with no SMTP session | Domain scans leave the server connection untested. [Give a server and port](cli.md#smtp-server-targets) to check one connection. |
| No DKIM verdict from a domain | A signature check needs the original signed bytes. Use [an inbox](email-profiles.md#collect-an-original-from-a-test-inbox) or [an original message](cli.md#saved-email-evidence). |

An SMTP server that omits required STARTTLS and one that never answers
can both produce exit `2`. Inspect the [SMTP outcome](cli.md#smtp-server-targets).
The former is direct adverse evidence. The latter leaves the connection unassessed.

## 3. What each scan can establish

| Scan | Limit on interpretation |
| --- | --- |
| [TLS](../how-to/scan-tls.md) | A negotiated hybrid exchange describes that connection. Check the other accepted versions and suites for fallback paths. |
| [SSH](../how-to/scan-ssh.md) | The server advertises algorithms before login. The scanner cannot say which one a user's session selected. |
| [IKE](../how-to/scan-ike.md#5-interpret-the-result) | A rejection can establish responder presence. The scan does not authenticate a tunnel or assign it a grade. |
| [Certificate](../quscore.md#13-offline-certificates) | A single certificate can earn a grade. Bundles and directories provide an inventory. Offline input cannot establish deployment. |
| [Wallet](cli.md#6-qureddy-scan-wallet) | Public signing evidence cannot establish who controls the keys. Online queries disclose the address to the indexer. |
| [Directory](cli.md#7-qureddy-scan-dir) and [image](cli.md#8-qureddy-scan-image) | Theia identifies cryptographic assets in files. A library or configuration file alone cannot establish a negotiated protocol. |

## 4. Missing results in an export

Compare reports from the same [output bundle](../how-to/sample-output.md).
Start with coverage, evidence and findings in `scan.json`. A policy record
can support a finding without identifying a cryptographic asset. A
[CBOM](cbom.md) with zero components can therefore be consistent with a
DNS report that contains observations. If the JSON itself lacks an
expected observation, check the [failure category](failure-categories.md)
before investigating the exporter.
