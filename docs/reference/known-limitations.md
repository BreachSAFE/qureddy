# Known limitations

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

Before treating an empty field as a clean result, check the target, what
the collector reached and which evidence the [scoring method](../quscore-methods.md#what-did-qureddy-grade)
requires. A completed command can report a gap.

## Contents

1. [OpenSSL cipher coverage](#1-openssl-cipher-coverage)
2. [DNS and mail](#2-dns-and-mail)
3. [What each scan can establish](#3-what-each-scan-can-establish)
4. [Missing results in an export](#4-missing-results-in-an-export)

## 1. OpenSSL cipher coverage

An OpenSSL build can only offer the suites it supports. A modern client may
miss a legacy suite that the server still accepts. QuReddy runs bounded probes
in parallel and combines the results. If the compatibility helper is unavailable,
the report warns that legacy coverage is incomplete.

The [container](../how-to/docker.md) includes both runtimes. For a native
installation with a separate helper, point `QUREDDY_LEGACY_OPENSSL` at its
executable. Keep `QUREDDY_OPENSSL` for the modern runtime.

```sh
QUREDDY_LEGACY_OPENSSL=/opt/openssl-legacy/bin/openssl qureddy scan tls www.example.org:443 --format rich -vvv
```

The [legacy helper](../explanation/legacy-openssl.md#coverage-and-limits)
also supports fewer STARTTLS modes. A successful modern handshake cannot
rule out every legacy option.

## 2. DNS and mail

[![A failed lookup, indeterminate DNSSEC or a null MX can leave DNS ungraded. Saved snapshots cover at most five of the seven controls.](../diagrams/reference/ungraded-dns.svg)](../diagrams/reference/ungraded-dns.svg)

<details>
<summary>How to investigate an ungraded DNS report</summary>

```mermaid
flowchart TD
    accTitle: How to investigate an ungraded DNS report
    accDescr: Check for lookup failures, indeterminate DNSSEC or a null MX. A saved DNS snapshot covers at most five controls because DNSSEC and DANE require live checks.
    U["Ungraded DNS policy"]:::focus --> Q{"Which control is unresolved?"}
    Q --> L["Lookup error"]
    Q --> T["DNSSEC indeterminate"]
    Q --> N["Null MX"]
    Q --> F["Saved snapshot"]
    L --> R["Check resolver access"]:::result
    T --> V["Check the trust source"]:::result
    N --> D["No SMTP route to assess"]:::result
    F --> S["Check DNSSEC and DANE live"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

| What you see | What to check next |
| --- | --- |
| SPF or DMARC missing | Check the DNS question and response in `evidence[].dns`. A confirmed absence can earn zero. A lookup error leaves a gap. |
| DNSSEC `indeterminate` | The response lacked a trusted verdict. Check the [resolver mode](email-profiles.md#use-a-trusted-dns-validator) and validation receipts before concluding that a zone is unsigned. |
| TLSA records with no DANE credit | Check [MX selection and TLSA trust](../explanation/smtp-dane.md#reading-smtp-dane-coverage) for each selected route. Publication alone cannot prove that a server presented a matching certificate. |
| Units earned without a grade | Read `summary.quscore.gaps`. The [DNS method](../explanation/dns-score.md#standalone-dns-scoring-budget) requires all seven controls. Saved snapshots cover at most five. DNSSEC and DANE require live checks. |
| A domain grade with no SMTP session | Domain scans leave the server connection untested. [Give a server and port](cli/smtp.md#smtp-server-targets) to check one connection. |
| No DKIM verdict from a domain | A signature check needs the original signed bytes. Use [an inbox](email-profiles.md#collect-an-original-from-a-test-inbox) or [an original message](cli/saved-email.md#saved-email-evidence). |

An SMTP server that omits required STARTTLS and one that never answers
can both produce exit `2`. Inspect the [SMTP outcome](cli/smtp.md#smtp-server-targets).
The former is direct adverse evidence. The latter leaves the connection unassessed.

## 3. What each scan can establish

| Scan | Limit on interpretation |
| --- | --- |
| [TLS](../how-to/scan-tls.md) | A negotiated hybrid exchange describes that connection. Check the other accepted versions and suites for fallback paths. |
| [SSH](../how-to/scan-ssh.md#4-read-the-verdict) | The offer grade covers advertised algorithms. Readiness can remain `unknown` because the client has yet to select an exchange. |
| [IKE](../how-to/scan-ike.md#5-interpret-the-result) | Confirmed IKEv1 Main or Aggressive Mode support scores **300 (F)** for protocol exposure. A rejected proposal establishes that the gateway responded and leaves the assessment ungraded. |
| [Certificate](../quscore-methods.md#5-offline-certificates) | A single certificate can earn a grade. Bundles and directories provide an inventory. Offline input cannot establish deployment. |
| [Wallet](cli/wallet.md) | Public accounts have no custody or signing grade. Online queries disclose the address to the indexer. |
| [Directory](cli/artifacts.md#directory-input) and [image](cli/artifacts.md#image-reference-and-access) | Theia identifies cryptographic assets in files. A library or configuration file alone cannot establish a negotiated protocol. |

## 4. Missing results in an export

Compare reports from the same [output bundle](../how-to/sample-output.md).
For a DNS policy finding, follow `findings[].evidence_ids` to the DNS
record in `scan.json`. In the [CBOM](cbom.md#findings-as-annotations), look
for the finding hash in `annotations[].text`. TXT policy findings can
refer to the `endpoint` root. If the DNS record is missing from `scan.json`,
check the collector’s `coverage[]` entry and [failure category](failure-categories.md).
