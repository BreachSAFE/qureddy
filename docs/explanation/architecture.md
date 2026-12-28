<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# Architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

[![Diátaxis explanation](https://img.shields.io/badge/Di%C3%A1taxis-explanation-8250df?style=flat-square)](https://diataxis.fr/explanation/)

A mail domain can publish a strict transport policy while one of its servers
fails to offer STARTTLS. Both observations can be true. QuReddy records what
each scan examined, which checks ran and the evidence behind each finding.
The command and its input determine what the report can establish.

## Contents

1. [How a scan reaches a report](#1-how-a-scan-reaches-a-report)
2. [What endpoint probes measure](#2-what-endpoint-probes-measure)
3. [DNS, email policy and SMTP](#3-dns-email-policy-and-smtp)
4. [How findings link to evidence](#4-how-findings-link-to-evidence)
5. [Coverage and completion](#5-coverage-and-completion)
6. [Report publication](#6-report-publication)

## 1. How a scan reaches a report

The CLI validates the input and selects a scanner. TLS, SSH and IKE use a
registry to select a compatible endpoint collector. Certificate, wallet, DNS
and email commands invoke their own scanners directly. Both paths produce a
shared `ScanResult`. The [scanner contract](../reference/scan-contract.md)
describes how the CLI calls each scanner.

```mermaid
flowchart TD
    accTitle: How scan commands produce reports and inventories
    accDescr: TLS, SSH and IKE use the collector registry. Certificate, wallet, DNS and email scanners also produce a shared scan result. Directory and image commands return a separate inventory from Theia.
    Input["Command and input"]:::focus -->|TLS, SSH, IKE| Endpoint["Registry selects a collector"]
    Input -->|Certificate, wallet, DNS, email| Direct["Scanner reads its input"]
    Endpoint --> Result["ScanResult"]:::result
    Direct --> Result
    Result --> Reports["Reports and exports"]
    Input -->|Directory or image| Theia["CBOMkit Theia"]
    Theia --> Inventory["Artifact CBOM"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

A directory of certificates illustrates why the command matters.
`scan cert` reads PEM or DER files offline. It can grade a single certificate
and keeps the individual observations when the input contains several.
`scan dir` and `scan image` ask CBOMkit Theia to inventory cryptographic
files. Those commands return Theia's CycloneDX cryptographic bill of materials
(CBOM) directly on standard output or save it with `--output`. The inventory
has no overall grade. A file's presence alone cannot establish its use by a
running service.

## 2. What endpoint probes measure

Collectors parse replies and tool output into observations. The distinction
between an offer and a negotiated choice matters when comparing servers.

| Command | Collection method | What the evidence establishes |
| --- | --- | --- |
| `scan tls` | Local OpenSSL probes test hybrid groups and classical controls. Separate probes check cipher suites, older protocols and the presented certificate chain. | A successful handshake identifies the parameters negotiated for that probe. Other clients can negotiate different parameters. |
| `scan ssh` | A socket reads the server banner and the algorithm lists in `KEXINIT` before login. | The lists describe the server's offers. The probe stops before negotiating keys or authenticating. |
| `scan ike` | A [bounded adapter](../architecture/ike-scan-backend-adr.md) runs `ike-scan` and parses replies to specific proposals. | Replies can identify modes, transforms or rejections. Discovery leaves peer identity and tunnel establishment unverified. |

The TLS scanner checks its local OpenSSL capabilities before attempting a
handshake. A missing [legacy OpenSSL helper](../architecture/legacy-openssl.md)
can limit coverage of older ciphers. The versions in `dependencies` identify
the local tools. Those versions cannot identify the server’s TLS library.

## 3. DNS, email policy and SMTP

A domain names a policy subject. A server and port identify a particular
connection. The following checks can therefore give different answers for
the same mail system.

| Input after `qureddy scan` | What QuReddy measures |
| --- | --- |
| `dns example.org` | Direct DNS publications, including MX, CAA and applicable SMTP TLSA records. A saved DNS snapshot can supply the observations offline. |
| `email example.org` or `example.org` | Published mail policy by default. The scanner can fetch MTA-STS policy and a BIMI logo over HTTPS. An original message, saved receipt or configured inbox supplies separate evidence. |
| `email smtp.example.org:587` | One SMTP session with mandatory STARTTLS and certificate and hostname checks. QuReddy stops before login or mail submission. |
| `tls smtp.example.org:587 --starttls smtp` | TLS versions, groups and ciphers available after the SMTP upgrade. |

Neither domain check opens an SMTP connection. Publishing a TLSA record
alone cannot prove that a server presents a matching certificate. Likewise,
a successful SMTP check applies only to the [specified server and port](../reference/cli.md#smtp-server-targets).

The system resolver leaves DNSSEC indeterminate. With a
[trusted validating resolver](../reference/email-profiles.md#use-a-trusted-dns-validator),
the resolver validates the chain. QuReddy records that source and leaves
local chain validation marked `not_run`. If that resolver fails,
QuReddy leaves a gap without retrying through system DNS. The
[DNS evidence model](../architecture/dns-evidence.md) explains how these
observations support separate DNS publication and email policy assessments.

## 4. How findings link to evidence

In the [JSON report](../reference/json-schema.md), `target` identifies the
subject of the run. Each finding names an affected asset and links to its
observations through `findings[].evidence_ids`. Match those IDs to
`evidence[].id`. Follow each observation's own `asset_id` to `assets[].id`
to see what the scanner measured.

For example, a wallet scan can inspect a public address and query an indexer.
`target.subject` identifies the account and `target.locator` identifies the
provider. A TLS certificate collected from the indexer describes the
connection to that provider.

## 5. Coverage and completion

A scan can finish with incomplete evidence. A TLS server might negotiate a
hybrid group even when a separate certificate probe times out. The successful
negotiation still counts. The certificate remains unassessed.

- The [process exit code](../reference/exit-codes.md) tells the caller whether
  the command succeeded. IKE can exit successfully with `no_response`.
- `scan.status` describes the run. Where present, `coverage[]` records which
  checks completed, ran partially, failed or never ran. A
  [failure category](../reference/failure-categories.md) can explain a gap.
- `summary` reports the assessment for that scope. A confirmed missing DNS
  policy can earn zero for a control. A failed lookup can instead leave the
  whole DNS assessment ungraded, even with no findings.

## 6. Report publication

Selecting several formats reuses one result. A report writer can include
the certificate collected during a handshake without reconnecting to the
server. The [CycloneDX CBOM](../reference/cbom.md) describes observed
assets and their relationships. Finding exports such as CSV can have no
data rows even when the JSON report contains observations.

With `--output-dir`, QuReddy stages the [bundle files](../../README.md#5-output-formats-defectdojo-and-cboms)
and publishes `manifest.json` last. The manifest lists file names, sizes
and SHA-256 digests. Its `complete` status refers to publication. Check
the scan's coverage separately before accepting an assessment.

See the [CLI reference](../reference/cli.md) for inputs and output options.
For implementation details, follow the [application deep dive](../contributors/application-deep-dive.md),
[generated data model](../architecture/data-model.md) and
[contributor coding rules](../contributors/coding-rules.md).
