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

A TLS scan can show a weak cipher in Rich, identify it in a Nuclei
finding and inventory it in a CycloneDX CBOM. All three reports come
from one `ScanResult`. A directory or container image scan follows
a separate path and returns a CBOM directly.

## Contents

1. [How a scan reaches a report](#1-how-a-scan-reaches-a-report)
2. [What endpoint probes measure](#2-what-endpoint-probes-measure)
3. [DNS, email policy and SMTP](#3-dns-email-policy-and-smtp)
4. [How findings link to evidence](#4-how-findings-link-to-evidence)
5. [Coverage and completion](#5-coverage-and-completion)
6. [Report publication](#6-report-publication)
   - [Which fields survive each export](#which-fields-survive-each-export)
   - [Trace a missing field](#trace-a-missing-field)

## 1. How a scan reaches a report

The CLI validates the input and selects a scanner. TLS, SSH and IKE use a
registry to select a compatible endpoint collector. Certificate, wallet, DNS
and email commands invoke their own scanners directly. Both paths produce a
shared `ScanResult`. The [scanner contract](../reference/scan-contract.md)
describes how the CLI calls each scanner.

[Follow all nine commands and 14 upgrade modes on the scanner map](../architecture/README.md#scanner-and-service-map).
The example below follows one directory through two different commands.

```mermaid
flowchart TD
    accTitle: How the same directory can produce two different inventories
    accDescr: The certificate scanner builds native evidence and a ScanResult. The directory scanner delegates to Theia, which produces a standalone CBOM.
    Path["Directory of certificates"]:::focus
    Path --> Cert["scan cert"]
    Path --> Dir["scan dir"]
    Cert --> Parse["Read X.509 certificates"]
    Parse --> Result["ScanResult"]:::focus
    Result --> Native["Native reports"]:::result
    Result --> CBOM["Native CBOM"]:::result
    Dir --> Theia["CBOMkit Theia"]
    Theia --> Inventory["Directory CBOM"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

`scan cert` reads PEM or DER files offline. It can grade a single certificate
and keeps the individual observations when the input contains several.
`scan dir` and `scan image` ask CBOMkit Theia to inventory cryptographic
files. Those commands return Theia's CycloneDX cryptographic bill of materials
(CBOM) directly on standard output or save it with `--output`. The inventory
has no overall grade. In the [recorded Nginx image](../how-to/sample-output.md#6-compare-a-source-tree-and-container-images),
ISRG Root X1 appeared at 12 paths. Only a connection to a running
listener can show which chain it presents to that client.

## 2. What endpoint probes measure

Collectors parse replies and tool output into observations. The distinction
between an offer and a negotiated choice matters when comparing servers.

| Command | Collection method | What the evidence establishes |
| --- | --- | --- |
| `scan tls` | Local OpenSSL probes test hybrid groups and classical controls. Separate probes check cipher suites, older protocols and the presented certificate chain. | A successful handshake identifies the parameters negotiated for that probe. Other clients can negotiate different parameters. |
| `scan ssh` | A socket reads the server banner and the algorithm lists in `KEXINIT` before login. | The lists describe the server's offers. The probe stops before negotiating keys or authenticating. |
| `scan ike` | A [bounded adapter](../../src/qureddy/scanners/ike/adapter.py) runs `ike-scan` and parses replies to specific proposals. | Replies can identify modes, transforms or rejections. Discovery leaves peer identity and tunnel establishment unverified. |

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

For seven native commands the [renderer](../../src/qureddy/cli/_render.py)
receives a `ScanResult`. It can write several formats from one capture.
Directory and image inventories follow the [Theia path](#1-how-a-scan-reaches-a-report).

```mermaid
flowchart TD
    accTitle: How one native scan becomes a report bundle
    accDescr: The renderer writes report files from ScanResult. One inventory feeds both CBOM formats and the document converter. Certificate evidence supplies two optional files. The bundle publishes its manifest last.
    S["ScanResult"]:::focus --> Reports["JSON, JSONL, Rich4<br/>and scan Markdown"]
    S --> Findings["CSV, Nuclei, SARIF<br/>and OCSF"]
    S --> C["CycloneDX builder"]
    S -->|Public PEM| P["certificate.pem<br/>evidence.csv"]
    C --> CM["cbom.md"]
    C --> CJ["scan.cdx.json"]
    CJ -->|Requested| D["breachsafe-pdf<br/>HTML and PDF"]
    Reports --> B["Publish selected files"]
    Findings --> B
    P --> B
    CM --> B
    CJ --> B
    D --> B
    B --> F["manifest.json last"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

### Which fields survive each export

| Output | Where to look | What can be absent |
| --- | --- | --- |
| [JSON](../reference/json-schema.md) | Start with `scan.json` for the target, coverage, assets, evidence, findings and summary. | A field can be inapplicable to the target. DNS omits the traffic interpretation. |
| [JSONL](../../src/qureddy/output/jsonl.py) | Finding records, applicable TLS 1.3 cipher suite records and a final summary. | Individual inventory observations have no guaranteed row. |
| [Rich4](posture-status-model.md#7-rich4-translation-guide) and [Markdown](markdown-output-architecture.md) | Rich4 selects sections by evidence and verbosity. `scan.md` lists records by field path. | A default terminal view can hide details available at `-vvv`. |
| [CSV](../../src/qureddy/output/csv_prisma.py) and [Nuclei](../../src/qureddy/output/nuclei_jsonl.py) | `scan.csv` rows and Nuclei events represent findings. Check the description, remediation and references on the source finding first. | Neither produces a separate row for every certificate. Nuclei omits the native JSONL summary. |
| [SARIF](../../src/qureddy/output/sarif.py) and [OCSF](../../src/qureddy/output/ocsf.py) | SARIF groups results in a run. OCSF writes individual finding events. | A coverage gap without a finding has no corresponding finding event. |
| [CBOM](../reference/cbom.md) | Trace `bom-ref`, dependencies, occurrences and annotation subjects. `cbom.md` reads the same inventory. | DNS policy can yield observations without identifying any cryptographic component. |
| [HTML and PDF](../../src/qureddy/output/document.py) | The converter reads the serialized CBOM. In a full bundle the CLI reuses the bytes written to `scan.cdx.json`. | A value visible only in native evidence may never reach the converter. |

### Trace a missing field

For example, when a certificate appears in Rich4 but seems absent in PDF,
use the same [bundle](../reference/cli.md#10-output-formats) throughout.

1. **Confirm capture.** Check `evidence[].certificate` and the coverage
   receipt in `scan.json`. Compare the DER fingerprint and evidence ID.
   A certificate can occur more than once.
2. **Check inventory.** Inspect certificate components in `scan.cdx.json`.
   If the component is missing here, inspect the [CBOM builder](../../src/qureddy/output/cbom.py).
   Schema validation alone cannot tell whether the inventory is complete.
3. **Check presentation.** If the component is present in the CBOM and
   [`cbom.md`](markdown-output-architecture.md#3-cbom-document), compare
   the requested HTML or PDF with that component. For email reports the
   [document checks](../../src/qureddy/output/email_document.py) also compare
   identity and assessment fields.

`--output-dir` writes the standard bundle and requested extras. The
[bundle writer](../../src/qureddy/cli/_bundle.py) publishes `manifest.json`
last with each artifact’s name, size and SHA-256 digest. Its `complete`
status refers to file publication. Check scan coverage separately.
Repeated `--format` options with `-o DIRECTORY` write just the selected
reports without a manifest.

Follow the [application deep dive](../contributors/application-deep-dive.md#9-output-projections)
for function names or the [data model](../architecture/data-model.md)
to locate the source of a field.
