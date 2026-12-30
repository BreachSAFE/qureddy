<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy system architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](README.md)

QuReddy separates **collection**, **assessment** and **reporting**. The CLI
selects a scanner for the input. Each native scanner returns a
[`ScanResult`](data-model.md#2-the-result-tree) with the observations,
findings and assessment for one run. Report writers can produce
[11 formats](#choose-a-report-format) from that result without repeating
the network requests.

The two file inventory commands follow a separate path. They run CBOMkit
Theia and return its CycloneDX cryptography bill of materials (CBOM)
directly. This distinction matters when comparing the cryptography shipped
in an image with the cryptography a running service accepts.

## Contents

1. [Components and data flow](#1-components-and-data-flow)
   - [Runtime boundaries](#runtime-boundaries)
   - [Scan types and scoring scope](#scan-types-and-scoring-scope)
   - [PostgreSQL and SMTP on the wire](#postgresql-and-smtp-on-the-wire)
2. [Evidence and assessment](#2-evidence-and-assessment)
   - [How QuScore measures the change](#how-quscore-measures-the-change)
   - [From a BadSSL handshake to DefectDojo](#from-a-badssl-handshake-to-defectdojo)
   - [Coverage and failure handling](#coverage-and-failure-handling)
3. [Report generation and publication](#3-report-generation-and-publication)
   - [Choose a report format](#choose-a-report-format)
   - [Match a finding across exports](#match-a-finding-across-exports)
   - [Resolve missing evidence](#resolve-missing-evidence)

## 1. Components and data flow

Seven native scanners each produce one result per run. Follow a scan down
the map to see what QuReddy measured, how it scored the subject and where
the evidence appears in the reports.

[Scan types](#scan-types-and-scoring-scope) ·
[Evidence](#2-evidence-and-assessment) ·
[QuScore](#how-quscore-measures-the-change) ·
[Reports](#choose-a-report-format)

[![QuScore examples lead into the seven native scanners, their evidence and findings, one ScanResult and 11 report formats. Theia produces a CycloneDX CBOM directly for directories and container images.](../diagrams/architecture/scanner-service-map.svg)](../diagrams/architecture/scanner-service-map.svg)

[Open the full-size map](../diagrams/architecture/scanner-service-map.svg)

| Component | Responsibility | What crosses the boundary |
| --- | --- | --- |
| [CLI](../../src/qureddy/cli/main.py) | Parse the command, validate the target and select a handler. | A typed target, collection options and a timeout |
| [Collectors](../reference/scan-contract.md) | Match TLS, SSH and IKE sources to a registered capability and tool policy. | A scanner that can handle the source |
| [Scanners](../../src/qureddy/scanners/) | Run protocol checks or parse local evidence, then apply the rules for that subject. | A native result or Theia inventory |
| [Core](../../src/qureddy/core/models.py) | Define identities, evidence links, rule metadata and valid scoring scopes. | The models and checks shared by scanners and writers |
| [Report writers](../../src/qureddy/output/) | Select fields from a result and serialize them for each consumer. | Terminal output, a stream or files for the CLI to publish |

The arrows show the **runtime data flow**. The [import contract](../../pyproject.toml)
orders four packages as `cli → output → scanners → core`. A package can
import a lower layer. The CLI calls the TLS scanner and passes its return
value to the Rich renderer, so the scanner has no dependency on Rich.

The [Model Context Protocol server](../../src/qureddy/mcp/_server.py) is
a second entry point. It registers `scan_tls` and `scan_ssh`, calls the
scanner classes directly and returns structured data to the caller.
The CLI owns file selection and bundle publication.

### Runtime boundaries

| Boundary | What leaves QuReddy | What comes back |
| --- | --- | --- |
| [TLS](legacy-openssl.md) and [IKE](../masterclasses/ike.md) | Local OpenSSL and `ike-scan` processes receive probe arguments and contact the target. | Parsed handshake or proposal evidence, tool details and coverage gaps |
| [SSH](application-deep-dive.md#ssh) | A socket connection exchanges protocol identification with the server. | The server banner and pre-login algorithm offers |
| [Wallet providers](../explanation/wallet-evidence.md#4-trust-boundaries) | An indexer or RPC provider receives the public account identifier. | Account observations. A separate connection supplies provider certificate evidence. |
| [DNS and email](dns-evidence.md#2-data-flow) | Live requests depend on the selected source, from DNS questions to a verified SMTP connection. | Publication records, message evidence or transport observations with separate scopes |
| [Directory and image inventory](../../src/qureddy/scanners/artifact/adapter.py) | Theia receives a directory path or image reference. | A CycloneDX document checked by the adapter and passed through by the CLI |
| [Document conversion](../../src/qureddy/output/document.py) | A local `breachsafe-pdf` process receives CBOM bytes on standard input. | HTML or PDF bytes |

For a certificate file, [`scan cert`](application-deep-dive.md#certificate-capture-and-replay)
reads the certificate offline. For a live TLS service, the collector records
the chain the peer presented. A certificate found in a container image
may never appear in a handshake.

### Scan types and scoring scope

Five of the [nine scan commands](../reference/cli.md#2-qureddy-scan) can
produce a QuScore. Compare grades within the same scope. For example,
a certificate can earn an A+ while the service presenting it still
accepts legacy TLS versions.

| Command | Evidence collected | QuScore scope or output |
| --- | --- | --- |
| [`scan tls`](../../src/qureddy/cli/scan.py) | Negotiated and accepted groups, versions, cipher suites and certificate chain | [TLS path](../quscore-methods.md#what-did-qureddy-grade) with a measured protocol, accepted suite and identifiable endpoint leaf |
| [`scan ssh`](../../src/qureddy/cli/ssh.py) | Pre-login key exchanges, host keys, ciphers and MACs for SSH and SFTP | [Server offers](../quscore-methods.md#3-ssh-offers) with a classified host key and at least one exchange with a recorded level |
| [`scan ike`](../../src/qureddy/cli/ike.py) | IKEv1 Main, IKEv1 Aggressive and IKEv2 discovery | [Gateway replies and findings](../masterclasses/architecture.md#ssh-offers-and-ike-replies), 300 (F) only for confirmed IKEv1 support |
| [`scan cert`](../../src/qureddy/cli/cert.py) | Keys, issuer signatures, usage and validity in PEM chains, DER files or directories | [One certificate](../quscore-methods.md#5-offline-certificates) per grade. Bundles and directories yield inventories. |
| [`scan wallet`](../../src/qureddy/cli/wallet.py) | Public account and signing evidence, plus the provider’s TLS connection | [Account and provider findings](../masterclasses/architecture.md#certificate-and-wallet-identities), ungraded |
| [`scan dns`](../../src/qureddy/cli/dns.py) | Live DNS answers or a saved snapshot, including DNSSEC and DANE | [Domain policy](../quscore-methods.md#6-standalone-dns) when all seven controls are measurable |
| [`scan email`](../../src/qureddy/cli/email.py) | Publisher records, SMTP sessions, signed messages and provider reports | [Policy, transport, message, delivery or provider](../quscore-methods.md#4-email), according to the input |
| [`scan dir`](../../src/qureddy/cli/artifact.py) | Cryptographic files in a source tree or build directory | Theia CBOM of files on disk |
| [`scan image`](../../src/qureddy/cli/artifact.py) | Cryptographic files packaged in an OCI image | Theia CBOM of files shipped |

[Scanner and service map](README.md#scanner-and-service-map) ·
[All nine inputs and outputs](../images/scan-routes.svg) ·
[Trace a certificate from image to endpoint](../masterclasses/architecture.md#trace-a-certificate-from-image-to-endpoint)

<details>
<summary>Where each scanner starts in the code</summary>

The [CLI](../../src/qureddy/cli/main.py) calls
[`CollectorRegistry.select_scanner`](../../src/qureddy/core/registry.py)
for TLS, SSH and IKE. Four handlers call their scanners directly.
The [report writers](../../src/qureddy/cli/_render.py) read the resulting
[`ScanResult`](../../src/qureddy/core/models.py).

- **TLS** starts in [`_run_tls_scan`](../../src/qureddy/scanners/tls/scanner.py).
- **SSH** reads the server’s pre-login offer with [`read_kexinit_offer`](../../src/qureddy/scanners/ssh/probe.py).
- **IKE** uses [`IKEScanner`](../../src/qureddy/scanners/ike/scanner.py).
  With `--nat-t`, each mode tries UDP 4500 first.
- **Certificates** use [`scan_certificates`](../../src/qureddy/scanners/cert/scanner.py).
- **Wallets** use [`scan_wallet`](../../src/qureddy/scanners/wallet/scanner.py) with an indexer for
  Bitcoin and Litecoin and JSON-RPC for Ethereum.
- **DNS** uses [`check_dns` or `import_dns`](../../src/qureddy/scanners/dns/report.py).
- For **email**, [`_import_input`](../../src/qureddy/cli/email.py) selects the
  [source of evidence](../masterclasses/architecture.md#dns-answers-and-email-evidence).
- **Directories and images** call [`CbomkitTheiaAdapter.run`](../../src/qureddy/scanners/artifact/adapter.py)
  and return the inventory directly.

</details>

### PostgreSQL and SMTP on the wire

Direct TLS starts with a ClientHello. PostgreSQL and SMTP exchange
protocol messages before the TLS handshake. For an upgrade,
specify both the service and its port. The default port for `scan tls`
remains 443 even with `--starttls`.

| Scan | First exchange | What the result establishes |
| --- | --- | --- |
| [PostgreSQL](../reference/starttls-profiles.md#32-postgresql-comparison) | The server answers [`SSLRequest`](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-SSL) with `S` to allow TLS. | Which groups the database negotiates and which fallbacks it accepts. |
| [SMTP over STARTTLS](../reference/starttls-profiles.md#33-smtp-handshake) | The server advertises STARTTLS after EHLO and answers the upgrade request with [`220`](https://www.rfc-editor.org/rfc/rfc3207.html#section-4). | Which versions, groups and suites the mail server accepts across probes. |
| [Email submission](../../src/qureddy/scanners/email/submission.py) | QuReddy requires STARTTLS on port 587 and checks the certificate and hostname. | Whether one SMTP connection succeeded and what it negotiated. |

To try these examples, install QuReddy and replace the example hostnames
and ports with authorized listeners you can reach from your network.

```sh
qureddy scan tls db.example.org:5432 --starttls postgres
qureddy scan tls smtp.example.org:587 --starttls smtp
qureddy scan email smtp.example.org:587
```

The [TLS connection builder](../../src/qureddy/scanners/tls/connection.py)
passes the selected mode to OpenSSL. The [email scanner](../../src/qureddy/scanners/email/submission.py)
opens its own SMTP connection and starts TLS immediately on port 465.
If the upgrade fails on port 587, the report can contain a finding
without a negotiated cipher.

The [14 upgrade modes](../reference/starttls-profiles.md#3-profile-catalog)
select the exchange before each TLS handshake.

- **Databases** — `postgres`, `mysql`
- **Mail and news** — `smtp`, `lmtp`, `imap`, `pop3`, `sieve`, `nntp`
- **Messaging** — `xmpp`, `xmpp-server`, `irc`
- **File transfer, directory and terminal services** — `ftp`, `ldap`, `telnet`

The [two OpenSSL runtimes in Docker](legacy-openssl.md) provide
[179 candidate cipher suites](../../README.md#31-tls-and-legacy-cryptography).
The accepted list comes from successful handshakes. Check `dependencies[]`
for the runtimes used and `coverage[]` for gaps in the sweep.

<details>
<summary>Expand the eight stages, every input and the 15 TLS listener modes</summary>

Start at **01 Input**. Read across a row to see which command handles the
target and what it collects. The green routes feed `ScanResult`. The
purple routes end at the Theia inventory. Below **08 Consumers** each
TLS card shows an example port and the first exchange for that mode.

[![QuReddy scan routes from inputs to commands, evidence and reports. Directory and image scans return a CBOM directly. The final panel shows direct TLS and fourteen service upgrades.](../images/qureddy-architecture.svg)](../images/qureddy-architecture.svg)

</details>

[Open the full scanner map](../images/qureddy-architecture.svg) ·
[Read the text tree](../masterclasses/architecture.md#1-from-input-to-report) ·
[Look up a listener](../reference/starttls-profiles.md#3-profile-catalog)

## 2. Evidence and assessment

A native result preserves three kinds of information that often change independently.

- **Observations** record what a collector measured or attempted. Each
  observation identifies its source asset.
- **Findings** apply a rule to one or more observations. A finding may
  concern a different asset from the one that supplied the evidence.
- **The summary** records the assessment for its scope. Readiness, highest
  severity and QuScore have [separate evaluation rules](application-deep-dive.md#8-evaluation-and-policy).

[![Inside ScanResult. Each finding cites one or more observations. Resolve the affected asset and each observation’s asset independently. The summary carries the assessment and its scope.](../images/scan-result.svg)](../images/scan-result.svg)

The [identity helpers](scan-identity.md) replace temporary observation
IDs and update the links on each finding. A new scan gets a new
`scan_id`. To compare runs, match `assets[].identity_hash` first, then
use `findings[].finding_hash` to locate the same conclusion.

### How QuScore measures the change

The [archived comparison](../quscore-methods.md#8-archived-scoring) measured the
[same PostgreSQL listener](../reference/starttls-profiles.md#32-postgresql-comparison)
before and after enabling hybrid key exchange. The negotiated group changed from
`X25519` to `X25519MLKEM768`. That change accounted for all **85 additional
points**.

[![PostgreSQL QuScore rose from 710 (B) to 795 (A). The key exchange earned 125 points instead of 40. A separate probe confirmed that the listener still accepted X25519 alone.](../diagrams/architecture/postgres-quscore.svg)](../diagrams/architecture/postgres-quscore.svg)

Both runs used TLS 1.3, `TLS_AES_256_GCM_SHA384` and the same ML-DSA-87
certificate. In both runs the certificate factor references a
`tls.cert.signature` observation with `certificate_role = leaf`.
The ML-DSA-87 issuer signature earned 90 points each time.

The primary OpenSSL runtime recorded a `not_offered` observation for
each of TLS 1.0, 1.1 and 1.2. Those three records support the
[30-point bonus](../quscore-methods.md#clean-legacy-bonus-max-30) even though the
optional helper cannot perform PostgreSQL STARTTLS.

<details>
<summary>Check the point totals for both runs</summary>

| [TLS scoring factor](../quscore-methods.md#tls-point-tables) | Before | After |
| --- | ---: | ---: |
| Negotiated group | `X25519` | `X25519MLKEM768` |
| Key exchange | 40 | 125 |
| Base + TLS version + cipher suite | 300 + 140 + 110 | 300 + 140 + 110 |
| Certificate | 90 | 90 |
| Clean legacy bonus | 30 | 30 |
| **QuScore** | **710 (B)** | **795 (A)** |

</details>

The second report separates [what the client negotiated from what the server accepted](../quscore-methods.md#negotiated-paths-and-offers).

- **Negotiated level 3.** The handshake used a hybrid group whose ML-KEM-768
  component has [NIST category 3](../quscore-methods.md#nist-categories-and-quscore).
- **Offered floor 0.** The server still accepted classical `X25519` alone. A policy
  requiring hybrid exchange on every connection would still need a change
  to the listener’s allowed groups.

In the [third run](../samples/tls/postgres-pure.cdx.json), the listener
allowed only ML-KEM-1024. Key exchange earned 180 points, 55 more
than the hybrid configuration. The archived result was **850 (A+)** with the bonus.
The [current TLS scale](../quscore.md#2-how-do-i-read-my-grade) tops out at **820**.

### From a BadSSL handshake to DefectDojo

In the [saved BadSSL assessment](../samples/badssl/scan.json), both
OpenSSL runtimes recorded `DES-CBC3-SHA` under TLS 1.0. The diagram
follows the observation from the legacy OpenSSL helper.

[![BadSSL scan. The weak-cipher finding cites the TLS 1.0 protocol sweep. A separate record captures the accepted cipher for the inventory. Both observations identify the same asset.](../images/badssl-evidence.svg)](../images/badssl-evidence.svg)

1. **Handshake.** The `tls.legacy.protocol` observation records the TLS 1.0
   sweep. A separate `tls.legacy.cipher` observation supplies the inventory
   entry for `DES-CBC3-SHA`.
2. **Finding.** The [scanner](../../src/qureddy/scanners/tls/_legacy_findings.py)
   records `DES-CBC3-SHA` in `algorithm` and cites the protocol sweep.
   The [registry](../../src/qureddy/data/registry.json) maps
   `tls.transport.weak` to **CWE-327**.
3. **Remediation.** The Nuclei exporter writes the finding’s full
   `finding_hash` to `matcher-name`. Import `scan.nuclei.jsonl` with
   DefectDojo’s [Nuclei Scan parser](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/).
   The [saved finding](../masterclasses/architecture.md#from-nuclei-to-defectdojo)
   shows the affected endpoint, protocol, suite and mitigation.

[Follow the BadSSL finding](../masterclasses/architecture.md#4-follow-a-badssl-finding)
or trace the same fields in [native JSON](../reference/json-schema.md).

| Start with | Match it to | What you learn |
| --- | --- | --- |
| `findings[].asset_id` | `assets[].id` | Which asset the finding concerns. |
| Each value in `findings[].evidence_ids` | `evidence[].id` | Which observations support the finding. |
| `evidence[].asset_id` | `assets[].id` | Which asset supplied that observation. It can differ from the affected asset. |
| `findings[].rule_id` | [Finding registry](../../src/qureddy/data/registry.json) | Which rule supplies guidance and weakness mappings. |

<details>
<summary>How QuReddy assigns IDs, adds guidance and links related evidence</summary>

During assembly, QuReddy [assigns IDs and updates evidence links](../../src/qureddy/core/ids.py).
It [merges references](../../src/qureddy/core/rules.py) from the scanner
and the [rule registry](../reference/crypto-registry.md#1-trace-a-report-field),
keeping each URL once. The email scanner selects the registry text for
each SMTP session outcome and for MX hosts outside the MTA-STS policy.
For new `email.*` findings, the registry can supply missing remediation.
Assembly preserves the descriptions of DNS and email findings, including
certificate findings on SMTP assets. For other registered findings, it
merges the description and remediation with the scanner’s observations.

Exporters read the assembled finding. Use `finding_hash` to compare it
across reports that carry the hash.

| Question | Start here |
| --- | --- |
| Where does a new field belong? | [Data model](data-model.md) and [native JSON](../reference/json-schema.md) |
| Why did two observations get different IDs? | [Scan identity](scan-identity.md) and [CBOM occurrence provenance](../reference/cbom-occurrence-provenance.md) |
| Where did the mitigation or CWE come from? | [Finding registry](../reference/crypto-registry.md) |
| What makes a result eligible for a grade? | [QuScore](../quscore.md) and [posture and status](../explanation/posture-status-model.md) |
| Did DNS prove a policy or a peer identity? | [DNS evidence and DANE](dns-evidence.md) and [email security](../how-to/scan/masterclass/email-security.md) |
| Which TLS checks used the compatibility helper? | [Legacy OpenSSL](legacy-openssl.md) and [STARTTLS profiles](../reference/starttls-profiles.md) |
| Did an IKE responder accept the proposal? | [IKE exchange walkthrough](../masterclasses/ike.md) |
| Whose public key or certificate did a wallet scan find? | [Account and provider evidence](../explanation/wallet-evidence.md) |

</details>

### Coverage and failure handling

All seven coverage records in the [BadSSL report](../samples/badssl/scan.json)
show `complete`. If a sweep times out, its earlier successful handshakes
still count as observations. Check these three fields before using a report.

| Record | Meaning |
| --- | --- |
| [Process exit code](../reference/exit-codes.md) | Whether the command completed successfully. An optional TLS probe may fail while the command succeeds. |
| [`scan.status` and `coverage[]`](../../src/qureddy/core/coverage.py) | Run status and the outcome of each recorded check. For a partial or skipped check, read `coverage[].reason`. |
| [`summary.quscore_reason`](../../src/qureddy/core/score_policy.py) | Why an assessment is unavailable or limited. IKEv1 grades cover protocol exposure only. DNS needs measurements for all seven controls. |

## 3. Report generation and publication

The [CLI renderer](../../src/qureddy/cli/_render.py) passes one result to
each selected writer. Native JSON keeps the evidence graph. Nuclei, CSV
and OCSF export one record per finding. The CBOM builder maps observations
to components and relationships, then attaches findings as annotations.

### Choose a report format

[![Native reports and findings come from ScanResult. The document converter reads the CBOM. Public certificate occurrences produce two extra files. The manifest is published last.](../images/report-outputs.svg)](../images/report-outputs.svg)

The filenames below apply to a QuReddy bundle. The linked formats open
[saved examples](../../tests/artifacts/reports) from a single email delivery.

| Task | Format and bundle file | What to look for |
| --- | --- | --- |
| Review the scan in a terminal | **Rich** · `scan.rich.txt` | QuScore factors, coverage and findings |
| Summarize a change in a ticket | **Markdown** · `scan.md` | Human-readable assessment and supporting observations |
| Investigate a finding | [**JSON**](../../tests/artifacts/reports/delivery.json) · `scan.json` | All assets, observations, findings and the assessment |
| Process the scan as a stream | [**JSONL**](../../tests/artifacts/reports/delivery.jsonl) · `scan.jsonl` | Findings, explicit TLS 1.3 suite probes and a final summary |
| Filter findings in a spreadsheet | [**CSV**](../../tests/artifacts/reports/delivery.csv) · `scan.csv` | One row per finding with evidence IDs |
| Import into DefectDojo | [**Nuclei JSONL**](../../tests/artifacts/reports/delivery.nuclei.jsonl) · `scan.nuclei.jsonl` | One event per finding, keyed by `matcher-name` |
| Review results in a code scanning tool | [**SARIF**](../../tests/artifacts/reports/delivery.sarif) · `scan.sarif` | Rules, results and finding fingerprints |
| Feed a security event pipeline | [**OCSF JSONL**](../../tests/artifacts/reports/delivery.ocsf.jsonl) · `scan.ocsf.jsonl` | Finding events with linked evidence IDs |
| Inventory cryptography | [**CycloneDX CBOM**](../../tests/artifacts/reports/delivery.cdx.json) · `scan.cdx.json` | Algorithms, certificates, relationships and annotations |
| Review the inventory in a browser | [**HTML**](../../tests/artifacts/reports/delivery.html) · `report.html` | Standalone report generated from the CBOM |
| Share a printable assessment | [**PDF**](../../tests/artifacts/reports/delivery.pdf) · `report.pdf` | The same CBOM rendered for distribution |

- **Standard bundle.** [`--output-dir`](../reference/cli.md#10-output-formats)
  writes Rich, Markdown, JSON, JSONL, CSV and CBOM, plus `cbom.md`,
  a Markdown view of the inventory.
- **Additional formats.** Request Nuclei, SARIF, OCSF, HTML and PDF
  explicitly with `--format`. The [document converter](../../src/qureddy/output/document.py)
  uses `breachsafe-pdf` to produce HTML and PDF from the same CBOM bytes.
  Endpoint scans replace the `report` stem shown for email delivery with
  `qureddy-HOST-PORT-TIME` using the scan's UTC completion time.

The [bundle writer](../../src/qureddy/cli/_bundle.py) stages the files
before it replaces an existing bundle. It installs `manifest.json` last,
with the name, size and SHA-256 digest of each artifact. If installation
fails, the writer attempts to restore the previous bundle.
[Save all eleven formats](../../README.md#71-generate-a-complete-evidence-package)
to keep the reports together.

### Match a finding across exports

The [saved delivery scored 725 (B)](../masterclasses/architecture.md#trace-a-score-to-its-observations).
The assessment was limited because the evidence left SMTP peer validation
unknown. The report contains two findings, one for the DKIM signature
and one for the SMTP session. Each appears once in the Nuclei export.

To follow the DKIM signature from the message to the inventory, use the
finding hash from the same run.

1. In [`delivery.json`](../../tests/artifacts/reports/delivery.json), find
   `email.dkim.signature`. Its `finding_hash` starts with `544e2350eb`.
2. In [`delivery.nuclei.jsonl`](../../tests/artifacts/reports/delivery.nuclei.jsonl),
   match the **full hash** to `matcher-name`. The event’s
   `meta["qureddy:evidence_ids"]` points to the same observation.
3. In [`delivery.cdx.json`](../../tests/artifacts/reports/delivery.cdx.json),
   search the annotations for that hash. The annotation’s `subjects`
   array identifies `crypto/algorithm/rsa-sha256`.

[Compare the fields in every export](../explanation/architecture.md#which-fields-survive-each-export)
or [inspect the scanner and renderer functions](application-deep-dive.md).

### Resolve missing evidence

- **Missing certificate.** Check `evidence[].certificate` in the native
  JSON, then find its [CBOM component](../reference/cbom.md) and compare
  the [two Markdown views](../explanation/markdown-output-architecture.md).
  When the bundle includes public PEM, [`evidence.csv`](../../src/qureddy/output/certificate_files.py)
  links each block in `certificate.pem` to its source observation.
- **Missing DefectDojo finding.** Only findings generate Nuclei events.
  Check `findings[]` in `scan.json` and match the hash in `scan.nuclei.jsonl`. If
  the event is present, review the import in DefectDojo. The native
  [`scan.jsonl` stream](../how-to/sample-output.md#2-compare-jsonl-formats)
  uses a different schema.
