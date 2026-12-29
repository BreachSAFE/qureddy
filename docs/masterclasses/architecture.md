<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy architecture masterclass

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md)

Where did the 3DES finding on `badssl.com:443` come from? Follow the
TLS probe into `ScanResult`, match the finding to its evidence and see
why the Nuclei event and the CycloneDX component carry different fields.

The walkthrough uses [one saved BadSSL assessment](../samples/badssl/). A separate [certificate
exercise](#5-compare-the-same-finding) lets you compare two exports from
one local scan without contacting a public endpoint.

## Contents

1. [From input to report](#1-from-input-to-report)
   - [BadSSL through eight stages](#badssl-through-eight-stages)
2. [Choose the subject of the assessment](#2-choose-the-subject-of-the-assessment)
   - [SSH offers and IKE replies](#ssh-offers-and-ike-replies)
   - [Certificate and wallet identities](#certificate-and-wallet-identities)
   - [DNS answers and email evidence](#dns-answers-and-email-evidence)
   - [Trace a certificate from image to endpoint](#trace-a-certificate-from-image-to-endpoint)
3. [Read the ScanResult graph](#3-read-the-scanresult-graph)
   - [Trace a score to its observations](#trace-a-score-to-its-observations)
4. [Follow a BadSSL finding](#4-follow-a-badssl-finding)
   - [One sweep, two kinds of evidence](#one-sweep-two-kinds-of-evidence)
   - [From Nuclei to DefectDojo](#from-nuclei-to-defectdojo)
   - [Where the six references came from](#where-the-six-references-came-from)
   - [What the inventory adds](#what-the-inventory-adds)
5. [Compare the same finding](#5-compare-the-same-finding)
6. [Follow the certificate into CycloneDX](#6-follow-the-certificate-into-cyclonedx)
7. [Find the first missing field](#7-find-the-first-missing-field)
8. [Extend the product](#8-extend-the-product)

## 1. From input to report

Seven native commands produce a [`ScanResult`](../../src/qureddy/core/models.py).
One invocation can render several reports without repeating the measurement.
Two software inventory commands return CycloneDX directly.

[![The seven native commands feed ScanResult. The directory and image commands each return a Theia CBOM.](../images/scan-routes.svg)](../images/scan-routes.svg)

[Open the full scanner map](../images/qureddy-architecture.svg) and start at
**01 Input**. Follow `badssl.com:443` across the TLS row, then down to
**08 Consumers**. The panel below the eight stages expands `scan tls`.
Compare [PostgreSQL and SMTP](../architecture/architecture.md#postgresql-and-smtp-on-the-wire)
to see how the same collector starts a connection on two different services.

<details>
<summary>Read the architecture as a text tree</summary>

```text
qureddy scan <scanner> <target> [options]
|
+-- Native scans
|   |
|   +-- Collector registry
|   |   +-- tls HOST:PORT [--starttls MODE]  Protocols, groups, suites and chain
|   |   +-- ssh HOST:PORT
|   |   |   +-- SSH                          Server algorithm offers
|   |   |   +-- SFTP                         Same SSH transport
|   |   +-- ike HOST:PORT
|   |       +-- IKEv1 Main Mode
|   |       +-- IKEv1 Aggressive Mode
|   |       +-- IKEv2 discovery
|   |
|   +-- Direct scanner calls
|   |   +-- cert
|   |   |   +-- One or more PEM certificates
|   |   |   +-- DER file
|   |   |   +-- Certificate directory
|   |   +-- wallet
|   |   |   +-- Bitcoin address              Indexer
|   |   |   +-- Litecoin address             Indexer
|   |   |   +-- Ethereum address             JSON-RPC
|   |   +-- dns
|   |   |   +-- Domain                       Live publication checks
|   |   |   +-- Web origin                   Exact hostname
|   |   |   +-- Saved snapshot               Offline assessment
|   |   +-- email
|   |       +-- Domain                       Published mail controls
|   |       +-- Web origin                   Exact hostname
|   |       +-- Mailbox address              Domain only
|   |       +-- smtp://HOST                  Mandatory STARTTLS
|   |       +-- smtps://HOST                 Implicit TLS
|   |       +-- --inbox https://HOST         MailHog original
|   |       +-- --inbox http://127.0.0.1:8025  Local MailHog example
|   |       +-- --inbox IMAPS URL            IMAPS original
|   |       +-- .eml                         Saved original
|   |       +-- -                            Original on stdin
|   |       +-- JSON receipt                 Saved delivery evidence
|   |
|   +-- Native result assembly
|       +-- Observations, sources and coverage
|       +-- Classification, stable IDs and rule guidance
|       +-- Findings, risk interpretation and eligible scores
|       +-- ScanResult
|           +-- Rich4
|           +-- Markdown
|           +-- JSON
|           +-- JSONL
|           +-- CSV
|           +-- Nuclei JSONL
|           +-- SARIF
|           +-- OCSF JSONL
|           +-- Public certificates when captured
|           |   +-- certificate.pem
|           |   +-- evidence.csv
|           +-- CycloneDX inventory
|               +-- cbom.md
|               +-- scan.cdx.json
|                   +-- HTML
|                   +-- PDF
|
+-- Theia inventories
    +-- dir PATH                             Directory CBOM
    +-- image REFERENCE                      Container image CBOM
```

</details>

<details>
<summary>Expand scan tls into direct TLS and 14 upgrade modes</summary>

```text
qureddy scan tls HOST:PORT [--starttls MODE]
|
+-- Direct TLS                   ClientHello
+-- --starttls postgres          PostgreSQL SSLRequest
+-- --starttls mysql             MySQL CLIENT_SSL
+-- --starttls smtp              SMTP EHLO and STARTTLS
+-- --starttls lmtp              LMTP LHLO and STARTTLS
+-- --starttls imap              IMAP STARTTLS
+-- --starttls pop3              POP3 STLS
+-- --starttls sieve             ManageSieve
+-- --starttls nntp              Network news
+-- --starttls xmpp              Client stream
+-- --starttls xmpp-server       Federation stream
+-- --starttls irc               IRC STARTTLS
+-- --starttls ftp               FTP AUTH TLS
+-- --starttls ldap              LDAP extended request
+-- --starttls telnet            Telnet TLS option
```

</details>

### BadSSL through eight stages

The eight stages trace the data from input to export. Individual scanners
can assemble records in different orders. The [TLS scanner](../../src/qureddy/scanners/tls/scanner.py)
assigns stable IDs before computing its summary. An
[offline certificate scan](../../src/qureddy/scanners/cert/scanner.py)
can build the summary first and update its references during assembly.

| Stage | What happens in the BadSSL example | Where to look |
| --- | --- | --- |
| 01 · Input | The subject is the TLS service at `badssl.com:443`. | `target.host`, `target.port`, `target.scheme` |
| 02 · Routing | The TLS handler selects a collector. The recorded connection used direct TLS. | [TLS command](../../src/qureddy/cli/scan.py) and `scan.transport_mode` |
| 03 · Acquisition | A TLS 1.0 sweep records an accepted 3DES cipher. | [Protocol and cipher records](../../src/qureddy/scanners/tls/_collection.py) |
| 04 · Classification | QuReddy identifies a weak suite. The rule maps `tls.transport.weak` to CWE-327. | [Cipher classification](../../src/qureddy/core/ciphers.py) and [rule data](../../src/qureddy/data/registry.json) |
| 05 · Assessment | Acceptance under a deprecated version makes this finding critical. The endpoint grade uses the wider set of measurements. | [Finding severity](../../src/qureddy/scanners/tls/_legacy_findings.py) and [QuScore](../quscore.md) |
| 06 · Canonical result | The finding identifies the endpoint, cites its evidence and carries the merged guidance. | `assets`, `evidence`, `findings` and `summary` in [`scan.json`](../reference/json-schema.md) |
| 07 · Output | The Nuclei writer exports one event per finding. The CBOM builder represents cryptographic components and their relationships. | [Nuclei](../../src/qureddy/output/nuclei_jsonl.py) and [CycloneDX](../../src/qureddy/output/cbom.py) |
| 08 · Consumers | A reviewer sees the mitigation in DefectDojo. The BreachSAFE CBOM Visualizer shows the CWE paths. | [Saved finding](../images/badssl-defectdojo-finding.png) and [inventory graph](../images/badssl-kryptonite-graph.png) |

Download [the native JSON](../samples/badssl/scan.json) and
[the Nuclei export](../samples/badssl/scan.nuclei.jsonl) to compare the
same finding in both files.

## 2. Choose the subject of the assessment

A hostname can identify several services. The command and input
determine which claim the evidence supports.

| After `qureddy scan` | Input and acquisition | What the result can establish |
| --- | --- | --- |
| [`tls`](../how-to/scan-tls.md) | Host or IP, port, optional SNI and STARTTLS profile. OpenSSL runs separate probes. | Negotiated choices for particular probes, offered alternatives, peer certificates and coverage gaps. |
| [`ssh`](../how-to/scan-ssh.md) | Host and port. Read the banner and KEXINIT before login. | Server offers. The choice a client made in a session remains unknown. |
| [`ike`](ike.md) | Gateway and UDP port. Interpret each exchange and transport. | A rejection, a transform offer or a limited Phase 1 selection. Discovery leaves peer authentication open. |
| [`cert`](../tutorials/your-first-scan.md) | Local PEM or DER file, or certificate directory. | Key, issuer signature, role and validity. A single eligible certificate can receive a grade for its key purpose. |
| [`wallet`](../explanation/wallet-evidence.md) | Public address with optional `--type`. Query an indexer or RPC provider. | Check the account’s signing key in wallet evidence and the provider’s certificate in TLS evidence. |
| [`dns`](../architecture/dns-evidence.md) | Domain or saved DNS observations. | Published controls and the source of DNSSEC assurance. TLSA publication alone leaves the SMTP peer match open. |
| [`email`](../how-to/scan/masterclass/email-security.md) | Domain, SMTP host and port, file, stdin, inbox or receipt. | Publisher policy, a session, message, delivery or provider assessment, depending on the evidence. |
| [`dir`](../reference/cli.md#7-qureddy-scan-dir) | Local directory through Theia. | Cryptographic material found in files. |
| [`image`](../reference/cli.md#8-qureddy-scan-image) | Container image reference through Theia. | Cryptographic material in that image. A deployed service may load a different key. |

### SSH offers and IKE replies

The [SSH probe](../../src/qureddy/scanners/ssh/probe.py) reads the
server’s `KEXINIT` lists. Each `ssh.kex` record names one offer in
`algorithm`. In the [controlled SSH comparison](../how-to/scan-ssh.md#4-read-the-verdict),
a hybrid exchange and a classical alternative scored **700 (B)** together.
The hybrid earned 125 points for the best exchange. The classical option
set the floor at 50. The client’s choice remains unknown.

[![SSH and SFTP share a banner and KEXINIT probe. IKEv1 Main, Aggressive and IKEv2 produce distinct observations. A rejection can still carry a notification.](../images/ssh-ike.svg)](../images/ssh-ike.svg)

For IKE, read `ike_exchange_mode`, `transport` and `probe_state` together.
A [confirmed Main Mode selection](../../src/qureddy/scanners/ike/parser.py)
applies to one Phase 1 proposal. A rejection can produce both
`ike.mode.rejected` and `ike.notify`. In the [recorded gateway exchange](ike.md#2-reconstruct-a-rejection),
three replies support one conclusion. Neither a selection nor a rejection
establishes an authenticated tunnel. Only confirmed IKEv1 support
receives a protocol exposure score of 300 (F).

### Certificate and wallet identities

A renewed certificate can retain the same public key. Under
`evidence[].certificate`, compare
`public_key_sha256` for the key and `sha256_fingerprint` for the complete
certificate. If two files contain the same certificate, compare
[`source_id`](../../src/qureddy/core/certificate.py) to distinguish each
occurrence. File order records where a PEM block appeared. A captured
TLS chain uses `chain.wire_index` for the order the peer presented.

[![Certificate fingerprints distinguish the certificate from its public key. Bitcoin and Litecoin can expose key bytes. Ethereum reports account state. The provider has a separate TLS connection.](../images/cert-wallet.svg)](../images/cert-wallet.svg)

A [certificate grade](../../src/qureddy/core/certificate_score.py) considers
the subject key, issuer signature, permitted use and validity. For example,
[an ML-KEM subject key](../../src/qureddy/core/certificate_usage.py) is
evaluated for encapsulation. The issuer’s signature is a separate factor.

In a wallet report `target.subject` identifies the account. Bitcoin and
Litecoin checks read one transaction page. Check `summary.truncated`
before interpreting an absent key. [Ethereum](../../src/qureddy/scanners/wallet/eth_records.py)
can infer exposure from account state without reading the public key.
The [provider certificate probe](../explanation/wallet-evidence.md#1-collection-sequence)
contacts the configured primary host even if a fallback supplied the account
data. A wallet scan reports these observations without a grade.

### DNS answers and email evidence

The [MX response](../../src/qureddy/core/email_routes.py) determines
the next lookup. An explicit mail exchanger supplies a route. A confirmed
`nodata` can make the domain itself the implicit exchanger. A sole `0 .`
declares that the domain takes no mail. A lookup failure leaves routing
unknown. The [shared collector](../../src/qureddy/scanners/common/dns_routes.py)
queries `_25._tcp.<host>` for up to eight eligible hosts.

[![DNS records carry separate response and DNSSEC states. The email command selects publisher policy, a verified SMTP connection, an original message, an inbox or imported checks according to the input.](../images/dns-email.svg)](../images/dns-email.svg)

Read `evidence[].dns.status` with `dnssec`. A record can be present while
its authenticity remains `indeterminate`. The [DANE assessment](../architecture/dns-evidence.md#reading-smtp-dane-coverage)
checks publication on selected routes. A live certificate match needs
separate peer evidence. `rrset_sha256` identifies a record set. It cannot
tell you which algorithm signed it.

For an [original message](../reference/email-profiles.md#choose-the-input),
`evidence[].email.signature_algorithm` names a declared DKIM method.
`findings[].dkim.verdict` records the check and `findings[].dkim.policy`
records the algorithm assessment. For forwarded mail, compare `structure`
and `verification` under [`evidence[].email.arc`](../../src/qureddy/core/email_arc.py).
An intact sequence of ARC sets can still fail a signature check.
A verified seal alone cannot establish that a recipient trusts the sealer.

### Trace a certificate from image to endpoint

The [Nginx inventory](../how-to/sample-output.md#6-trace-certificates-in-container-images)
lists **ISRG Root X1** at 12 paths. The [Theia adapter](../../src/qureddy/scanners/artifact/adapter.py)
returns each location in the CBOM. That gives you a list of files to
inspect when a trust anchor changes.

[![QuReddy found 148 certificate records in the Mozilla CA directory, 1,776 in Nginx and 1,782 in the QuReddy image. The Nginx CBOM links ISRG Root X1 to 12 paths.](../images/artifact-inventories.svg)](../images/artifact-inventories.svg)

To verify a server certificate after a deployment, follow its fingerprint
from the build to the live connection.

1. **Locate the file.** Run `scan image` on the deployed image or `scan dir`
   on the build directory. Read `evidence.occurrences[].location` in the CBOM.
2. **Identify the certificate.** Run `scan cert` on the public certificate
   from that path and record its SHA-256 fingerprint.
3. **Verify the deployment.** Compare it with the leaf fingerprint from
   `scan tls` on the endpoint. If they differ, check for a mounted certificate
   or a load balancer that terminates TLS.

## 3. Read the ScanResult graph

JSON stores arrays. The IDs turn those arrays into a graph. Start at a
finding, follow **every** evidence reference, then check each observation's
asset. One finding can depend on several records. One observation can
explain several findings.

[![Inside ScanResult. Evidence IDs connect findings to observations. Each asset ID identifies the subject. The summary carries QuScore and any explanation for the grade.](../images/scan-result.svg)](../images/scan-result.svg)

| Identifier | What it answers | Common mistake |
| --- | --- | --- |
| `scan.scan_id` | Which execution produced this report? | Combining two runs because the target matches |
| `target` and `assets[].id` | What was requested and which entity is affected? | Treating an inbox provider as the message signer |
| `evidence[].id` | Which occurrence supports this conclusion? | Collapsing two chain positions into one fingerprint |
| `findings[].rule_id` | Which rule supplied the finding type and guidance? | Assuming one rule can fire only once per target |
| `findings[].finding_hash` | Which conclusion should I compare across projections? | Pairing the first Nuclei line with the first JSON finding |
| CycloneDX `bom-ref` | Which component does this relationship identify? | Treating it as a native evidence ID |

The [identity code](../../src/qureddy/core/ids.py) replaces temporary
identifiers and rewrites links. The [model](../architecture/data-model.md)
keeps observation, finding and assessment distinct. A scan can finish
while an optional probe has no answer. Read `coverage` where supplied
and `summary.quscore_reason` before interpreting an absent grade.

### Trace a score to its observations

The [saved delivery](../../tests/artifacts/reports/delivery.json) scored
**725 (B)** for `delivery`. Match each `summary.quscore.factors[].source`
in this report to `evidence[].id`. Six factors point to two observations.

| Evidence type | Recorded values | Contributions | Points |
| --- | --- | --- | ---: |
| `tls.negotiation` | `TLSv1.3`, `TLS_AES_256_GCM_SHA384`, `X25519MLKEM768` | Version 140, cipher 110, key exchange 125 | 375 |
| `email.dkim.signature` | `rsa-sha256`, RSA-2048, saved verdict `pass` | Signature 20, exact From match 20, full body coverage 10 | 50 |

Add the [300 base points](../../src/qureddy/core/quscore.py) to the two
subtotals to get **300 + 375 + 50 = 725**. The report marks the assessment
`limited`. It records `peer_validation` as `unknown` and awards no peer
points. The session used a hybrid key exchange, while the message relied
on a classical signature. The DKIM evidence still matters when assessing
future signature forgery.

[Follow the delivery through the exports](../explanation/architecture.md#which-fields-survive-each-export)
or [compare two PostgreSQL handshakes](../images/postgres-comparison.png).

## 4. Follow a BadSSL finding

In the recorded DefectDojo import, a TLS 1.0 probe accepted `DES-CBC3-SHA`.
Read the protocol and cipher together. The same cipher on a different
protocol version would be a different observation.

[![BadSSL TLS assessment scored 453 (D) with 22 findings](../images/badssl-rich.png)](../images/badssl-rich.png)

### One sweep, two kinds of evidence

[`collect_legacy_lane`](../../src/qureddy/scanners/tls/_collection.py)
creates one record per protocol sweep and a separate record per
accepted cipher. The [BadSSL sweep](../architecture/architecture.md#from-a-badssl-handshake-to-defectdojo)
records two 3DES suites for TLS 1.0. Each weak-cipher finding points back
to the protocol record for its runtime.

[![The TLS sweep supplies protocol evidence for a weak cipher finding and separate cipher evidence for the inventory. The finding carries the algorithm and cites the sweep. The registry supplies guidance and the CWE.](../diagrams/masterclasses/cipher-records.svg)](../diagrams/masterclasses/cipher-records.svg)

<details>
<summary>Two records explain one accepted cipher</summary>

```mermaid
flowchart TD
    accTitle: Two records explain one accepted cipher
    accDescr: The TLS sweep supplies protocol evidence for a weak cipher finding and separate cipher evidence for the inventory. The finding carries the algorithm and cites the sweep. The registry supplies guidance and the CWE.
    Sweep["TLS 1.0 sweep<br/>DES-CBC3-SHA accepted"]:::focus
    Sweep --> P["tls.legacy.protocol<br/>Version and accepted list"]
    Sweep --> C["tls.legacy.cipher<br/>Suite and algorithm"]
    P -->|Cited by evidence_ids| F["tls.transport.weak<br/>algorithm = DES-CBC3-SHA"]
    G["Rule registry<br/>CWE-327 and guidance"] --> F
    F --> Event["Nuclei event<br/>DefectDojo import"]:::out
    C --> B["CBOM component"]:::out
    F --> A["CBOM finding annotation"]:::out
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef out fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

The [weak-cipher finding](../../src/qureddy/scanners/tls/_legacy_findings.py)
names the suite in `algorithm` and cites the protocol record.
A [CSV row](../../src/qureddy/output/csv_prisma.py) can therefore show
`DES-CBC3-SHA` under `algorithm` while `cipher_suite` on its primary
evidence is empty. Check the matching `tls.legacy.cipher` observation
before concluding the collector dropped the suite.

To trace the `DES-CBC3-SHA` observations from OpenSSL 1.0.2u, run this
query beside the saved [`scan.json`](../samples/badssl/scan.json). It
resolves the evidence IDs and prints the runtime from each protocol record.

```bash
jq -r '
  INDEX(.evidence[]; .id) as $ev
  | .findings[]
  | select(.rule_id == "tls.transport.weak" and .algorithm == "DES-CBC3-SHA")
  | select(.runtime == "openssl-legacy/1.0.2u")
  | . as $f | .evidence_ids[] as $id
  | [$f.protocol_version, $f.algorithm, $f.severity,
     $ev[$id].evidence_type, $ev[$id].runtime] | @tsv
' scan.json
```

The saved BadSSL endpoint report returned three rows.

```text
TLSv1    DES-CBC3-SHA   critical   tls.legacy.protocol   openssl-legacy/1.0.2u
TLSv1.1  DES-CBC3-SHA   critical   tls.legacy.protocol   openssl-legacy/1.0.2u
TLSv1.2  DES-CBC3-SHA   high       tls.legacy.protocol   openssl-legacy/1.0.2u
```

The cipher stayed the same. The [severity rule](../../src/qureddy/scanners/tls/_legacy_findings.py)
marks that cipher critical on a deprecated protocol and high on TLS 1.2.
The final column identifies the scanner’s local OpenSSL helper. It
does not identify the server’s TLS library.

### From Nuclei to DefectDojo

[![The scanner contributes evidence. Core merges registry guidance. JSON and Nuclei read that result. A separate import sends Nuclei to DefectDojo.](../diagrams/masterclasses/defectdojo-import.svg)](../diagrams/masterclasses/defectdojo-import.svg)

<details>
<summary>How a TLS finding reaches DefectDojo</summary>

```mermaid
sequenceDiagram
    accTitle: How a TLS finding reaches DefectDojo
    accDescr: The scanner contributes evidence. Core merges registry guidance. JSON and Nuclei read that result. A separate import sends Nuclei to DefectDojo.
    participant T as TLS scanner
    participant C as Core
    participant G as Registry
    participant R as Reports
    participant D as DefectDojo
    T->>C: Observed suite and finding
    C->>G: tls.transport.weak
    G-->>C: Guidance and references
    C->>R: ScanResult with linked finding
    R->>R: Write JSON and Nuclei
    R-->>D: Operator imports Nuclei JSONL
```

</details>

Import [`scan.nuclei.jsonl`](../samples/badssl/scan.nuclei.jsonl) as a
**Nuclei Scan** with minimum severity **Info**. The **QuReddy PQC TLS Scan**
engagement shows **22 findings** in the BadSSL test. Use **Column visibility**
to show **Severity**, **Name**, **CWE** and **Status** together.

[![The QuReddy engagement shows a Nuclei Scan test with all 22 BadSSL findings, from the critical 3DES finding to the certificate observations.](../images/badssl-defectdojo-engagement.png)](../images/badssl-defectdojo-engagement.png)

The first row pairs QuReddy’s `tls.transport.weak` rule with **CWE-327**.
Open the finding to see which endpoint accepted `DES-CBC3-SHA` and
how to disable 3DES.

[![DefectDojo finding for DES-CBC3-SHA under TLS 1.0 on badssl.com](../images/badssl-defectdojo-finding.png)](../images/badssl-defectdojo-finding.png)

### Where the six references came from

The scanner supplied SWEET32 and NIST SP 800-131A. The
[rule registry](../../src/qureddy/data/registry.json) supplied five links,
including the same NIST publication. [`guidance_fields`](../../src/qureddy/core/rules.py)
keeps the first occurrence of each URL. Two plus five, less one duplicate,
leaves six references on the finding before any exporter runs.

[![QuReddy combines the scanner and registry references into six links on the Nuclei event for DefectDojo.](../images/badssl-registry.svg)](../images/badssl-registry.svg)

| Native finding | Nuclei event | What to look for in DefectDojo |
| --- | --- | --- |
| `description` | `info.description` | Accepted protocol and suite in Description |
| `remediation` | `info.remediation` | The action in Mitigation |
| `references` | `info.reference` | All six links in References |
| `finding_hash` | `matcher-name` | Use this value to pair the files before import |

[![Six saved references in DefectDojo, including two BreachSAFE links](../images/badssl-defectdojo-references.png)](../images/badssl-defectdojo-references.png)

### What the inventory adds

The [CycloneDX inventory](../samples/badssl/scan.cdx.json) links the
12 weak-cipher findings to **CWE-327** and the four legacy protocol
findings to **CWE-757**. The two OpenSSL runtimes each recorded two
3DES suites under three protocol versions. Both suites map to the
same `3DES-EDE-CBC` component.

[![The BreachSAFE CBOM Visualizer shows 12 paths to CWE-327 and four to CWE-757](../images/badssl-kryptonite-cwe.png)](../images/badssl-kryptonite-cwe.png)

[Explore the full graph](../images/badssl-kryptonite-graph.png) or
[compare the two PostgreSQL configurations](../images/postgres-comparison.png).
QuReddy writes the files. Importing them into DefectDojo or
[CRYPT and KRYPTONITE](../how-to/sample-output.md#4-save-a-cbom-in-crypt)
is a separate step.

## 5. Compare the same finding

This separate exercise uses the public ISRG Root X1 certificate inside
the latest image. You can compare the JSON and Nuclei exports from one
capture without contacting a TLS server or importing a report. Docker
pulls the image first. The scanner runs without network access. Use a shell with Docker and `jq` in a writable directory.

```bash
lab=$(mktemp -d "$PWD/qureddy-class.XXXXXXXX")
docker run --rm --pull=always --network none \
  -v "$lab:/out" docker.io/breachsafe/qureddy:latest \
  scan cert /etc/ssl/certs/ISRG_Root_X1.pem \
  --format nuclei --format sarif --format ocsf --format html --format pdf \
  --output-dir /out/root
cd "$lab/root"
```

Start at the native report. Join by evidence ID, because exporters can
list findings in different orders.

```bash
jq -r '
  INDEX(.evidence[]; .id) as $ev
  | .findings[] as $f
  | $f.evidence_ids[] as $id
  | [$f.rule_id, $ev[$id].certificate.subject, ($f.references | length)]
  | @tsv' scan.json
```

In our capture both rows pointed to ISRG Root X1. The issuer-signature
finding carried seven references and the root-role finding carried six.
Nuclei put the root role first. A row-by-row comparison would have
reported a discrepancy even though every link survived.

The command below compares the hash, supporting evidence, description,
remediation and references. It preserves duplicate counts and requires
at least one finding. Exit code zero means the five fields matched.

```bash
jq -e --slurpfile events scan.nuclei.jsonl '
  def row: [.finding_hash, .evidence_ids, .description, .remediation, .references];
  ([.findings[] | row] | sort) as $expected
  | [$events[] | [.["matcher-name"], .meta["qureddy:evidence_ids"],
                   .info.description, .info.remediation, .info.reference]]
  | ($expected | length) > 0 and (sort == $expected)
' scan.json
```

**Our result was `true`.** This comparison ends at the Nuclei file.
If the file has all the links and DefectDojo shows fewer, check the import
history and parser. If native JSON already lacks a reference, start
with the finding's rule ID and the [registry lookup](../reference/crypto-registry.md).

## 6. Follow the certificate into CycloneDX

The same scan produced **one asset, one certificate observation, two
findings and three cryptographic components**. The scanner recorded one
certificate. The CBOM represented its public key algorithm and issuer
signature algorithm separately. Each count answers a different question.

[![ISRG Root X1 supports issuer signature and root role findings. Its CBOM certificate references a subject key algorithm and a signature algorithm.](../diagrams/masterclasses/certificate-relationships.svg)](../diagrams/masterclasses/certificate-relationships.svg)

<details>
<summary>One observation can supply multiple findings and components</summary>

```mermaid
flowchart TD
    accTitle: One observation can supply multiple findings and components
    accDescr: ISRG Root X1 supports issuer signature and root role findings. Its CBOM certificate references a subject key algorithm and a signature algorithm.
    E["One observation<br/>ISRG Root X1"]:::focus
    E --> F["Two findings"]
    F --> Role["Root role"]
    F --> Sig["Issuer signature"]
    E --> C["CBOM certificate"]:::focus
    C -->|subjectPublicKeyRef| K["RSA-4096"]:::result
    C -->|signatureAlgorithmRef| A["sha256WithRSAEncryption"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

Resolve the two references to find the algorithm names.

```bash
jq -r 'INDEX(.components[]; ."bom-ref") as $byRef
  | .components[] | select(.cryptoProperties.assetType == "certificate")
  | .cryptoProperties.certificateProperties
  | [$byRef[.subjectPublicKeyRef].name, $byRef[.signatureAlgorithmRef].name]
  | @tsv' scan.cdx.json
```

The recorded pair was `RSA-4096` and `sha256WithRSAEncryption`. The
[certificate policy](../../src/qureddy/core/certificate_score.py) assessed
certificate signing and awarded **690 (C)**. The score includes the 300-point base,
110 for the subject key, 80 for the issuer signature, 100 for usage and
100 for validity. A TLS endpoint using this
certificate would need a separate handshake assessment.

Read the [occurrence grammar](../reference/cbom-occurrence-provenance.md)
before matching CBOM records to native evidence. An occurrence can carry
a positional label such as `evidence/0000`. A native finding carries
the full evidence ID.

## 7. Find the first missing field

The exercise wrote 14 artifacts plus `manifest.json`. The [bundle writer](../../src/qureddy/cli/_bundle.py)
publishes the manifest last. Its checksums describe the files on disk.
They cannot establish whether a collector measured everything you expected.

| If a reviewer asks… | Start here | Then follow |
| --- | --- | --- |
| Did the scanner collect the observation? | `scan.json` → `dependencies`, `coverage`, `evidence` | The source, observation type and failure category |
| Why is there no finding event? | `findings` and `evidence_ids` | [Nuclei](../../src/qureddy/output/nuclei_jsonl.py), SARIF or OCSF. A DNS answer can exist without generating a finding. |
| Why is a spreadsheet row missing a certificate? | `scan.csv` is organized by finding | `evidence.csv` and `certificate.pem` preserve public certificate occurrences where available. |
| Why does the terminal omit a field? | `scan.rich.txt` or `scan.md` | Inspect `scan.json` for the complete native record. Native `scan.jsonl` also has a final summary. |
| Why does a PDF omit a component? | `scan.cdx.json` → `components` and `annotations` | Compare `cbom.md` with `report.html` or `report.pdf`. The document converter consumes CBOM bytes. |

For another worked example, the [mail delivery artifacts](../../tests/artifacts/reports/)
let you trace a message through existing files. Use the
[report format table](../reference/cli.md#10-output-formats) to distinguish
requested exports from standard bundle contents.

## 8. Extend the product

Suppose an engineer wants to show the same new certificate detail in
TLS, offline certificate scans and SMTP reports. Start with the public
observation and follow it to the consumers.

1. **Capture.** Identify the parser that has the original bytes. Keep an
   unavailable value distinct from a measured zero.
2. **Model.** Check [`Evidence.certificate`](../../src/qureddy/core/models.py)
   and its [`CertificateDetails` type](../../src/qureddy/core/certificate.py). A fact needed
   after a JSON reload belongs in the shared record.
3. **Assess.** Attach conclusions to the relevant asset and supporting
   records. Keep shared references in the registry. Apply a grade only
   where the [scoring policy](../../src/qureddy/core/score_policy.py) defines one.
4. **Export.** Choose formats whose contracts carry that detail.
   A new display label belongs in a renderer. A new classification
   belongs upstream where every renderer can use it.
5. **Review.** Compare the direct report with a [strict replay](../../scripts/check-report-parity.sh)
   of the same capture. Check the subject and links as well as the values.
   A matching component count can hide a key linked to the wrong certificate.

Continue with the [application deep dive](../architecture/application-deep-dive.md)
for function names and the [scanner contract](../reference/scan-contract.md)
for collector interfaces.
