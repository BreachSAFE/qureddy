# Read QuReddy sample output

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

These examples follow a [BadSSL assessment](../../README.md#62-defectdojo-and-archerysec)
and show which fields each tool reads. [Create your own import files](#3-create-files-for-import)
with the separate, self-contained Docker example.

## Contents

1. [Read QuScore and findings](#1-read-quscore-and-findings)
2. [Compare JSONL formats](#2-compare-jsonl-formats)
   - [Trace a finding across formats](#trace-a-finding-across-formats)
3. [Create files for import](#3-create-files-for-import)
4. [Save a CBOM in CRYPT](#4-save-a-cbom-in-crypt)
5. [Compare certificate and TLS results](#5-compare-certificate-and-tls-results)
   - [A measured TLS grade](#a-measured-tls-grade)
   - [Compare saved reports](#compare-saved-reports)
   - [PostgreSQL over STARTTLS](#postgresql-over-starttls)
6. [Trace certificates in container images](#6-trace-certificates-in-container-images)
   - [Collect three inventories](#collect-three-inventories)
   - [Count components and certificate subjects](#count-components-and-certificate-subjects)
   - [Trace ISRG Root X1 to its files](#trace-isrg-root-x1-to-its-files)

## 1. Read QuScore and findings

The [Rich terminal report](../images/badssl-rich.png) gives this TLS endpoint
a [QuScore](../quscore.md) of 453 (D). In `--format json`, the same values
appear under `summary`.

```json
{
  "finding_count": 14,
  "highest_severity": "critical",
  "quscore": {
    "score": 453,
    "rating": "D"
  }
}
```

For a ticket or review, `--format markdown` includes the following lines
in its summary.

```markdown
- target: tls://badssl.com:443
- finding_count: 14
- highest_severity: critical
- readiness: classically_weak
- transport_mode: direct
```

The [finding and evidence map](../architecture/architecture.md#from-a-badssl-handshake-to-defectdojo)
shows why the TLS 1.0 finding cites the protocol sweep and where the
inventory gets its separate 3DES observation.

## 2. Compare JSONL formats

`--format jsonl` produced 15 lines. The first 14 describe findings. The
last line summarizes the run and includes these fields.

```json
{"type":"scan_summary","scanner":"tls","finding_count":14,"highest_severity":"critical"}
```

`--format nuclei` produced 14 lines, one per finding. This excerpt from the
first event shows where the [DefectDojo Nuclei parser](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
gets its title, severity and CWE mapping.

```json
{
  "info": {
    "name": "TLSv1 offered",
    "severity": "medium",
    "classification": {"cwe-id": ["CWE-757"]}
  }
}
```

Compare two saved DefectDojo views.

- **One BadSSL test.** A separate [Nuclei Scan test](../images/badssl-defectdojo-engagement.png)
  lists 13 findings. Open the [critical 3DES finding](../images/badssl-defectdojo-finding.png)
  to see the endpoint, TLS version, accepted cipher and mitigation.
- **Multiple endpoints.** The [combined import](../images/badssl-defectdojo.png)
  shows 180 findings across 16 endpoints. Use the individual test to
  compare its findings with the Nuclei file for that run.

For an offline comparison, try the [email security masterclass](scan/masterclass/email-security.md).
The saved delivery produces two findings in Nuclei JSONL. Native JSONL adds
a third line with the scan summary and email evidence.

### Trace a finding across formats

Run the [complete Docker example](../../README.md#71-generate-a-complete-evidence-package) in
a writable directory. It generates 11 views of one saved email delivery.
Two extra files summarize the CBOM and list the artifact checksums.

Start in the directory that contains `reports`. Compare the same two
finding hashes with `jq`.

```bash
(
  cd reports/delivery || exit 1
  jq -r '.findings[].finding_hash' scan.json
  jq -r '."matcher-name"' scan.nuclei.jsonl
  jq -r '.runs[].results[].fingerprints.finding_hash' scan.sarif
)
```

The recorded delivery produced one DKIM finding and one SMTP finding.
Each command prints the same pair of hashes. Match by identifier even if
another tool sorts the rows differently.

[![The JSON finding hash matches the Nuclei matcher name and the SARIF finding hash fingerprint. The JSON finding ID matches the OCSF finding UID.](../diagrams/guides/finding-identifiers.svg)](../diagrams/guides/finding-identifiers.svg)

<details>
<summary>Match a delivery finding across exports</summary>

```mermaid
flowchart TD
    accTitle: Match a delivery finding across exports
    accDescr: The JSON finding hash matches the Nuclei matcher name and the SARIF finding hash fingerprint. The JSON finding ID matches the OCSF finding UID.
    Finding["One finding in scan.json"]:::focus
    Finding --> Hash["finding_hash"]
    Finding --> Id["id"]
    Hash --> Nuclei["Nuclei matcher-name"]:::result
    Hash --> Sarif["SARIF finding_hash fingerprint"]:::result
    Id --> OCSF["OCSF finding_info.uid"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

| View | How to check this delivery |
| --- | --- |
| JSON | Read `findings[].id`, `finding_hash` and `evidence_ids`. Follow the evidence IDs to the observations. |
| JSONL | The first two events carry `finding_hash`. The third is `scan_summary`. |
| CSV | Match the two `finding_hash` cells. Each finding occupies one row, even if its quoted description spans lines. |
| SARIF | Match `runs[].results[].fingerprints.finding_hash`. Use `ruleId` to group results by check. |
| Nuclei | Match `matcher-name`. Import only `scan.nuclei.jsonl` as a Nuclei Scan. |
| OCSF | Match `finding_info.uid` to the JSON finding’s `id`. |
| CycloneDX | The six components describe assets. The two finding annotations use `annotation/finding/` followed by each hash as the `bom-ref`. |
| Rich, Markdown, HTML and PDF | Check the scan ID, delivery grade and the DKIM and SMTP observations. This delivery scored **725 (B)**. |

One scan can produce many assets and few findings. Use the manifest to
verify file contents and the identifiers above to verify the relationship
between results.

## 3. Create files for import

The BadSSL results above are recorded examples. To create a pair of
matching import files, run a local Caddy server and QuReddy on the same
loopback network. Docker pulls both images and publishes no ports. Start
in a fresh directory writable by the container user. The server stops
when the command finishes.

```bash
(
  set -e
  mkdir -p reports
  server=$(docker run --pull=always -d --rm --network none \
    docker.io/library/caddy:latest caddy file-server --domain localhost)
  trap 'docker stop "$server" >/dev/null' EXIT
  docker run --rm --pull=always --network "container:$server" \
    -v "$PWD/reports:/reports" docker.io/breachsafe/qureddy:latest \
    scan tls localhost:443 --format nuclei --format cbom -o /reports/caddy
)
```

1. **Findings** — In DefectDojo, select **Import Scan** and **Nuclei Scan**.
   Choose the **Info** threshold and upload `reports/caddy/scan.nuclei.jsonl`.
2. **Inventory** — Open `reports/caddy/scan.cdx.json` in a CycloneDX viewer
   that supports cryptographic assets. The
   [BreachSAFE CBOM Visualizer](../../README.md#11-compare-cryptographic-exposure)
   displays the key exchange, certificate and QuScore for a measured TLS endpoint.

For a [full evidence bundle](../../README.md#71-generate-a-complete-evidence-package), replace
`--format cbom -o /reports/caddy` with `--output-dir /reports/bundle`.
Keep `--format nuclei` to include the DefectDojo export in the same run.

[![One ScanResult supplies the terminal report, finding exports and CycloneDX inventory. HTML and PDF use that inventory.](../images/qureddy-report-flow.svg)](../images/qureddy-report-flow.svg)

## 4. Save a CBOM in CRYPT

The BreachSAFE CRYSP console stores QuReddy reports in CRYPT.

1. Choose `scan.cdx.json` from the bundle or the complete `--format cbom`
   output. Check that the inventory is suitable for everyone with access
   to the destination.
2. With permission to save reports, submit the original JSON document to
   the deployment's CBOM store. The CRYSP API accepts
   `POST /api/v1/cbom/{projectIdentifier}` with `Content-Type: application/json`.
   URL-encode the project identifier as a single path segment. For the
   recorded example the identifier was `tls://badssl.com:443`.
3. Keep the returned record ID. Open **Reporting** in the full console,
   choose **All scans** and select the saved record. The save date may be
   later than the observation date.
4. Choose **CBOM** on the saved report. Compare the downloaded JSON with
   the original after parsing. The store can change whitespace. Preserve
   the original bytes for signature and file hash checks.

The [saved BadSSL report](../images/badssl-crypt.png) retained QuScore 453
(D), 14 findings and both CWE identifiers. It has 23 top-level components.
The asset table expands these into 29 entries. The downloaded document
matched the input after parsing.

In **KRYPTONITE**, select **Explore → All relationships**. The BadSSL
graph contains 40 nodes and 157 links. Its nodes include the assessment,
finding annotations and CWEs as well as cryptographic components. Select
**CWE paths** to [trace the seven findings with citations](../../README.md#64-cwe-mappings-and-remediation).

![KRYPTONITE graph of badssl.com showing certificates, algorithms, protocols and two CWEs connected by the saved evidence](../images/badssl-kryptonite-graph.png)

For a worked email example, [compare nine exports of one delivery](../../tests/artifacts/README.md#2-compare-the-reports).
Match the two CSV finding hashes to the CBOM annotation references. Then
[follow the six-component CBOM into CRYPT and KRYPTONITE](scan/masterclass/email-security.md#8-follow-the-cbom-into-crypt-and-kryptonite).

Your CRYSP deployment and permissions determine whether you can explore
the graph or send findings directly to DefectDojo.

## 5. Compare certificate and TLS results

The [BadSSL visualization](../../README.md#63-cyclonedx-cbom-visualization) shows
how a database can connect evidence from one CycloneDX CBOM. The comparison
below uses two reports.

![Comparison of BreachSAFE certificate evidence and the BadSSL assessment with CWE citations](../images/crypt-comparison.png)

The left panel shows two public certificates read from disk. The
`offline:443` label identifies the file scan. The right panel shows
the recorded BadSSL TLS result.

| Certificate for `pqc.breachsafe.io` | Public key | Issuer signature |
| --- | --- | --- |
| Digital signature | ML-DSA-87 | ML-DSA-87 |
| Key encapsulation | ML-KEM-1024 | ML-DSA-87 |

![QuReddy certificate tables showing each public key and the shared signature algorithm](../images/pqc-certificate.png)

The certificate report recorded NIST category 5 and four informational findings.
Each certificate contributed a leaf role and an ML-DSA-87 issuer signature.

In JSON, compare `evidence[].certificate.public_key_algorithm` with
`evidence[].certificate.signature_algorithm` to distinguish the subject's
key from the issuer's signature. [Try the bundled ML-DSA-87 example](../../README.md#36-post-quantum-certificates).

### A measured TLS grade

![Local TLS result of 850 A+ and the BadSSL result of 453 D](../images/tls-comparison.png)

The recorded loopback test earned **850 (A+)**. The local server used
a short-lived `localhost` certificate.
The saved evidence includes TLS 1.3, ML-KEM-1024 and
an ML-DSA-87 certificate. The best observed category and floor were both
5. The dash for **NIST negotiated** means the primary handshake category
was unrecorded. The [scoring rules](../quscore.md) explain the grade.

![QuReddy loopback TLS assessment with QuScore 850 A+, NIST best offered 5 and floor 5](../images/quscore-850.png)

### Compare saved reports

![Saved example.com assessment at 715 B with hybrid key exchange](../images/example-quscore.png)

The primary connection negotiated hybrid `X25519MLKEM768`. The same endpoint
also accepted classical `X25519`. The saved report includes these
[CycloneDX properties](../reference/cbom.md) for the 715 (B) assessment.

| Property | Value |
| --- | --- |
| `qureddy:scan.axis.key_exchange` | `hybrid` |
| `qureddy:scan.axis.authentication` | `classical` |
| `qureddy:scan.nist.negotiated` | `3` |
| `qureddy:scan.nist.floor` | `0` |
| `qureddy:scan.hndl_exposure` | `protected_defeasible` |
| `qureddy:scan.hygiene_status` | `action_needed` |

The negotiated category applies to ML-KEM-768. The floor of zero reflects
the classical alternative. The protocol findings identify TLS 1.0 and 1.1.
For repeat assessments, compare `qureddy:scan.coverage` and
`metadata.tools.components` alongside the score.

### PostgreSQL over STARTTLS

The [development database in the README](../../README.md#11-compare-cryptographic-exposure)
scored **799 (A)**. The CBOM records `postgres` in
`qureddy:target.starttls_mode`. The following report comes from a
different database on port 55432.

![Saved PostgreSQL STARTTLS report showing 850 A+](../images/postgres-starttls.png)

The PostgreSQL lab used `--starttls postgres`. The original scan recorded
**850 (A+)**. A later scoring revision gave the same saved evidence
**730 (B)**. These two recorded results illustrate why audits should retain
the scanner version with the evidence.

| Score component | What the archive contains | Points on replay |
| --- | --- | ---: |
| Base score | A measured TLS connection | 300 |
| Key exchange | ML-KEM-1024 | 180 |
| Protocol | TLS 1.3 | 140 |
| Cipher | AES-256-GCM | 110 |
| Certificate | ML-DSA-87 handshake signature, leaf certificate unavailable | 0 |
| Legacy coverage | Three checks timed out | 0 |

The replay required a leaf certificate to award 90 certificate points
and completed checks for the 30-point clean legacy bonus.
The graph shows the score saved by the original scanner.

## 6. Trace certificates in container images

The Nginx image contains **1,776 certificate records**. To find where a
particular certificate ships, follow its `evidence.occurrences[]` entries
in the [CycloneDX CBOM](../../src/qureddy/cli/artifact.py). For example,
**ISRG Root X1** appears in the system trust bundle and in individual files.

[![QuReddy found 148 certificate records in the Mozilla CA directory, 1,776 in Nginx and 1,782 in the QuReddy image. The Nginx CBOM links ISRG Root X1 to 12 paths.](../images/artifact-inventories.svg)](../images/artifact-inventories.svg)

### Collect three inventories

You need Docker, the QuReddy CLI, `cbomkit-theia` and `jq`. The first scan
reads the Mozilla CA directory inside the QuReddy container. The next two
use the local CLI to inspect both images through Docker. You can also
[run the image scans in Docker](docker.md#scan-a-container-image).

```bash
out=$(mktemp -d)
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan dir /usr/share/ca-certificates/mozilla > "$out/mozilla.cdx.json"

docker pull nginx:latest
qureddy scan image nginx:latest --timeout 300 --output "$out/nginx.cdx.json"
qureddy scan image breachsafe/qureddy:latest --timeout 300 --output "$out/qureddy.cdx.json"
```

### Count components and certificate subjects

Count certificate records separately from the algorithms, related
cryptographic material and configuration files in `components[]`.

```bash
jq -r '
  (.components // []) as $all
  | [$all[] | select(.cryptoProperties.assetType == "certificate")] as $certs
  | [input_filename, ($all | length),
     ([$all[] | select(.type == "file")] | length),
     ($certs | length),
     ([$certs[].cryptoProperties.certificateProperties.subjectName
       | select(. != null)] | unique | length)]
  | @tsv
' "$out"/*.cdx.json
```

These CycloneDX 1.6 inventories came from ARM64 images with local IDs
`1884b57f82e9` for Nginx and `e0fb5cc2c286` for QuReddy.
[Record the image digest](docker.md#7-record-the-image-digest) to compare
builds as the `latest` tags change.

| Input | Components | Files | Certificate records | Distinct subjects |
| --- | ---: | ---: | ---: | ---: |
| QuReddy image, Mozilla CA directory | 888 | 0 | 148 | 138 |
| `nginx:latest` | 10,663 | 3 | 1,776 | 138 |
| `breachsafe/qureddy:latest` | 10,713 | 5 | 1,782 | 141 |

The Nginx inventory includes three `openssl.cnf` files. The last column
counts distinct `subjectName` values. Seven certificate records in the CA
directory and 84 in each image lack a subject name, so they contribute
only to the component and certificate totals.

### Trace ISRG Root X1 to its files

Filter the Nginx inventory by certificate name and list each path once.

```bash
jq -r '
  .components[] | select(.cryptoProperties.assetType == "certificate"
                          and .name == "ISRG Root X1")
  | .evidence.occurrences[]?.location
' "$out/nginx.cdx.json" | sort -u
```

The command lists **12 paths**, including `/etc/ssl/certs/ISRG_Root_X1.pem`
and `/etc/ssl/certs/ca-certificates.crt`. Several paths can point to the
same certificate, and different certificates can share a subject name.
Compare fingerprints of the DER certificates to count distinct certificates.
To check which chain a running server presents, inspect a [TLS capture](scan-tls.md).
