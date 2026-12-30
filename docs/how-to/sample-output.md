# Read QuReddy sample output

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

The [current BadSSL PDF](../samples/tls/badssl.com.pdf) shows **398 (F)**
and 22 findings. [Check the scoring calculation](../quscore.md#badssl-398-f)
and [open the matching CBOM](../samples/tls/badssl.com.cdx.json).

This guide traces an earlier **22-finding** BadSSL import from the
[archived PDF](../samples/badssl/report.pdf) to DefectDojo and CycloneDX.
Its TLS comparisons use the earlier endpoint method, which included a
legacy coverage bonus. [Download the import files](../samples/badssl/) or
[create your own with Docker](#3-create-files-for-import).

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

The [current export](../samples/tls/badssl.com.nuclei.jsonl) and the
[DefectDojo import](../samples/badssl/scan.nuclei.jsonl) contain the same
22 finding hashes. The grade changed because the scoring method changed.
From the repository root, compare the identifiers in both files.

```bash
jq -n --slurpfile imported docs/samples/badssl/scan.nuclei.jsonl \
  --slurpfile current docs/samples/tls/badssl.com.nuclei.jsonl \
  'def hashes: map(."matcher-name") | sort;
   {findings: ($current | length), match: (($imported | hashes) == ($current | hashes))}'
```

The [Rich terminal report](../images/badssl-rich.png) gives this TLS endpoint
a [QuScore](../quscore.md) of 453 (D). In `--format json`, the same values
appear under `summary`.

```json
{
  "finding_count": 22,
  "highest_severity": "critical",
  "quscore": {
    "score": 453,
    "rating": "D"
  }
}
```

In the [saved JSON](../samples/badssl/scan.json), `summary.quscore.factors`
shows where the points came from. TLS 1.2 earned 70 points, the
offered AES-256-GCM suite earned 88 and the RSA-2048 issuer signature
earned 20. TLS 1.0 and 1.1 cost 25 points together. Accepting 3DES
cost 15 points and reduced the legacy bonus from 30 to 15.
[Compare the breakdown with example.com](#compare-saved-reports).

For a ticket or review, `--format markdown` includes the following lines
in its summary.

```markdown
- target: tls://badssl.com:443
- finding_count: 22
- highest_severity: critical
- readiness: classically_weak
- transport_mode: direct
```

The [finding and evidence map](../architecture/architecture.md#from-a-badssl-handshake-to-defectdojo)
shows why the TLS 1.0 finding cites the protocol sweep and where the
inventory gets its separate 3DES observation.

## 2. Compare JSONL formats

The native `scan.jsonl` contains **26 records**. QuReddy wrote 22 findings,
three TLS 1.3 cipher suite probe records and a final summary.

```json
{"type":"scan_summary","scanner":"tls","finding_count":22,"highest_severity":"critical"}
```

The [Nuclei export](../samples/badssl/scan.nuclei.jsonl) contains **22 events**,
one per finding. The TLS 1.0 event below shows where the
[DefectDojo Nuclei parser](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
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

Choose **Nuclei Scan**, set the minimum severity to **Info** and upload
`scan.nuclei.jsonl`. The [BadSSL test](../images/badssl-defectdojo-engagement.png)
shows all 22 findings. Open the [critical 3DES finding](../images/badssl-defectdojo-finding.png)
to review the endpoint, TLS version, accepted cipher and mitigation.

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
   [BreachSAFE CBOM Visualizer](#compare-saved-reports)
   displays the key exchange, certificate and QuScore for a measured TLS endpoint.

For a [full evidence bundle](../../README.md#71-generate-a-complete-evidence-package), replace
`--format cbom -o /reports/caddy` with `--output-dir /reports/bundle`.
Keep `--format nuclei` to include the DefectDojo export in the same run.

[![Seven native scans produce a ScanResult. TLS, SSH, confirmed IKEv1, certificate, DNS and email results can include QuScore. HTML and PDF read the CycloneDX inventory. Theia returns directory and image inventories directly.](../images/qureddy-report-flow.svg)](../images/qureddy-report-flow.svg)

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

The [BadSSL CBOM](../samples/badssl/scan.cdx.json) retained **QuScore 453 (D)**,
**22 findings** and **23 components**. The downloaded document matched
the original after parsing.

In the BreachSAFE CBOM Visualizer, select **Explore → All relationships**.
The 48 nodes represent one assessment, 23 components, 22 finding annotations
and two CWE identifiers. Follow the 182 links or select **CWE paths** to
[trace the 16 findings with citations](../../README.md#65-cwe-mappings-and-remediation).

[![The BadSSL graph links the certificate chain, algorithms, TLS versions and two CWEs.](../images/badssl-kryptonite-graph.png)](../images/badssl-kryptonite-graph.png)

For a worked email example, [compare nine exports of one delivery](../../tests/artifacts/README.md#2-compare-the-reports).
Match the two CSV finding hashes to the CBOM annotation references. Then
[follow the six-component CBOM into CRYPT and KRYPTONITE](scan/masterclass/email-security.md#8-follow-the-cbom-into-crypt-and-kryptonite).

Your CRYSP deployment and permissions determine whether you can explore
the graph or send findings directly to DefectDojo.

## 5. Compare certificate and TLS results

The BreachSAFE CBOM Visualizer compares the two public certificates in
`/public` with the [BadSSL TLS assessment](../samples/badssl/scan.cdx.json).
The directory groups the certificates into one inventory. BadSSL earned
**453 (D)** for the TLS service.

![Certificate inventory and the BadSSL TLS assessment with two CWE categories](../images/crypt-comparison.png)

| Certificate for `pqc.breachsafe.io` | Public key | Issuer signature |
| --- | --- | --- |
| Digital signature | ML-DSA-87 | ML-DSA-87 |
| Key encapsulation | ML-KEM-1024 | ML-DSA-87 |

![QuReddy certificate tables showing each public key and the shared signature algorithm](../images/pqc-certificate.png)

We scanned each file separately. Each earned **850 (A+)** and produced
two informational findings. A certificate grade covers the file. A TLS
grade also accounts for the key exchange and cipher suites that clients
can negotiate.

In JSON, compare `evidence[].certificate.public_key_algorithm` with
`evidence[].certificate.signature_algorithm` to distinguish the subject's
key from the issuer's signature. [Try the bundled ML-DSA-87 example](../../README.md#36-post-quantum-certificates).

### A measured TLS grade

![Local TLS result of 850 A+ and the BadSSL result of 453 D](../images/tls-comparison.png)

The [direct TLS lab](../samples/tls/pqc.cdx.json) earned
**850 (A+)** under the archived endpoint method.
ML-KEM-1024 contributed 180 points, TLS 1.3 added 140, AES-256-GCM added
110 and the ML-DSA-87 leaf signature added 90. The completed legacy checks
earned 30, bringing the 300-point base to 850.

The dedicated ML-KEM-1024 probe negotiated a category 5 exchange.
The server declined the primary hybrid probe, so **NIST negotiated** shows
a dash. The highest observed category and the floor are both 5.

![QuReddy loopback TLS assessment with QuScore 850 A+, NIST best offered 5 and floor 5](../images/quscore-850.png)

### Compare saved reports

These archived reports graded the endpoint as a whole and included a legacy
coverage bonus. Compare their scores within this set.

<table>
  <tbody>
    <tr>
      <th width="50%" align="center">🟢 Local PQC lab · 850 (A+)</th>
      <th width="50%" align="center">🟢 PostgreSQL STARTTLS · 795 (A)</th>
    </tr>
    <tr>
      <td><a href="../images/lab-quscore.png"><img src="../images/lab-quscore.png" alt="Local lab, 850 A+, ML-KEM-1024 and ML-DSA-87"></a></td>
      <td><a href="../images/postgres-quscore.png"><img src="../images/postgres-quscore.png" alt="PostgreSQL, 795 A, X25519MLKEM768 and ML-DSA-87"></a></td>
    </tr>
    <tr>
      <th align="center">🟠 example.com · 685 (C)</th>
      <th align="center">🔴 badssl.com · 453 (D)</th>
    </tr>
    <tr>
      <td><a href="../images/example-quscore.png"><img src="../images/example-quscore.png" alt="example.com, 685 C, X25519MLKEM768 and ECDSA"></a></td>
      <td><a href="../images/badssl-quscore.png"><img src="../images/badssl-quscore.png" alt="BadSSL, 453 D, RSA-2048 and 16 findings with CWE citations"></a></td>
    </tr>
  </tbody>
</table>

*The proprietary BreachSAFE CBOM Visualizer maps each CycloneDX inventory
to the endpoint, algorithms, certificates and findings.*

Three differences explain PostgreSQL’s **110-point advantage** over example.com.

- **55 points for the leaf signature.** ML-DSA-87 earned 90 points and ECDSA-256 earned 35.
- **40 points in penalties.** The website accepted TLS 1.0, TLS 1.1 and 3DES.
- **15 points in bonus credit.** PostgreSQL rejected older TLS versions and earned 30 points with no weak cipher families. The website earned 15 with one.

Inspect the CycloneDX evidence for the [PQC lab](../samples/tls/pqc.cdx.json),
[PostgreSQL](../samples/tls/postgres-after.cdx.json),
[example.com](../samples/tls/example.com.cdx.json) and
[BadSSL](../samples/badssl/scan.cdx.json).

On example.com, the primary connection negotiated hybrid `X25519MLKEM768`. The same endpoint
also accepted classical `X25519`. The saved report includes these
[CycloneDX properties](../reference/cbom.md) for the [685 (C) assessment](../samples/tls/example.com.cdx.json).

| Property | Value |
| --- | --- |
| `qureddy:scan.axis.key_exchange` | `hybrid` |
| `qureddy:scan.axis.authentication` | `classical` |
| `qureddy:scan.nist.negotiated` | `3` |
| `qureddy:scan.nist.floor` | `0` |
| `qureddy:scan.hndl_exposure` | `protected_defeasible` |
| `qureddy:scan.hygiene_status` | `weak` |

The saved example.com report earned **232 more points than BadSSL**.
The two services incurred the same deductions for TLS 1.0, TLS 1.1 and
3DES. The difference came from the four measurements below.

| QuScore contribution | [BadSSL](../samples/badssl/scan.cdx.json) | [example.com](../samples/tls/example.com.cdx.json) |
| --- | ---: | ---: |
| Base | 300 | 300 |
| Key exchange | 0 | +125 |
| Protocol | +70 | +140 |
| AES-256-GCM | +88 offered | +110 negotiated |
| Leaf issuer signature | +20 RSA-2048 | +35 ECDSA-256 |
| Legacy protocol penalty | −25 | −25 |
| 3DES penalty | −15 | −15 |
| Legacy bonus | +15 | +15 |
| **QuScore** | **453 (D)** | **685 (C)** |

[Compare negotiated and offered evidence](../quscore-methods.md#negotiated-paths-and-offers)
to see why the same cipher earned different points.

### PostgreSQL over STARTTLS

The [archived endpoint reports](../quscore-methods.md#8-archived-scoring) compare three
key exchange configurations on one PostgreSQL listener.
Each run earned **670 points before key exchange**.
The base contributed 300, TLS 1.3 added 140, AES-256-GCM added 110,
the ML-DSA-87 certificate signature added 90 and the
[clean legacy bonus](../quscore-methods.md#clean-legacy-bonus-max-30) added 30.

| Key exchange | Exchange points | Change from X25519 | QuScore |
| --- | ---: | ---: | ---: |
| [X25519](../samples/tls/postgres-before.cdx.json) | 40 | — | **710 (B)** |
| [X25519MLKEM768](../samples/tls/postgres-after.cdx.json) | 125 | +85 | **795 (A)** |
| [ML-KEM-1024 only](../samples/tls/postgres-pure.cdx.json) | 180 | +140 | **850 (A+)** |

![PostgreSQL STARTTLS scored 850 (A+) with ML-KEM-1024 and an ML-DSA-87 leaf](../images/postgres-starttls.png)

**How the last run earned A+.** One TLS 1.3 handshake used ML-KEM-1024,
AES-256-GCM and an ML-DSA-87 signature. The certificate probe confirmed
an ML-DSA-87 leaf key and issuer signature. The primary OpenSSL runtime
confirmed that the listener rejected TLS 1.0, 1.1 and 1.2, satisfying the
[final A+ requirement](../quscore-methods.md#what-qualifies-a-tls-path-for-a-higher-grade).

[Review the PostgreSQL settings and CLI reports](../reference/starttls-profiles.md#32-postgresql-comparison)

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
