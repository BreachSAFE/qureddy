# Read QuReddy sample output

Use these excerpts to choose a report for a person, an automated check,
DefectDojo or a CBOM viewer. The first two sections use a recorded
[BadSSL assessment](../../README.md#1-sample-output-from-badssl) with QuReddy
0.10.3 on December 20, 2026. The snippets select fields for readability.
Import complete files into other tools.

## Contents

1. [Read QuScore and findings](#1-read-quscore-and-findings)
2. [Compare JSONL formats](#2-compare-jsonl-formats)
3. [Create files for import](#3-create-files-for-import)
4. [Save a CBOM in CRYPT](#4-save-a-cbom-in-crypt)
5. [Compare certificate and TLS results](#5-compare-certificate-and-tls-results)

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

The [DefectDojo import](../images/badssl-defectdojo.png) retained seven CWE
mappings and displayed 11 findings after grouping. Counts can vary with
parser version, minimum severity and deduplication settings.

## 3. Create files for import

Run these examples in a QuReddy checkout with Docker. They use a local test
certificate so you can try both imports offline. The results describe that
certificate and omit the TLS endpoint grade.

```bash
docker run --rm --network none -v ./tests/fixtures/certs:/certs:ro \
  ghcr.io/breachsafe/qureddy:0.10.3 scan cert /certs/self_signed.pem \
  --format nuclei > findings.jsonl
docker run --rm --network none -v ./tests/fixtures/certs:/certs:ro \
  ghcr.io/breachsafe/qureddy:0.10.3 scan cert /certs/self_signed.pem \
  --format cbom > inventory.cdx.json
```

1. In DefectDojo, select **Import Scan** and **Nuclei Scan**. Choose the
   **Info** threshold and upload `findings.jsonl`.
2. In a [CycloneDX 1.7 CBOM viewer](../images/badssl-cbom.png), open
   `inventory.cdx.json`. Look for cryptographic assets in `components`.
   The viewer can apply its own local policy to the inventory.

To save multiple reports from the same scan, use a writable host directory.
Choose a fresh output path for each run.

```bash
mkdir -p reports
docker run --rm --network none -v ./tests/fixtures/certs:/certs:ro \
  -v ./reports:/reports ghcr.io/breachsafe/qureddy:0.10.3 \
  scan cert /certs/self_signed.pem --output-dir /reports/cert
```

Open `reports/cert/scan.md` for the human report or `reports/cert/scan.cdx.json`
for the CBOM. The [manifest and native reports](../reference/cli.md#10-output-formats)
share a run identity. Use the separate Nuclei export for DefectDojo.

## 4. Save a CBOM in CRYPT

In our CRYPT deployment, the BreachSAFE CRYSP console stores and retrieves
QuReddy reports. Use the **CycloneDX CBOM** for the saved inventory. The
Nuclei JSONL file is for a separate DefectDojo import.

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

Reporting belongs to the host console. Standalone viewers may only display
an uploaded file. Graph exploration and direct delivery to DefectDojo depend
on the deployment and its permissions. The file import above works independently.

## 5. Compare certificate and TLS results

In a graph-enabled CRYSP console, open a saved report and select **Explore in
KRYPTONITE**. Choose **Compare** and select a second saved report in
**Compare with**. Select a node to inspect its evidence.

![KRYPTONITE comparison of BreachSAFE certificate evidence and the BadSSL assessment with CWE citations](../images/crypt-comparison.png)

The left panel shows an offline directory with two public certificates.
The right panel shows the earlier BadSSL TLS result. The `offline:443` label
identifies a file scan. It does not imply a network connection.

| Certificate for `pqc.breachsafe.io` | Public key | Issuer signature |
| --- | --- | --- |
| Digital signature | ML-DSA-87 | ML-DSA-87 |
| Key encapsulation | ML-KEM-1024 | ML-DSA-87 |

![Rich certificate excerpt showing the key encapsulation certificate and the issuing CA](../images/pqc-certificate.png)

QuReddy 0.10.3 reported four informational findings and NIST category 5
across the two files. The grade is absent because no handshake took place.
Try the included ML-DSA-87 test certificate to see a single signing key.

```bash
docker run --rm --network none -v ./tests/fixtures/certs:/certs:ro   ghcr.io/breachsafe/qureddy:0.10.3 scan cert /certs/ml_dsa_87.pem --format json
```

In JSON, inspect `evidence[].certificate.public_key_algorithm` and
`evidence[].certificate.signature_algorithm` to distinguish the subject's
key from the issuer's signature.

### A measured TLS grade

A separate loopback test on December 20, 2026 earned **850 (A+)** with
QuReddy 0.10.2. The saved evidence includes TLS 1.3, ML-KEM-1024 and
an ML-DSA-87 certificate. The best observed category and floor were both
5. The dash for **NIST negotiated** means the primary handshake category
was unrecorded. The [scoring rules](../quscore.md) explain the grade.

![QuReddy loopback TLS assessment with QuScore 850 A+, NIST best offered 5 and floor 5](../images/quscore-850.png)
