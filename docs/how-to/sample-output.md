# Read QuReddy sample output

These examples follow a [BadSSL assessment](../../README.md#1-sample-output-from-badssl)
recorded with QuReddy 0.10.3 on December 20, 2026. The excerpts show which
fields each tool reads. Use [the Docker commands](#3-create-files-for-import)
to generate complete files for import.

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

Run these Docker commands in any writable directory. They read the ISRG
Root X1 certificate inside the image. Your shell saves the two files in
the current directory.

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 \
  scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format nuclei > findings.jsonl
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 \
  scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format cbom > inventory.cdx.json
```

1. In DefectDojo, select **Import Scan** and **Nuclei Scan**. Choose the
   **Info** threshold and upload `findings.jsonl`.
2. In a [CycloneDX 1.7 CBOM viewer](../images/badssl-cbom.png), open
   `inventory.cdx.json`. Look for cryptographic assets in `components`.
   The viewer can apply its own local policy to the inventory.

To keep all native reports from one scan, mount a writable output directory.
Choose a fresh output path for each run.

```bash
mkdir -p reports
docker run --rm --network none -v ./reports:/reports docker.io/breachsafe/qureddy:0.10.3 \
  scan cert /etc/ssl/certs/ISRG_Root_X1.pem --output-dir /reports/cert
```

Open `reports/cert/scan.md` for the human report or `reports/cert/scan.cdx.json`
for the CBOM. The [manifest and native reports](../reference/cli.md#10-output-formats)
share a run identity. Use the separate Nuclei export for DefectDojo.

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

Your CRYSP deployment and permissions determine whether you can explore
the graph or send findings directly to DefectDojo.

## 5. Compare certificate and TLS results

In a graph-enabled CRYSP console, open a saved report and select **Explore in
KRYPTONITE**. Choose **Compare** and select a second saved report in
**Compare with**. Select a node to inspect its evidence.

![KRYPTONITE comparison of BreachSAFE certificate evidence and the BadSSL assessment with CWE citations](../images/crypt-comparison.png)

The left panel shows two public certificates read from disk. The
`offline:443` label identifies the file scan. The right panel shows
the recorded BadSSL TLS result.

| Certificate for `pqc.breachsafe.io` | Public key | Issuer signature |
| --- | --- | --- |
| Digital signature | ML-DSA-87 | ML-DSA-87 |
| Key encapsulation | ML-KEM-1024 | ML-DSA-87 |

![QuReddy certificate tables showing each public key and the shared signature algorithm](../images/pqc-certificate.png)

QuReddy 0.10.3 recorded NIST category 5 and four informational findings.
Each certificate contributed a leaf role and an ML-DSA-87 issuer signature.
DefectDojo grouped the four Nuclei events by finding in this import.

![DefectDojo import with two informational findings for the BreachSAFE certificates](../images/pqc-defectdojo.png)

In JSON, compare `evidence[].certificate.public_key_algorithm` with
`evidence[].certificate.signature_algorithm` to distinguish the subject's
key from the issuer's signature. [Try the bundled ML-DSA-87 example in a local build](docker.md#8-build-locally).

### A measured TLS grade

![KRYPTONITE showing the local TLS result of 850 A+ and the BadSSL result of 453 D](../images/kryptonite-quscore.png)

The loopback test on December 20, 2026 earned **850 (A+)** with
QuReddy 0.10.2. The local server used a short-lived `localhost` certificate.
The saved evidence includes TLS 1.3, ML-KEM-1024 and
an ML-DSA-87 certificate. The best observed category and floor were both
5. The dash for **NIST negotiated** means the primary handshake category
was unrecorded. The [scoring rules](../quscore.md) explain the grade.

![QuReddy loopback TLS assessment with QuScore 850 A+, NIST best offered 5 and floor 5](../images/quscore-850.png)

### Compare saved reports

![KRYPTONITE showing example.com at 715 B with hybrid key exchange](../images/example-quscore.png)

Two saved QuReddy 0.10.3 reports for `example.com:443` show why coverage
matters. Both used OpenSSL 3.5.10 and recorded hybrid key exchange.

| Observation time (UTC) | Legacy OpenSSL coverage | QuScore |
| --- | --- | ---: |
| 2026-12-20 23:07 | OpenSSL 1.0.2u completed all three checks | **715 (B)** |
| 2026-12-22 04:43 | The run skipped the helper by request | **685 (C)** |

KRYPTONITE displays local save times. The table uses the observation
timestamps in the CBOM. Check `metadata.tools.components` and the
`qureddy:scan.coverage` properties before comparing scores. Both the
coverage and the observed results differed between these runs. The
later report recorded an additional weak cipher. The 30-point difference is
consistent with a [15-point penalty for the offer](../quscore.md#5-negotiated-vs-offered)
and a [15-point reduction in the bonus](../quscore.md#clean-legacy-bonus-max-30).
The original scan JSON was unavailable for replay.

### PostgreSQL over STARTTLS

The [development database in the README](../../README.md#all-14-starttls-modes)
scored **799 (A)** with QuReddy 0.10.3. The CBOM records `postgres` in
`qureddy:target.starttls_mode`. The following report comes from a
different database on port 55432.

![Saved PostgreSQL STARTTLS report showing 850 A+ in QuReddy 0.9.41](../images/postgres-starttls.png)

The PostgreSQL 19 lab used `--starttls postgres` on December 20, 2026.
QuReddy 0.9.41 recorded **850 (A+)**. Replaying the saved evidence with
the 0.10.3 scorer gives **730 (B)**.

| Score component | What the archive contains | Points in 0.10.3 |
| --- | --- | ---: |
| Base score | A measured TLS connection | 300 |
| Key exchange | ML-KEM-1024 | 180 |
| Protocol | TLS 1.3 | 140 |
| Cipher | AES-256-GCM | 110 |
| Certificate | ML-DSA-87 handshake signature, leaf certificate unavailable | 0 |
| Legacy coverage | Three checks timed out | 0 |

Version 0.10.3 requires the leaf certificate to award the 90 certificate
points and completed checks for the 30-point clean legacy bonus.
KRYPTONITE displays the score saved by the original scanner.
