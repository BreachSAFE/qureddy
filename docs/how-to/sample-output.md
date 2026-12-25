# Read QuReddy sample output

These examples follow a [BadSSL assessment](../../README.md#51-defectdojo-integration)
and show which fields each tool reads. [Create your own import files](#3-create-files-for-import)
with the separate, self-contained Docker example.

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

The [DefectDojo import](../images/badssl-defectdojo.png) shows 180 findings from 16 public
endpoints including BadSSL variants, GitHub, GitLab, Bitbucket, Google and Cloudflare PQ
research servers. Findings carry CWE identifiers such as CWE-327 (weak cipher) and CWE-757
(deprecated protocol). Counts vary with parser version, minimum severity and deduplication.

For an offline comparison, try the [email security masterclass](scan/masterclass/email-security.md).
The saved delivery produces two findings in Nuclei JSONL. Native JSONL adds
a third line with the scan summary and email evidence.

## 3. Create files for import

To create import files, use the
[isolated Docker demo](../../README.md#2-docker-quick-start). The BadSSL
examples above are saved reports. The commands below produce a new TLS
assessment of Caddy. Run them in a writable directory.

```bash
docker run -d --rm --name qureddy-demo --network none \
  docker.io/library/caddy:latest caddy file-server --domain localhost &&
docker run --rm --network container:qureddy-demo docker.io/breachsafe/qureddy:latest \
  scan tls localhost:443 --format nuclei > findings.jsonl &&
docker run --rm --network container:qureddy-demo docker.io/breachsafe/qureddy:latest \
  scan tls localhost:443 --format cbom > inventory.cdx.json &&
docker stop qureddy-demo
```

1. **Findings** — In DefectDojo, select **Import Scan** and **Nuclei Scan**.
   Choose the **Info** threshold and upload `findings.jsonl`.
2. **Inventory** — Open `inventory.cdx.json` in a CycloneDX viewer that
   supports cryptographic assets. The [BreachSAFE CBOM Visualizer](../../README.md#41-breachsafe-cbom-visualizer)
   displays the key exchange, certificate and QuScore for a measured TLS endpoint.

The two exports come from separate runs. To keep a CBOM and the native
reports from one run, [save an evidence bundle](../../README.md#6-audit-evidence).
Use the separate Nuclei export for DefectDojo.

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

For a worked email example, [compare nine exports of one delivery](../../tests/artifacts/README.md#2-compare-the-reports).
Match the two CSV finding hashes to the CBOM annotation references. Then
[follow the six-component CBOM into CRYPT and KRYPTONITE](scan/masterclass/email-security.md#8-follow-the-cbom-into-crypt-and-kryptonite).

Your CRYSP deployment and permissions determine whether you can explore
the graph or send findings directly to DefectDojo.

## 5. Compare certificate and TLS results

The [BadSSL visualization](../../README.md#53-cbom-visualization) shows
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

QuReddy 0.10.3 recorded NIST category 5 and four informational findings.
Each certificate contributed a leaf role and an ML-DSA-87 issuer signature.

In JSON, compare `evidence[].certificate.public_key_algorithm` with
`evidence[].certificate.signature_algorithm` to distinguish the subject's
key from the issuer's signature. [Try the bundled ML-DSA-87 example in a local build](docker.md#8-build-locally).

### A measured TLS grade

![Local TLS result of 850 A+ and the BadSSL result of 453 D](../images/tls-comparison.png)

The loopback test earned **850 (A+)** with
QuReddy 0.10.2. The local server used a short-lived `localhost` certificate.
The saved evidence includes TLS 1.3, ML-KEM-1024 and
an ML-DSA-87 certificate. The best observed category and floor were both
5. The dash for **NIST negotiated** means the primary handshake category
was unrecorded. The [scoring rules](../quscore.md) explain the grade.

![QuReddy loopback TLS assessment with QuScore 850 A+, NIST best offered 5 and floor 5](../images/quscore-850.png)

### Compare saved reports

![Saved example.com assessment at 715 B with hybrid key exchange](../images/example-quscore.png)

The primary connection negotiated hybrid `X25519MLKEM768`. The same endpoint
also accepted classical `X25519`. QuReddy 0.10.3 recorded the following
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

The [development database in the README](../../README.md#41-breachsafe-cbom-visualizer)
scored **799 (A)** with QuReddy 0.10.3. The CBOM records `postgres` in
`qureddy:target.starttls_mode`. The following report comes from a
different database on port 55432.

![Saved PostgreSQL STARTTLS report showing 850 A+ in QuReddy 0.9.41](../images/postgres-starttls.png)

The PostgreSQL 19 lab used `--starttls postgres`.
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
The graph shows the score saved by the original scanner.
