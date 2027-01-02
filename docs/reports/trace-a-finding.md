<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Trace a finding across reports

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reports](README.md)

Use the saved reports to follow a finding from a measurement to an exported event. Match IDs within one scan and use the full finding hash when the destination carries it.

## Contents

1. [Resolve the evidence links](#resolve-the-evidence-links)
2. [From a BadSSL handshake to DefectDojo](#from-a-badssl-handshake-to-defectdojo)
   - [Match two findings to one algorithm](#match-two-findings-to-one-algorithm)
3. [Resolve a delivery observation](#resolve-a-delivery-observation)
4. [Match a finding across exports](#match-a-finding-across-exports)
5. [How findings appear in each export](#how-findings-appear-in-each-export)
6. [Resolve missing evidence](#resolve-missing-evidence)

## Resolve the evidence links

| Start with | Match it to | What you learn |
| --- | --- | --- |
| `findings[].asset_id` | `assets[].id` | Which asset the finding concerns. |
| Each value in `findings[].evidence_ids` | `evidence[].id` | Which observations support the finding. |
| `evidence[].asset_id` | `assets[].id` | Which asset supplied that observation. It can differ from the affected asset. |
| `findings[].rule_id` | [Finding registry](../../src/qureddy/data/registry.json) | Which rule supplies guidance and weakness mappings. |

## From a BadSSL handshake to DefectDojo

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

### Match two findings to one algorithm

The [DefectDojo engagement](../images/badssl-defectdojo-engagement.png)
contains two critical findings for `DES-CBC3-SHA` on TLS 1.0. To see
why, run this command from the repository root. It matches each Nuclei
event to its CBOM annotation by the full finding hash, then looks up
the algorithm named by the annotation’s `subjects`.

```sh
jq -r --slurpfile events docs/samples/badssl/scan.nuclei.jsonl '
  INDEX(.annotations[]; ."bom-ref") as $notes |
  INDEX(.components[]; ."bom-ref") as $assets |
  $events[] |
  select(."template-id" == "tls.transport.weak:TLSv1" and
         .meta."qureddy:algorithm" == "DES-CBC3-SHA") |
  ."matcher-name" as $hash |
  $notes["annotation/finding/" + $hash].subjects[] as $ref |
  [(.meta."qureddy:runtime" | split("/")[0]), $hash[:10],
   .info.classification."cwe-id"[], $assets[$ref].name] | @tsv
' docs/samples/badssl/scan.cdx.json
```

| Probe runtime | Finding hash prefix | Weakness | CBOM algorithm |
| --- | --- | --- | --- |
| `openssl` | `3291684ba6` | CWE-327 | `3DES-EDE-CBC` |
| `openssl-legacy` | `e0757d1ea5` | CWE-327 | `3DES-EDE-CBC` |

Each runtime recorded its own successful probe. Both annotations point
to `crypto/algorithm/3des-ede-cbc`. Count distinct component references
for an algorithm inventory and keep both findings to trace the probes.

## Resolve a delivery observation

The [saved delivery](../../tests/artifacts/reports/delivery.json) contains
two findings on the same `email.domain` asset. One cites a DKIM signature.
The other cites the TLS negotiation for an SMTP session. Filtering by
asset alone returns both observations.

[![The DKIM finding links to email.dkim.signature. The SMTP session finding links to tls.negotiation. Both belong to the same email.domain asset. Hashes are abbreviated.](../diagrams/architecture/delivery-identity.svg)](../diagrams/architecture/delivery-identity.svg)

Run this [jq](https://jqlang.org/) query from the repository root to
follow each `evidence_ids` reference. It prints the rule, the observation
type and the first ten characters of each hash shown above.

```sh
jq -r '
  INDEX(.evidence[]; .id) as $observations |
  .findings[] as $finding |
  $finding.evidence_ids[] as $id |
  $observations[$id] as $observation |
  [$finding.rule_id, $observation.evidence_type,
   $finding.finding_hash[:10], $observation.identity_hash[:10]] | @tsv
' tests/artifacts/reports/delivery.json
```

## Match a finding across exports

The [saved delivery](../../tests/artifacts/reports/delivery.json) scored
**725 (B)**. Its two findings describe the **RSA-2048 DKIM signature**
and the **TLS 1.3 SMTP session**. The [JSONL report](../../tests/artifacts/reports/delivery.jsonl)
adds a third record, `scan_summary`, with the grade and coverage.

[![A delivery scored 725 (B). JSON links two findings to their observations. JSONL adds a summary. Nuclei exports two events for DefectDojo.](../diagrams/architecture/delivery-exports.svg)](../diagrams/architecture/delivery-exports.svg)

To trace the SMTP event back to the handshake, copy `matcher-name` from
[the Nuclei export](../../tests/artifacts/reports/delivery.nuclei.jsonl).
Match it to `findings[].finding_hash` in the JSON report, then follow
`evidence_ids` to the record for `TLS_AES_256_GCM_SHA384`.

The assessment was limited because the evidence left SMTP peer validation
unknown.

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

## How findings appear in each export

The filenames below apply to a QuReddy bundle. The linked formats open
[saved examples](../../tests/artifacts/reports) from a single email delivery.

| Task | Format and bundle file | What to look for |
| --- | --- | --- |
| Review the scan in a terminal | **Rich** · `scan.rich.txt` | QuScore factors, coverage and findings |
| Summarize a change in a ticket | **Markdown** · `scan.md` | Human-readable assessment and supporting observations |
| Investigate a finding | [**JSON**](../../tests/artifacts/reports/delivery.json) · `scan.json` | All assets, observations, findings and the assessment |
| Process the scan as a stream | [**JSONL**](../../tests/artifacts/reports/delivery.jsonl) · `scan.jsonl` | Findings, explicit TLS 1.3 suite probes and a final summary |
| Filter findings in a spreadsheet | [**CSV**](../../tests/artifacts/reports/delivery.csv) · `findings.csv` | One row per finding with evidence IDs |
| Import into DefectDojo | [**Nuclei JSONL**](../../tests/artifacts/reports/delivery.nuclei.jsonl) · `scan.nuclei.jsonl` | One event per finding, keyed by `matcher-name` |
| Review results in a code scanning tool | [**SARIF**](../../tests/artifacts/reports/delivery.sarif) · `scan.sarif` | Rules, results and finding fingerprints |
| Feed a security event pipeline | [**OCSF JSONL**](../../tests/artifacts/reports/delivery.ocsf.jsonl) · `scan.ocsf.jsonl` | Finding events with linked evidence IDs |
| Inventory cryptography | [**CycloneDX CBOM**](../../tests/artifacts/reports/delivery.cdx.json) · `scan.cdx.json` | Algorithms, certificates, relationships and annotations |
| Review the inventory in a browser | [**HTML**](../../tests/artifacts/reports/delivery.html) · `report.html` | Standalone report generated from the CBOM |
| Share a printable assessment | [**PDF**](../../tests/artifacts/reports/delivery.pdf) · `report.pdf` | The same CBOM rendered for distribution |

See the [format reference](../reference/cli/output.md) for bundle options and the [export field map](../concepts/architecture.md#which-fields-survive-each-export) to locate the sources in each file.

## Resolve missing evidence

- **Missing certificate.** Check `evidence[].certificate` in the native
  JSON, then find its [CBOM component](../reference/cbom.md) and compare
  the [output projections](../architecture/report-publication.md#output-projections).
  When the bundle includes public PEM, [`certificates.csv`](../../src/qureddy/output/certificate_files.py)
  links each block in `certificates.pem` to its source observation.
- **Missing DefectDojo finding.** Only findings generate Nuclei events.
  Check `findings[]` in `scan.json` and match the hash in `scan.nuclei.jsonl`. If
  the event is present, review the import in DefectDojo. The native
  [`scan.jsonl` stream](sample-output.md#2-compare-jsonl-formats)
  uses a different schema.

[Finding export formats](../reference/cli/finding-exports.md) · [Scan and asset identity](../architecture/scan-identity.md)
