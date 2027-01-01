<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# What one scan records

<a href="../../README.md">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md)

## Contents

1. [ScanResult](#1-scanresult)
   - [1.1 Configuration](#11-configuration)
   - [1.2 Serialization](#12-serialization)
   - [1.3 Counts](#13-counts)
   - [1.4 Subtrees](#14-subtrees)
2. [Result tree](#2-result-tree)
   - [2.1 Branches](#21-branches)
   - [2.2 Run context](#22-run-context)
   - [2.3 Targets](#23-targets)
3. [Collections](#3-collections)
   - [3.1 Asset](#31-asset)
   - [3.2 Evidence](#32-evidence)
   - [3.3 Finding](#33-finding)
   - [3.4 Comparison](#34-comparison)
   - [3.5 Shared columns](#35-shared-columns)
4. [Identifiers](#4-identifiers)
   - [4.1 Scopes](#41-scopes)
   - [4.2 Linkage](#42-linkage)
   - [4.3 Format support](#43-format-support)
5. [Evidence](#5-evidence)
   - [5.1 Observation types](#51-observation-types)
   - [5.2 ProbeResult](#52-proberesult)
   - [5.3 Digests](#53-digests)
   - [5.4 Coverage](#54-coverage)
6. [Summary](#6-summary)
   - [6.1 PostureAxes](#61-postureaxes)
   - [6.2 Interpretation](#62-interpretation)
   - [6.3 Signatures](#63-signatures)
7. [Guarantees](#7-guarantees)
   - [7.1 Ordering](#71-ordering)
   - [7.2 Round trip](#72-round-trip)
   - [7.3 Excluded field](#73-excluded-field)
8. [Projections](#8-projections)
   - [8.1 Comparison](#81-comparison)
   - [8.2 Nuclei](#82-nuclei)
   - [8.3 CBOM](#83-cbom)
   - [8.4 Rich](#84-rich)
   - [8.5 SARIF](#85-sarif)
9. [Selection](#9-selection)
   - [9.1 By question](#91-by-question)
   - [9.2 Export](#92-export)
   - [9.3 Verification](#93-verification)
   - [9.4 Scope](#94-scope)

## 1. ScanResult

**A scan is a statement about a moment, and the moment passes.** Re-running
the command answers today's question about today's endpoint. Every question
about last quarter is answered from what the run wrote down, so what it wrote
down is worth knowing in detail.

[![One ScanResult holds 2,617 values in 86 records. The JSON archive keeps all 2,617 and reloads as a ScanResult. The CycloneDX inventory keeps 1,145 and adds the asset graph. The Nuclei findings export keeps 1,446, including every finding with its remediation.](../diagrams/architecture/scan-result-anatomy.svg)](../diagrams/architecture/scan-result-anatomy.svg)

A [`ScanResult`](../../src/qureddy/core/models.py) is one immutable object
describing one run. It holds the run context, the subject, every observation,
every classification drawn from those observations, and one summary. A format
reads that object and writes some of it.

### 1.1 Configuration

Every model declares `ConfigDict(frozen=True, extra="forbid")`.

| Declaration | What it guarantees |
| --- | --- |
| `frozen=True` | A record is written once. Correcting an observation means a new run with a new `scan_id` |
| `extra="forbid"` | A document carrying an unknown key fails validation, so a renamed field surfaces at load time |

A result is an append-only statement about a moment.
[Section 4.1](#41-scopes) uses that property to compare two
runs of the same target.

### 1.2 Serialization

Optional fields declare `exclude_if=operator.is_none`, a Pydantic
rule that drops a key from the serialized document when its value is `None`.
Loading the document restores it.

A TLS scan writes 29 of the 43 `Finding` fields. The 14 it omits belong to
other schemes: `dkim`, `dmarc_request`, `postmaster`, `ike_exchange_mode`,
`transport`, `probe_state` and their neighbours. Omission here is compression
that preserves every fact. [Section 8](#8-projections) covers
the omissions that change what a document can answer.

### 1.3 Counts

**53 models, 500 fields, three subtrees.**

<!-- BEGIN GENERATED: result-census -->

| Subtree | Models | Fields | Populated by |
| --- | ---: | ---: | --- |
| Core | 28 | 293 | Every scanner |
| Mail | 18 | 151 | `scan email` |
| DNS | 7 | 56 | `scan dns` |

<!-- END GENERATED: result-census -->

Regenerate with `uv run --locked python scripts/gen_data_model.py --write`.
The `--check` mode fails on a stale count, the same gate that guards the
[model catalog](../reference/model-catalog.md#regenerate-the-catalog).

### 1.4 Subtrees

| Command | Subject type | Subtree reached through `Evidence` |
| --- | --- | --- |
| `scan tls`, `scan ssh`, `scan ike`, `scan wallet` | `ScanTarget` | `certificate`, for TLS |
| `scan cert` | `CertificateTarget` | `certificate` |
| `scan dns` | `DNSDomainTarget` | `dns` |
| `scan email` | `EmailDomainTarget` | `email` |
| `scan dir`, `scan image` | Theia inventory | A separate result path |

## 2. Result tree

**Nine branches, and each fact has one home.** Knowing which branch holds a
value is what lets you check whether a given export still carries it.

```text
ScanResult (9 fields, 7 required)
├─ schema_version   Literal["qureddy.scan.v2"]          carries a default
├─ scan             ScanMetadata (11) → ScanProvenance (4)
├─ target           1 of 4 subject types, 8 fields each
├─ dependencies[]   OpenSSLDependency (6) | ExternalToolDependency (4)
├─ coverage[]       CoverageReceipt (7)                  carries a default
├─ assets[]         Asset (16)
├─ evidence[]       Evidence (49) ─┬─ probe_result → ProbeResult (11) → ProbeCommand (4)
│                                  ├─ certificate  → CertificateDetails (26) → ChainPosition (3)
│                                  ├─ dns          → DNS subtree, 7 models
│                                  └─ email        → mail subtree, 18 models
├─ findings[]       Finding (43)
└─ summary          ScanSummary (17) → interpretation · scores · signature exposure
```

### 2.1 Branches

A valid result always names its run, its subject, its runtime dependencies,
its assets, its evidence, its findings and a summary. An empty `findings`
tuple satisfies the contract. A missing `findings` key fails validation.

### 2.2 Run context

| Field | Holds | Fate in the projections |
| --- | --- | --- |
| `scan.scan_id` | One run | Reaches eight of nine renderings |
| `scan.started_at` · `completed_at` | Bounds of the run | `json`, `jsonl`, `sarif` and `markdown` keep them |
| `scan.provenance` | Build identity from the environment | `distribution` is required. The rest stay null while the environment is silent |
| `dependencies[]` | Runtime versions and local tool outcomes | See the measurement convention below |

[`OpenSSLDependency`](../../src/qureddy/core/probe_models.py) writes
`supports_tls13_groups` and `supports_x25519mlkem768` only when a group check
ran, because an explicit check is what supplies evidence for a support claim.
The sample scan shows both states:

```json
{"name":"openssl","version":"3.5.10",
 "supports_tls13_groups":true,"supports_x25519mlkem768":true}
{"name":"openssl-legacy","version":"1.0.2u"}
```

Row two was measured for neither group. The contract is key presence, so a
consumer reads the measurement by checking whether the key is there.

### 2.3 Targets

| Type | Input | Assessment scope |
| --- | --- | --- |
| `ScanTarget` | TLS, SSH, IKE, SMTP endpoint, or a wallet address | The endpoint, or the account in `subject` |
| `CertificateTarget` | Certificate file or directory | The certificates at that path, each observation kept separately |
| `DNSDomainTarget` | Live domain or a saved snapshot | Published records. Readiness reads `not_applicable` |
| `EmailDomainTarget` | Mail domain, message, inbox or saved receipt | The supplied policy, message, delivery or provider evidence |

A result can carry assessments for more than one subject. The primary
assessment belongs to `summary.quscore`. The
[summary reference](../reference/json-schema.md#10-summary) describes when
additional scores apply.

## 3. Collections

**Eighty-six rows carried the sample scan: 1 asset, 59 evidence records, 17
findings, 7 coverage receipts and 2 dependency records.** Three of those
collections do the work, and they divide along what each one claims.

### 3.1 Asset

16 fields, 4 required: `id`, `asset_type`, `locator`, `display_name`. An asset
is the thing being graded, so a TLS endpoint, a mail domain, or a wallet
account.

### 3.2 Evidence

49 fields, 5 required: `id`, `asset_id`, `evidence_type`, `observation_type`,
`source`. One record type serves nine scanners, which is what lets a finding
cite any observation while treating every observation the same way.

### 3.3 Finding

43 fields, 10 required: `id`, `asset_id`, `evidence_ids`, `rule_id`,
`finding_type`, `title`, `description`, `severity`, `readiness`, `confidence`.
`evidence_ids` is required, so every classification names its support.

### 3.4 Comparison

<!-- BEGIN GENERATED: row-tables -->

| | `Asset` | `Evidence` | `Finding` |
| --- | --- | --- | --- |
| Answers | What was assessed | What was observed | What it means |
| Fields | 16 | 49 | 43 |
| Required | 4 | 5 | 10 |
| Rows, sample scan | 1 | 59 | 17 |
| Primary key | `id` | `id` | `id` |
| Cross-run key | `identity_hash` | `identity_hash` | `finding_hash` |
| Parent reference | — | `asset_id` | `asset_id` |
| Many-to-many | — | — | `evidence_ids[]` |
| Fields unique to it | 3 | 26 | 19 |
| Nested models | 1 | 10 | 3 |

<!-- END GENERATED: row-tables -->

### 3.5 Shared columns

Ten fields appear in all three collections, nine of them describing
cryptography:

```text
algorithm · primitive · protocol · protocol_version · negotiated_group
oid · parameter_set_identifier · nist_quantum_security_level · protocol_identifiers[]
```

Twelve more are shared by `Evidence` and `Finding`:

```text
asset_id · runtime · confidence · classical_security_level · classification_status
attempt_number · return_code · duration_ms · probe_identity · probe_state
transport · ike_exchange_mode
```

The repetition keeps a finding self-describing. `nuclei`, `sarif`, `ocsf` and
`csv` write findings and leave the evidence rows behind, so a finding that
restates its own algorithm survives that cut.
[Section 8](#8-projections) measures what each cut keeps.

## 4. Identifiers

**Rows are useful while their links hold.** A finding without its evidence
identifiers is an assertion, so the keys below are what separate a measured
result from a claim.

[![Scan, asset and finding identifiers, and which of them persist across runs.](../diagrams/architecture/scan-asset-identity.svg)](../diagrams/architecture/scan-asset-identity.svg)

### 4.1 Scopes

| Key | Scope | Answers |
| --- | --- | --- |
| `id` | One run | Which record within this result |
| `identity_hash` | Across runs | Whether two runs saw the same asset or observation |
| `finding_hash` | Across runs | Whether two runs produced the same classification |
| `evidence_ids[]` | Within a run | Which observations support this finding |

`identity_hash` appears on `Asset` and `Evidence`. `Finding` carries
`finding_hash`, computed from the target and the finding.

### 4.2 Linkage

The sample scan's hybrid finding cites one evidence record:

```text
findings[] rule_id tls.hybrid.negotiated_pq
  └─ evidence_ids[0] qr-ev-b6a505f3e865ed3ad26c-tls-negotiation-…-f34b292a46a9a2d3ce86
       evidence_type      tls.negotiation
       observation_type   observed
       negotiated_group   X25519MLKEM768
       probe_result.command  openssl s_client -tls1_3 -groups X25519MLKEM768 -brief
```

The chain runs from classification to observation to the exact command that
produced it. [Section 5.2](#52-proberesult) opens the last step.
[Trace a finding](../reports/trace-a-finding.md) follows one across files.

### 4.3 Format support

`evidence_ids` reaches `json`, `jsonl`, `markdown`, `sarif`, `ocsf` and
`nuclei`. The CBOM renumbers records into `bom-ref` identifiers, so a CBOM
reader resolves a finding annotation to the component it describes rather than
to the observation behind it.

## 5. Evidence

**The evidence row is where a finding stops being an opinion.** It names the
command that ran, the bytes that came back and a digest over them. Nothing
else in the result can be reconstructed if this is absent.

### 5.1 Observation types

`observation_type` is a closed vocabulary, and the distinction decides what a
CBOM contains.

| Value | Meaning | In the CBOM |
| --- | --- | --- |
| `observed` | The probe saw it in a completed exchange | A crypto-asset component |
| `offered` | The endpoint advertised it | A component carrying `qureddy:observation` set to `offered` |
| `not_offered` | A completed check established its absence | One joined `qureddy:protocol.not_offered` property |

[`render_cbom`](../../src/qureddy/output/cbom.py) builds certificate components
from `observed` rows, because a CBOM inventories what an endpoint provides.

### 5.2 ProbeResult

`ProbeResult` declares 11 fields and serializes 10: the command, two digests,
two excerpts, a return code, a duration, an attempt number, a failure category
and `ike_main_offers` for IKE probes. The eleventh, `parser_input`, is covered
in [section 7.3](#73-excluded-field). The first probe of the sample scan,
verbatim:

```json
{
  "command": {
    "executable": "/opt/homebrew/opt/openssl@3.5/bin/openssl",
    "args": ["s_client","-connect","example.com:443","-tls1_3",
             "-groups","X25519MLKEM768","-brief","-servername","example.com"],
    "timeout_seconds": 30, "redacted": false },
  "return_code": 0,
  "stdout_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "stdout_excerpt": "",
  "stderr_sha256": "8b42cdea02a778e0374782ab25a4f9e976aa3c547f457b3a5bb0e6035510982a",
  "stderr_excerpt": "\nConnecting to …\nCONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nPeer certificate: CN=example.com\nHash used: SHA256\nSignature type: ecdsa_secp256r1_sha256\nVerification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\nDONE\n",
  "duration_ms": 68, "attempt_number": 1
}
```

### 5.3 Digests

`openssl s_client -brief` writes its report to stderr, so stdout holds nothing.
The recorded `stdout_sha256` is `e3b0c442…b855`, the SHA-256 of the empty
string. Confirm it:

```bash
printf '' | shasum -a 256
```

```powershell
$sha = [System.Security.Cryptography.SHA256]::Create(); -join ($sha.ComputeHash([byte[]]@()) | ForEach-Object { $_.ToString("x2") })
```

Each excerpt is a verifiable prefix of the stream its own digest covers.
Keeping that property is why the combined parser input stays out of the
document, covered in [section 7.3](#73-excluded-field).

Checked across the sample scan: **10 probes, 20 digest comparisons, every
excerpt hashing to its recorded digest.**

### 5.4 Coverage

`coverage[]` records the scope and outcome of each check. The sample scan
carries seven receipts, three of them partial:

| Collector | Runtime | Scope | State | Reason |
| --- | --- | --- | --- | --- |
| `tls.legacy_cipher_sweep` | `openssl/3.5.10` | TLSv1 | complete | — |
| `tls.legacy_cipher_sweep` | `openssl-legacy/1.0.2u` | TLSv1 | partial | `probe_timeout_after_observations` |
| `tls.tls13_ciphersuite_sweep` | `openssl/3.5.10` | TLSv1.3 | complete | — |

A partial receipt separates "the endpoint refused" from "the check stopped
early". `json`, `jsonl` and `markdown` keep `collector` and `reason`, so those
three let a reader tell which sweeps finished.

## 6. Summary

**Everything in this section is derived.** The axes, the interpretation and
the score are computed from the findings and evidence already on the record,
so a policy change recomputes them from a kept result. That asymmetry decides
[section 9](#9-selection).

[![Findings and evidence supply posture signals and facts. The five axes and the policy evaluation feed ScanInterpretation and the final summary.](../diagrams/architecture/posture-evaluation.svg)](../diagrams/architecture/posture-evaluation.svg)

### 6.1 PostureAxes

The [posture calculation](../../src/qureddy/scanners/common/posture.py) tracks
five dimensions in `PostureAxes`. On the sample scan they read:

```text
pqc_support          hybrid_observed
key_exchange         hybrid
downgrade_resistance action_needed
authentication       classical
protocol_hygiene     action_needed
```

A hybrid key exchange and a classical signature describe different operations.
The exchange protects the recording. The signature authenticates the peer.
Follow `evidence_refs` to the individual records and check `probe_role` before
assigning a group to a connection.

### 6.2 Interpretation

`ScanSummary → ScanInterpretation → InterpretationDisplay → PostureEvaluation`
is 1:1 at every step, 88 values on the sample scan. `rich` renders the meaning
and holds the vocabulary back: `readiness` carries `transitional_hybrid` and
prints as `Hybrid: OK`.

### 6.3 Signatures

`signature_exposure[]` lists each signing method with its role, basis and
status. Six fields, nine rows, 54 values on the sample scan.
[Section 8.5](#85-sarif) shows which rendering keeps all of them.

## 7. Guarantees

**Three properties make a kept result worth keeping.** It never changes, its
order carries meaning, and it loads back into the same object it came from.

### 7.1 Ordering

`evidence[]` order is semantic.
[`in_wire_order`](../../src/qureddy/output/index.py) sorts certificate records
by `certificate.chain.wire_index` before any format renders them, restoring the
order the server presented. A consumer that preserves the order preserves the
chain, so a database holding these rows needs an explicit ordinal.

### 7.2 Round trip

```text
scan.json ──model_validate──▶ ScanResult ──in_wire_order──▶ model_dump ──▶ identical bytes
```

Run against the sample document, every key and every value matched.
`--format json` is the one projection that reloads.

### 7.3 Excluded field

`ProbeResult.parser_input` declares `Field(default="", exclude=True)`. It holds
the combined stdout and stderr the parser consumed, and it stays out of every
document so each excerpt remains a verifiable prefix of its own hashed stream.

The limit appears past `EXCERPT_LIMIT`, which is 4,096 characters for IKE.
Beyond that cap a digest attests bytes the document holds in part. Every probe
in the sample scan came in under 300 characters.

## 8. Projections

**Each export decides which of the 2,617 values it writes.** Derived facts
survive the cut easily, because a finding restates its own algorithm. Raw
observations survive it rarely.

### 8.1 Comparison

One scan rendered nine ways in one run, then every canonical value checked for
survival.

| Format | Bytes | Values kept | Paths whole, of 192 | Reloads |
| --- | ---: | ---: | ---: | :---: |
| `json` | 185,697 | **2,617** | 192 | yes |
| `markdown` | 170,517 | 2,617 | 192 | — |
| `csv` | 61,332 | ≈2,300 | 136 | — |
| `jsonl` | 88,358 | 1,819 | 155 | — |
| `sarif` | 86,248 | 1,538 | 98 | — |
| `ocsf` | 95,458 | 1,489 | 92 | — |
| `nuclei` | 58,782 | 1,446 | 81 | — |
| `cbom` | 200,379 | 1,145 | 115 | — |
| `rich` | 47,235 | 1,105 | 79 | — |

Text formats are measured by string presence, so the `csv` and `rich` figures
are upper bounds.

### 8.2 Nuclei

The strict adapter writes findings, each with its title, description,
remediation, references, CWE identifiers and CVSS data, plus 15 `qureddy:`
metadata keys. It emits findings alone, with the scan summary held back
(issue #1311), so scan-level facts reach the document through the fields a
finding already carries. The `interpretation` block keeps 13 of its 88 values
that way, and `coverage[]` stays in the canonical result.

| Recorded on the evidence record | Kept by `nuclei` |
| --- | :---: |
| `certificate.pem` | yes |
| `certificate.serial_number` | — |
| `certificate.sha256_fingerprint` | — |
| `certificate.public_key_sha256` | — |
| `certificate.authority_key_identifier` | — |
| `certificate.not_valid_before` · `not_valid_after` | — |
| `certificate.key_usage[]` · `extended_key_usage[]` | — |
| `certificate.public_key_algorithm` · `public_key_oid` | — |
| `certificate.chain.root_status` | — |

A certificate reaches a Nuclei event as one PEM blob. The eleven fields
QuReddy parsed from it stay in the canonical result, so an audit question
about a certificate observed months ago is answered from `scan.json`.

The adapter serves one consumer directly: it appends the DNS grade and evidence
identifiers into `info.description`, because DefectDojo retains
`info.description` while leaving custom event metadata aside. Those values
reach the screen inside a sentence.

### 8.3 CBOM

The CBOM is the one rendering with an asset graph: 31 components carrying
`cryptoProperties`, `dependencies[].provides` edges, and 80 metadata
properties. Findings become 17 `annotations[]`, so each title and description
travels inside `annotation.text`, and per-finding severity travels as a
property named `qureddy:finding.<hash>.severity`.

### 8.4 Rich

`rich` keeps the decision: the QuScore breakdown with its point arithmetic, the
five negotiated-evidence rows, seven coverage receipts and the certificate
chain verdict. It states its own bounds on screen, printing
`Offered (45 records; use -vv for rows)` and
`AES128-GCM-SHA256, AES128-SHA, AES128-SHA256, +18 more`. Seventeen findings
appear as a header count, and `-vv` opens the elided rows.

### 8.5 SARIF

`signature_exposure` is 54 values. `sarif` writes the whole array into
`run.properties["qureddy:signature_exposure"]` and keeps all 54. `nuclei` and
`ocsf` keep the 10 that a finding already carries.

SARIF is the one rendering using a run-level property bag. Its four keys hold
QuScore and the target today, which leaves room for the 88-value
`interpretation` block to follow the same pattern.

## 9. Selection

**Keep what cannot be recomputed.** A score, an axis and a readiness label all
follow from the findings and evidence. A certificate serial observed in
October follows from nothing, so the format holding it is the one decision
worth making in advance.

### 9.1 By question

| The question you will be asked | Format that answers it | Why |
| --- | --- | --- |
| Which certificate did we observe in October? | `json` | The reloadable archive |
| What cryptography exists on this asset? | `cbom` | The asset graph |
| Which findings need triage? | `nuclei`, `sarif`, `ocsf` | Findings with remediation and CVSS |
| Did a sweep complete? | `json`, `jsonl`, `markdown` | `coverage[].state` and `reason` |
| What did the probe print? | `json`, `markdown` | The two carrying `probe_result` |
| Can a person read the whole record? | `markdown` | Sectioned per finding, every value present |
| Is this endpoint acceptable right now? | `rich` | Fastest to a verdict |

### 9.2 Export

**Keep `scan.json` for every scan you may be asked about later, and treat the
other eight as derived views.** In a pipeline that means one flag beside the
export you already run:

```bash
qureddy scan tls example.com --format json --format nuclei -o reports/
```

```powershell
qureddy scan tls example.com --format json --format nuclei -o reports/
```

The owner is whoever owns the export step: the CI job, the scheduled scan, or
the engineer running the assessment. Both documents come from one scan, so the
Nuclei events and the archive describe the same handshake.

### 9.3 Verification

Reload the archive. A document that validates is a document that kept
everything.

```bash
uv run --locked python -c "
import json
from qureddy.core.models import ScanResult
ScanResult.model_validate(json.load(open('reports/scan.json')))
print('reloaded')
"
```

A failure names the field that drifted, because `extra="forbid"` surfaces an
unknown key at load time.

### 9.4 Scope

The projection figures come from one TLS scan of one endpoint. A mail or DNS
scan fills a different subtree, so its profile differs and stays unmeasured
here. The `csv` and `rich` figures are upper bounds from a text match rather
than a field comparison.

[Identity rules](../architecture/scan-identity.md) ·
[Report publication](../architecture/report-publication.md) ·
[JSON field reference](../reference/json-schema.md) ·
[Generated reference](../reference/model-catalog.md)
