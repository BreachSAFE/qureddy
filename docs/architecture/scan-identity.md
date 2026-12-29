# Scan and asset identity

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](README.md)

Use `scan.scan_id` to group reports from one execution. Use
`assets[].identity_hash` to recognize the same asset on a later run and
`findings[].finding_hash` to compare conclusions. Keep each occurrence
when the same hash appears more than once.

## Contents

1. [Which reports have a scan ID](#which-reports-have-a-scan-id)
2. [Look up a record within one run](#look-up-a-record-within-one-run)
3. [What makes two assets the same](#what-makes-two-assets-the-same)
4. [Match findings to observations](#match-findings-to-observations)
5. [Compare two runs](#compare-two-runs)
6. [Carry identifiers across exports](#carry-identifiers-across-exports)

## Which reports have a scan ID

These fields belong to the [native JSON report](../reference/json-schema.md).
Directory and image scans return [Theia's inventory](../reference/scan-contract.md#4-commands-outside-the-registry)
directly and have no QuReddy scan ID.

## Look up a record within one run

| JSON field | Identifies | When to use it |
| --- | --- | --- |
| `scan.scan_id` | One execution, including a repeat scan of the same target | Group outputs from one run. |
| `assets[].id` | One logical asset | Resolve `asset_id` on a finding or observation. |
| `evidence[].id` | An occurrence of an observed fact or failed check | Resolve each entry in `findings[].evidence_ids`. |
| `findings[].id` | An occurrence of a rule conclusion | Locate the finding within the run. |

[![Two runs of the same service have distinct scan IDs and share one logical asset ID.](../diagrams/architecture/scan-asset-identity.svg)](../diagrams/architecture/scan-asset-identity.svg)

<details>
<summary>Compare the two scan IDs with the shared asset ID</summary>

```mermaid
flowchart TD
    accTitle: Two scans of the same logical asset
    accDescr: One asset ID links both scans. Each execution has its own scan ID with a target hint, UTC timestamp and random suffix.
    target["Same logical target"] --> first["First scan"]
    target --> repeat["Repeat scan"]
    first --> one["First scan ID"]:::result
    first --> asset["Same asset ID"]:::focus
    repeat --> asset
    repeat --> two["New scan ID"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## What makes two assets the same

The [identity helpers](../../src/qureddy/core/ids.py) give each run a
`qr-scan-` ID with a readable hint, UTC timestamp and 80 random bits.
Two scans in the same second still get separate IDs. A `qr-asset-` ID
combines a hint with the first 20 hexadecimal digits of the asset's
SHA-256 hash. Hints can be truncated, so compare full hashes across runs.

The [asset hash](../../src/qureddy/core/asset_identity.py) uses a canonical
JSON object containing the scheme, logical protocol, host, port, SNI,
subject, STARTTLS mode and optional scope. These rules determine which
reports describe the same asset.

| Input | Identity rule |
| --- | --- |
| Network endpoint | Host and SNI are lowercased. Changing the port, SNI or STARTTLS mode changes the asset. |
| Wallet | The chain and normalized account identify the asset. The indexer host and port stay in `target` and do not affect the asset hash. |
| Certificate file or directory | The resolved path identifies the source. Replacing a certificate at that path changes its evidence while the source asset stays the same. |
| DNS and mail domains | The same hostname has distinct DNS and email identities. A DNS snapshot and a live DNS scan of its domain share the DNS asset. |
| SMTP server | An explicit server has a port and transport mode. An email policy scan of the same hostname has neither. |
| Email batch | A single delivery uses the root asset. For multiple deliveries, each child asset includes its delivery run ID in the locator used for scope. Reordering deliveries preserves their identities. |

## Match findings to observations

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

During [result assembly](data-model.md#2-the-result-tree), QuReddy replaces
temporary evidence IDs and updates the references on findings. Evidence and
findings have different hash inputs.

- `evidence[].identity_hash` describes a fact in context. Inputs include
  the asset ID, collector source, runtime, protocol, probe role, observation
  type, failure category and applicable DNS or email data. Checked TLS leaf
  observations include the reference name, SAN match and OpenSSL chain result.
- `findings[].finding_hash` identifies the conclusion. Inputs include the
  asset ID, rule, finding type, algorithm, severity, readiness, confidence,
  CWE IDs and applicable protocol details. Supporting evidence IDs are
  excluded, so renumbering the same evidence preserves the conclusion.

A certificate's DER fingerprint contributes to the observation and to a
finding that uses it as primary evidence. Changing only the PEM line breaks
preserves that fingerprint. Repeated copies can share a full hash while
their visible IDs differ by suffixes such as `-dup-02`.

For a [recorded SMTP session](../../tests/test_email_smtp_identity.py),
`email.smtp.session` is the rule. The finding type distinguishes encryption,
plaintext, unavailable STARTTLS, a failed upgrade and an unknown outcome.
Peer verification also contributes to the hash. A delivery without a session
keeps the `email.delivery` identity. For [Postmaster reports](../../tests/test_email_postmaster_exports.py),
a changed compliance outcome or reason code changes the hash. Daily rate
samples and measurement dates alone leave that conclusion unchanged.

## Compare two runs

Compare two saved [JSON reports](../reference/json-schema.md) from the
same logical target. The [identity tests](../../tests/test_identity.py)
cover these checks.

1. Expect different `scan.scan_id` values and the same root asset hash
   for unchanged identity inputs.
2. Match observations by full `identity_hash` and conclusions by
   `finding_hash`. Keep the count of each hash to detect repeated records.
3. Within each run, resolve every finding's evidence IDs against that run's
   observations. Match each record's asset ID independently. An email
   delivery finding can cite a DNS observation on the parent domain.

## Carry identifiers across exports

For imports spanning versions, retain `scan.scanner_version` and the original
IDs. A change to the fields used for identity can change a hash even when
the endpoint stays the same. Avoid deriving replacement IDs from titles,
hostnames or row positions.

- [JSONL](../reference/json-schema.md#13-jsonl-projection) carries finding
  identifiers and links in `info.metadata`. The final `scan_summary`
  includes the run ID in `scan_id`.
- Nuclei stores the finding hash in `meta` under `qureddy:finding_hash`.
  Prisma CSV uses the finding's asset ID for `Cloud Account Id` and keeps
  the run ID in `scan_id`. For [selected email and DNS outcomes](../../src/qureddy/core/finding_identity.py),
  the Nuclei template ID and CSV policy name include the hash.
- [CycloneDX](../reference/cbom.md) normally includes `qureddy:scan.id`.
  A CBOM produced with `--deterministic` omits the run ID. Keep the JSON
  report alongside it when you need execution provenance.
