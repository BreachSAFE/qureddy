# Rich4 output architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](../explanation/architecture.md)

## Contents

1. [Purpose](#purpose)
2. [Canonical boundary](#canonical-boundary)
3. [Sections](#sections)
4. [Identity and verbosity](#identity-and-verbosity)
5. [Module boundary](#module-boundary)
6. [Bundle and validation](#bundle-and-validation)

## Purpose

Rich4 is the canonical `rich` terminal projection of one canonical `ScanResult`. It does not scan,
classify, deduplicate, or derive security conclusions. `rich4` remains an accepted spelling for
the same renderer while callers migrate to the default `rich` name.

The public format names resolve to the same renderer. There is no second terminal implementation;
the implementation boundary is `src/qureddy/output/rich4/`.

```text
collector ──▶ ScanResult ──▶ JSON / CBOM / JSONL / Nuclei / Rich
                  │
                  ├── Asset.id
                  ├── Evidence.id ────────┐
                  └── Finding.id ──────────┘
                      finding_hash + evidence_ids
```

## Canonical boundary

The renderer reads canonical assets, evidence, findings, summary interpretation, coverage
receipts, dependencies, and scan provenance. It never imports a protocol scanner to interpret
an algorithm or policy result. Referential integrity is checked before any table is emitted:
duplicate IDs and dangling asset/evidence references fail closed.

```mermaid
flowchart TD
    accTitle: Reference checks before Rich output
    accDescr: Rich indexes assets, evidence and findings. A duplicate ID or missing reference stops the renderer before it prints any tables.
    scan["ScanResult"]:::focus --> ids{"Unique IDs in each index?"}
    ids -->|No| reject["Stop before printing"]
    ids -->|Yes| links{"All references resolve?"}
    links -->|No| reject
    links -->|Yes| render["Render Rich tables"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

The canonical model currently does not carry a resolved IP, collector capability list, or a
separate collector field on `Finding`. Rich4 does not invent those values: it shows the
canonical host/runtime/source fields and preserves the distinction between collector coverage
and runtime provenance.

## Sections

Sections are emitted in this order:

1. **Scan identity** — scan ID, normalized locator, target fields, subject/starttls context, and
   asset IDs.
2. **Assessment** — readiness, severity, CWE exposure, NIST levels, recommendation, HNDL exposure,
   posture axes, and reason codes.
3. **Collectors** — every coverage receipt, including complete, partial, failed, and not-run
   states, runtime, failure category, and reason.
4. **Observed cryptography** — negotiated and observed records are shown individually; large
   offered and unavailable partitions are summarized by runtime, protocol, algorithm count, and
   state by default. `-vv` expands every canonical evidence record with evidence ID, surface,
   runtime, protocol, algorithm/cipher, NIST level, and state.
5. **Certificate** — the first certificate evidence record with its canonical evidence ID and
   certificate fields. Other certificate evidence remains represented in the observation and
   verbose evidence sections.
6. **Findings** — every canonical finding, sorted by severity, with severity, protocol,
   runtime, NIST, CWE, rule, crypto, evidence links, finding ID, and title.
7. **Verbose interpretation** — the stored headline, effective readiness, display text, policy identity,
   reason-linked evidence, and no newly derived verdict.
8. **Traceability / Run** — graph counts, full graph IDs at `-vvv`, schema, status, timing,
   dependencies, policy, and build provenance.

Single-object sections use `Field | Value`. Repeated records use fixed comparison columns.
Long IDs are shortened only in default comparison tables; full values remain available in the
verbose detail blocks.

## Identity and verbosity

Canonical identity is preserved rather than replaced by terminal labels:

| Record | Default display | `-vvv` display |
|---|---|---|
| scan | full `scan_id` | full `scan_id` |
| asset | full asset ID | full asset ID and graph list |
| evidence | compact evidence ID | full ID, source, fields, and probe detail |
| finding | compact finding ID | full ID, hash, evidence links, and remediation |
| dependency | name/version | name/version and local path |

`--min-severity` filters only the Rich4 comparison table and reports `showing N of M`; the
canonical result, verdict, traceability counts, and machine formats remain complete.
`NO_COLOR` removes styling without changing values.

## Module boundary

```text
src/qureddy/output/rich4/
├── index.py   # canonical reference indexes and link validation
├── commands.py # deduplicated probe commands at -vvv
├── errors.py   # captured probe failure detail
├── tables.py  # Field/Value and repeated-record Rich factories
├── styles.py  # shared severity, readiness, coverage, and value styling
└── render.py  # section order and terminal composition
```

These modules hold references to canonical models; they do not define a second scan-result
model. JSON remains the complete machine-readable authority.

## Bundle and validation

`--output-dir` renders `scan.rich.txt` from the same in-memory result as `scan.json`,
`scan.cdx.json`, `scan.jsonl`, `scan.md`, and `cbom.md`. The manifest hashes
all published files. `scripts/validate_output_bundle.py` checks the Rich4 sections
after checking JSON, JSONL, Markdown, CBOM, manifest, and CycloneDX semantics.

Live acceptance commands use the real CLI against `example.com:443` and `badssl.com:443`;
no projection fixture is used as scan evidence.
