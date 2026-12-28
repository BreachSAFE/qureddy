# Rich4 cutover and bundle contract

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](../explanation/architecture.md)

## Contents

1. [Decision](#decision)
2. [Current-state map before the cutover](#current-state-map-before-the-cutover)
3. [Options considered](#options-considered)
4. [State after the cutover](#state-after-the-cutover)
5. [Compatibility and verification](#compatibility-and-verification)

## Decision

Rich4 is the only terminal renderer. `--format rich` is the default and resolves to Rich4;
`--format rich4` remains an accepted compatibility spelling. The `rich` spelling emits one
stderr warning per invocation so scripts can migrate without changing the rendered document.

The bundle keeps the established filename `scan.rich.txt`, but its contents are now Rich4-only.
New bundles do not emit `scan.rich4.txt`. This preserves the filename used by existing automation
while removing the duplicate human projection. JSON, JSONL, CBOM, Markdown, and `cbom.md` remain
separate projections of the same `ScanResult` and keep their existing filenames and schemas.

## Current-state map before the cutover

```mermaid
flowchart LR
    accTitle: Terminal bundle before the Rich4 cutover
    accDescr: The old console renderer wrote scan.rich.txt and Rich4 wrote scan.rich4.txt. The bundle validator expected both files.
    S[ScanResult] --> R[old output.console renderer]
    S --> R4[output.rich4 renderer]
    R --> A[scan.rich.txt]
    R4 --> B[scan.rich4.txt]
    V[Bundle validator] --> A
    V --> B
```

The old and Rich4 renderers duplicated terminal-only presentation logic. Bundle validation
required both files, even though the CLI's public `rich` format had already been routed to Rich4.

## Options considered

| Option | Compatibility | Duplication | Contract clarity | Total |
|---|---:|---:|---:|---:|
| A. Keep both renderers and both files | 5/10 | 1/10 | 2/10 | 8/30 |
| B. Rich4 content under stable `scan.rich.txt`; remove duplicate | 9/10 | 10/10 | 9/10 | 28/30 |
| C. Rename the artifact to `scan.rich4.txt` | 4/10 | 10/10 | 8/10 | 22/30 |

Option A preserves old consumers but leaves two terminal contracts and two implementations.
Option C is explicit but needlessly breaks consumers that already read `scan.rich.txt`. Option B
keeps the stable artifact boundary while making the implementation and content canonical.

## State after the cutover

```mermaid
flowchart TD
    accTitle: Terminal bundle after the Rich4 cutover
    accDescr: Rich4 writes scan.rich.txt. The manifest records its hash alongside hashes for the other projections of the same scan.
    S[ScanResult]:::focus --> R4[Rich4 renderer]
    R4 --> A[scan.rich.txt]
    S --> M[JSON / JSONL / CBOM / Markdown]
    M --> H[manifest.json hashes]:::result
    A --> H
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

The renderer validates the asset/evidence/finding graph before printing. Errors and deduplicated
probe commands are Rich4 modules, not compatibility imports from the removed renderer. The
validator accepts a pre-cutover `scan.rich4.txt` only when it is already present in an older
bundle; it is never emitted by the new CLI.

## Compatibility and verification

- Existing bundles with both human artifacts remain readable by the validator.
- New bundles contain exactly one human artifact: `scan.rich.txt`.
- `--format rich` and `--format rich4` render the same Rich4 projection.
- Machine-format files are generated from the same `ScanResult`; this cutover does not alter
  their serializers or schemas.
- The removal commit must show repository-wide zero imports of `qureddy.output.console` and zero
  `rich-do-not-use` references outside this decision record and migration-only validator logic.
