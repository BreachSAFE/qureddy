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
2. [Before the cutover](#before-the-cutover)
3. [Options considered](#options-considered)
4. [State after the cutover](#state-after-the-cutover)
5. [Compatibility and verification](#compatibility-and-verification)

## Decision

**Accepted and implemented.** Keep `scan.rich.txt` as the terminal report
in a bundle. Generate it with Rich4 and retire the old console renderer.
This preserved the filename used by automation while removing a second
terminal report from every bundle.

## Before the cutover

The CLI already routed `--format rich` to Rich4. The bundle still ran both
renderers against one result, and the validator expected both text files.

```mermaid
flowchart TD
    accTitle: Two terminal files in a pre-cutover bundle
    accDescr: The old console renderer wrote scan.rich.txt. Rich4 wrote scan.rich4.txt. The validator expected both files from one scan.
    result["ScanResult"]:::focus --> console["Old console renderer"]
    result --> rich["Rich4"]
    console --> stable["scan.rich.txt"]
    rich --> second["scan.rich4.txt"]
    stable --> both["Validate both files"]:::result
    second --> both
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## Options considered

Keeping both files required maintaining two implementations of the same
presentation rules. Keeping only `scan.rich4.txt` would have forced existing
consumers to change paths. Reusing `scan.rich.txt` let consumers keep the
path while the report layout changed. Consumers that parse individual fields
should use the [JSON contract](../reference/json-schema.md).

## State after the cutover

[`REPORT_NAMES`](../../src/qureddy/cli/_bundle.py) maps both `rich` and
`rich4` to `scan.rich.txt`. The [bundle writer](../../src/qureddy/cli/_render.py)
renders that file once at full detail, even if the caller selects both names.

```mermaid
flowchart TD
    accTitle: One terminal file in a current bundle
    accDescr: Rich4 writes scan.rich.txt. Other reports use the same result. The manifest records each file's size and digest.
    result["ScanResult"]:::focus --> rich["Rich4"]
    rich --> stable["scan.rich.txt"]
    result --> files["Other reports"]
    stable --> manifest["manifest.json"]:::result
    files --> manifest
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## Compatibility and verification

The [bundle validator](../../scripts/validate_output_bundle.py) still
requires `scan.rich.txt`. If a migration bundle also contains `scan.rich4.txt`,
the validator checks that file for Rich4 sections and scores. Both files
must satisfy the [manifest checks](../../scripts/bundle_json.py). A lone
`scan.rich4.txt` cannot replace the required file.

The [CLI bundle contract](../../tests/test_cli/test_render.py) checks that
new manifests list `scan.rich.txt` and omit `scan.rich4.txt`. For current
defaults, alias warnings and failure behavior, see the
[Rich4 renderer](rich4.md#warnings-and-failures).
