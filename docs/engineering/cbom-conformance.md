# CycloneDX conformance gate

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

The [release check](../../scripts/run_cbom_conformance.py) inspects the final
JSON bytes from the installed QuReddy command. All three checks must pass.

1. The schema check verifies the SHA-256 digests in the
   [schema manifest](../../tests/conformance/manifest.json) before validating the document.
2. The independent CycloneDX CLI checks the same bytes. The [conformance directory](../../tests/conformance/)
   records the exact release assets and digests.
3. BreachSAFE checks `specVersion`, duplicate identities, dangling references,
   annotation subjects and prohibited material such as private keys.

[![The installed command emits the final JSON. The schema validator, CycloneDX CLI and BreachSAFE semantic checks all inspect those bytes. Conformance requires all three checks to pass.](../diagrams/engineering/cbom-conformance.svg)](../diagrams/engineering/cbom-conformance.svg)

<details>
<summary>Three checks on the same exported CBOM</summary>

```mermaid
flowchart TD
    accTitle: Three checks on the same exported CBOM
    accDescr: The installed command emits the final JSON. The schema validator, CycloneDX CLI and BreachSAFE semantic checks all inspect those bytes. Conformance requires all three checks to pass.
    Bytes["Final JSON from the installed CLI"]:::focus
    Bytes --> Schemas["Pinned JSON schemas"]
    Bytes --> Tool["CycloneDX CLI"]
    Bytes --> Semantics["BreachSAFE semantic checks"]
    Schemas --> Check{"All three passed?"}
    Tool --> Check
    Semantics --> Check
    Check -->|No| Stop["Investigate the rejection"]
    Check -->|Yes| Pass["CBOM meets the gate"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

For one report, run the offline schema and semantic checks from the repository root.

```sh
uv run --locked python scripts/cbom-schema-validator.py ./scan.cdx.json
```

This command does not run the independent CycloneDX CLI. Check inventory
completeness separately. Compare the expected certificate chain and signing
algorithms with the [components and relationships](../reference/cbom.md).
A valid document can still omit a certificate that the scanner observed.

## Contents

1. [Controlled upgrade procedure](#1-controlled-upgrade-procedure)
2. [Downstream consumer contract](#2-downstream-consumer-contract)
3. [Recorded run on 2026-12-12](#3-recorded-run-on-2026-12-12)

## 1. Controlled upgrade procedure

Use a dedicated pull request for a schema or validator upgrade.

1. Resolve the upstream tag to its full commit and review the upstream diff.
2. Copy only the schemas recursively required by the root BOM schema.
3. Record source URLs and recompute every schema SHA-256 in
   `tests/conformance/manifest.json`.
4. Pin the independent CLI release, URLs, and publisher-provided digests in
   `tests/conformance/cyclonedx-cli-*.json`.
5. Regenerate positive fixtures from an installed candidate artifact. Preserve
   provenance classification and never relabel synthetic data as captured.
6. Regenerate synthetic-negative fixtures from a schema-valid positive base.
7. Review every expected result in the schema/CLI/semantic detection matrix.
8. Run the full conformance check from a clean checkout. Any unexpected pass,
   unexpected rejection, digest drift, or nondeterministic final output blocks
   the upgrade.

Do not update a schema file, checksum, fixture, and expected outcome merely to
make a failing gate green. Each changed byte needs an upstream or captured
provenance explanation in the pull request.

## 2. Downstream consumer contract

Check the [consumer requirements](../../tests/fixtures/cbom_consumer_contract.yaml)
before renaming or removing a field.

| Consumer | Fields to preserve |
| --- | --- |
| BreachSAFE UX | `qureddy:scan.readiness` and `qureddy:scan.status` in metadata |
| BreachSAFE mint OSCAL | `cryptoProperties.assetType` on every cryptographic component and at least one component with `algorithmProperties` |
| Qurum | `bomFormat` equal to `CycloneDX` and the same native cryptographic properties |

The [consumer contract check](../../tests/test_cbom_consumer_contract.py)
identifies the affected reader when a required field disappears. Update
that reader before relaxing its requirements.

## 3. Recorded run on 2026-12-12

<details>
<summary>Two historical report hashes and observations</summary>

The [original run](https://github.com/BreachSAFE/qureddy/blob/5bf1b1798fe9a5f8ff6648a45edf7721c975b212/docs/contributors/cbom-12-blockers-proof.md#recorded-run-on-2026-12-12)
documents the commands. These hashes identify only those two files.
Current endpoints and new scan IDs can change the bytes.

| Target | CLI exit | Artifact SHA-256 | Gate | CBOM evidence |
|---|---:|---|---|---|
| `rc4.badssl.com` | 0 | `c55d7d74bebc4fdd009b39ec886cfc33e5598fade7c9b0b9ecc949d20119f788` | PASS | `specVersion=1.7`, 4 components, 6 annotations, legacy `RC4-SHA` suites linked to `crypto/algorithm/rc4-sha` |
| `google.com` | 0 | `f78f4fb6b6177382f9b708289a26202a9626e569fcbf0a4baf834f15bb046f15` | PASS | `specVersion=1.7`, 28 components, 12 annotations, hybrid `128/3`, native `tlsGroups` and `tlsSignatureSchemes=[ecdsa_secp256r1_sha256]` |

</details>
