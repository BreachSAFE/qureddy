# Local release gate

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Engineering](../README.md)

Use the [release gate](../../../scripts/release_gate.py) to check one source
revision and keep the resulting wheel, source distribution and evidence
together. The command does not publish packages.

## Contents

1. [Secret-scan classification](#1-secret-scan-classification)
2. [Run the gate](#2-run-the-gate)
3. [Read the evidence](#3-read-the-evidence)

## 1. Secret-scan classification

Use a clean checkout with the full history leading to `HEAD`. The gate runs
Gitleaks against that history. From the repository root, check both conditions.

```bash
git status --porcelain
git rev-parse --is-shallow-repository
```

The first command should print nothing and the second should print `false`.
If the checkout is shallow, fetch the missing history with
`git fetch --unshallow origin` and repeat the check.

Keep the default and project rules enabled in
[.gitleaks.toml](../../../.gitleaks.toml). Inspect any match at its introducing
commit. For a reviewed false positive, record the exact commit, path,
rule and line in [.gitleaksignore](../../../.gitleaksignore) and update the
[fingerprint test](../../../tests/test_release_gate.py). A later commit can
still trigger the rule. Keep sensitive values out of logs and reports.

## 2. Run the gate

Use Git, Bash, `just` and `uv`. The [release recipe](../../../justfile)
selects the CPython interpreter. Allow network access for
tools, dependencies and the vulnerability audit. Save any earlier evidence
you need outside the checkout first. Each run replaces
`dist/release-evidence/`.

```bash
just release-gate
```

The gate checks release metadata, downloads checksum-pinned tools and
creates an isolated project environment. It runs source checks and the
unit suite with a 90% coverage threshold, excluding `tests/live/` and
`tests/ike_lab/`. It inspects the archives and installs each in a separate
environment. The wheel supplies the CLI for smoke tests and
[CBOM conformance](../cbom-conformance.md).

[![The gate checks the source and installs both built archives. Keep the manifest with the matching artifacts on success. On failure, inspect the manifest if one was written.](../../diagrams/engineering/local-release.svg)](../../diagrams/engineering/local-release.svg)

<details>
<summary>Keep the local release decision with its evidence</summary>

```mermaid
flowchart TD
    accTitle: Keep the local release decision with its evidence
    accDescr: The gate checks the source and installs both built archives. Keep the manifest with the matching artifacts on success. On failure, inspect the manifest if one was written.
    Gate["Run just release-gate"]:::focus
    Gate --> Work["Check sources and build packages"]
    Work --> Install["Inspect and install the same archives"]
    Install --> Pass{"All checks passed?"}
    Pass -->|Yes| Archive["Keep artifacts and manifest together"]:::result
    Pass -->|No| Failure["Inspect failure details"]
    Gate -->|Timeout| Failure
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 3. Read the evidence

On success the command exits `0`. Inspect
`dist/release-evidence/manifest.json` and match `source_commit` to the
candidate. Require `outcome` to be `pass` and compare each entry in
`artifacts` with the filename, size and SHA-256 digest of the corresponding
file under `dist/release-evidence/dist/`.

The [manifest writer](../../../scripts/release_support.py) records each
command's status and exit code separately. The missing IKE tool check,
for example, passes when the CLI exits `3`. For a failing check or a
command timeout, inspect `error` and the last recorded command. A failure
before the gate starts can leave no new manifest. Treat missing or stale
evidence as unverified.

The [release-gate workflow](../../../.github/workflows/release-gate.yml) runs
the same script on Linux and macOS for pull requests to `main` and manual
dispatches. It attempts to upload the manifest and any available archives
even on failure. A [published release](../../../.github/workflows/release.yml)
builds its own distributions. Verify the published files separately using
the [release evidence guide](oss-standards.md#2-release-evidence).
