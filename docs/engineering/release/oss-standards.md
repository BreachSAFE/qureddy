# Repository and release evidence

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Engineering](../README.md)

Use this guide to check a claim about QuReddy before adding it to the
README, a badge or release notes. For changes to the repository, start
with the [contribution policy](../../../CONTRIBUTING.md) and
[review process](../review-process.md).

## Contents

1. [Repository claims](#1-repository-claims)
2. [Release evidence](#2-release-evidence)

## 1. Repository claims

| Claim | Evidence to check |
| --- | --- |
| Who may use, share or modify QuReddy | Read the [license](../../../LICENSE) and [contribution terms](../../../CONTRIBUTING.md#3-authorized-changes). Preserve upstream notices for third-party material. |
| Who reviews and releases changes | Follow the [maintainer responsibilities](../../../MAINTAINERS.md#review-and-release-authority). Confirm active GitHub protections separately. |
| Which checks passed | Link the run for the candidate commit. Report skipped jobs and excluded suites explicitly. |
| How to report a security issue | Use the [private reporting process](../../../SECURITY.md). |
| Whether a badge applies | Check the provider's record for this project. The [OpenSSF Scorecard workflow](../../../.github/workflows/scorecard.yml) does not award a [Best Practices badge](https://www.bestpractices.dev/). |

For agent instructions, see [AGENTS.md](../../../AGENTS.md). For source and
documentation checks, see the [coding rules](../coding-rules.md).

## 2. Release evidence

Before an authorized release from `main`, match the candidate commit to the
[local release manifest](local-release-gate.md#3-read-the-evidence), CI
results, [changelog](../../../CHANGELOG.md) and release notes. Hold publication
if the evidence is incomplete or authorization is missing.

[![Check the candidate artifacts, release notes and CI results. A maintainer authorizes publication. Verify the resulting files separately.](../../diagrams/engineering/publication-review.svg)](../../diagrams/engineering/publication-review.svg)

<details>
<summary>Review release readiness and publication authority</summary>

```mermaid
flowchart TD
    accTitle: Review release readiness and publication authority
    accDescr: Check the candidate artifacts, release notes and CI results. A maintainer authorizes publication. Verify the resulting files separately.
    Candidate["Release candidate"]:::focus
    Candidate --> Gate["Verify the package artifacts"]
    Candidate --> Notes["Check the changelog and notes"]
    Candidate --> CI["Review CI results"]
    Gate --> Review{"Ready and authorized?"}
    Notes --> Review
    CI --> Review
    Review -->|No| Hold["Hold publication"]
    Review -->|Yes| Publish["Publish the GitHub release"]
    Publish --> Verify["Verify the published files"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

The [package workflow](../../../.github/workflows/release.yml) builds new
archives. A manual dispatch exercises the build and attestation steps.
Only a published GitHub release triggers signing, signature verification
and the TestPyPI job.

For a particular release, record the tag, workflow run and digests of the
distributed wheel and source archive. Check the `verify-signing` job for
that tag. Its [verification script](../../../scripts/verify_release_signed.sh)
checks for a Sigstore bundle alongside each archive. It attempts Cosign
verification for the wheel only. A download failure can leave that step
unverified even when the script exits successfully. Confirm the explicit
wheel verification result and verify the source archive separately.
An asset listing or a run with `--no-verify` establishes only file presence.

Verify provenance against the downloaded files before claiming it. Check
the files on TestPyPI independently before announcing availability. The
upload step can skip an existing version. The package workflow does not
publish to production PyPI.
