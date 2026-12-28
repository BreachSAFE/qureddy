# Local release gate

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Contributors](README.md)

[![Contributor guide](https://img.shields.io/badge/QuReddy-contributor%20guide-6e7781?style=flat-square)](../README.md#3-contributor-documentation)

The repository-owned release gate is the authority for candidate artifacts. Run it from a
clean checkout with Python 3.15.3:

```console
just release-gate
```

The command downloads checksum-pinned `uv`, Gitleaks, and CycloneDX CLI binaries for the
current supported platform. It creates an isolated environment, runs every blocking local
check, builds one wheel and one sdist, inspects and clean-installs those exact bytes, and
writes `dist/release-evidence/manifest.json`.

```mermaid
flowchart TD
    accTitle: Keep the local release decision with its evidence
    accDescr: The release gate checks the candidate, including installation of the exact built archives. Keep the manifest with matching artifacts on success and inspect the failure manifest on an error or timeout.
    Gate["Run just release-gate"]:::focus
    Gate --> Work["Check sources and build packages"]
    Work --> Install["Inspect and install the same archives"]
    Install --> Pass{"All checks passed?"}
    Pass -->|Yes| Archive["Keep artifacts and manifest together"]:::result
    Pass -->|No| Failure["Inspect the failure manifest"]
    Gate -->|Timeout| Failure
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

Keep that manifest with the matching artifacts and publish verification
information for the distributed files. [NIST SP 800-218, PS.2 and PS.3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf#page=19)
describe release integrity and archival practices.

The `release-gate` GitHub Actions workflow runs on Linux and macOS. It checks
out the full history, selects Python 3.15.3 and runs the same
`scripts/release_gate.py` entry point. It uploads the manifest and available
candidate artifacts even when the command fails.

A failed or timed-out gate exits nonzero and still writes a machine-readable failure
manifest. Public TLS probes and the real SSH self-scan run weekly or by explicit manual
dispatch as advisory signals; they never block a pull request. Those jobs use the same
checksum-verified OpenSSL 3.5.x LTS source build on Linux, macOS, and Windows. Public repository
protection settings are administered separately and follow
[coding-rules §27](coding-rules.md#section-27--branch-protection-and-merge-hygiene); they
are not hidden inside this local command.

## Contents

1. [Secret-scan classification](#1-secret-scan-classification)

## 1. Secret-scan classification

Run the history check from a full clone. Confirm that
`git rev-parse --is-shallow-repository` prints `false`. Use
`git fetch --unshallow origin` if the checkout is shallow.

Keep the default rules and project rules enabled in `.gitleaks.toml`.
Record reviewed false positives in `.gitleaksignore` by exact commit, path,
rule and line. A change on a later commit still gets checked.
`tests/test_release_gate.py` verifies the complete fingerprint list.

The 0.12.0 review identified three sources of public data.

| Introducing commit | Evidence | Matches |
| --- | --- | ---: |
| `f7ad6bfdfa` | The Docker host alias in local examples in both READMEs | 8 |
| `7414065fb6` | Upstream author attributions in `third_party/ike-scan/copyright` | 2 |
| `7d2a3b3454` | The Ed25519 public key used in the simulated DKIM TXT answer in `tests/test_email_saved_signatures.py` | 1 |

Inspect any new match at its introducing commit before classifying it.
Keep sensitive values out of review logs and reports.
