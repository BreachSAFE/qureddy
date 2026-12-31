# QuReddy development guide

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

[![Issue tracker](https://img.shields.io/badge/feedback-GitHub%20Issues-blue?style=flat-square)](https://github.com/BreachSAFE/qureddy/issues)
[![Conventional Commits](https://img.shields.io/badge/commits-Conventional%20Commits-FE5196?style=flat-square&logo=conventionalcommits&logoColor=white)](https://www.conventionalcommits.org)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-D7FF64?style=flat-square&logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![Type Checked: mypy strict](https://img.shields.io/badge/type%20check-mypy%20strict-blue?style=flat-square)](https://mypy-lang.org/)
[![Coverage threshold of 90%](https://img.shields.io/badge/coverage%20threshold-90%25-blue?style=flat-square)](../../pyproject.toml)
[![QuReddy Use and Sharing License](https://img.shields.io/badge/license-QuReddy-blue?style=flat-square)](../../LICENSE)

This guide covers setup, testing and pull requests for QuReddy maintainers
and authorized contributors. For bug reports and documentation feedback,
see [Contributing to QuReddy](../../CONTRIBUTING.md).

## Contents

1. [Before you contribute](#1-before-you-contribute)
2. [Project state](#2-project-state)
3. [Set up a development environment](#3-set-up-a-development-environment)
4. [Workflow](#4-workflow)
5. [Coding style](#5-coding-style)
6. [Testing](#6-testing)
7. [Dependencies](#7-dependencies)
8. [Security](#8-security)
9. [Commits](#9-commits)
10. [License](#10-license)
11. [Code of Conduct](#11-code-of-conduct)
12. [Maintainers](#12-maintainers)

## 1. Before you contribute

1. Read the [product overview](../../README.md) and [architecture](../architecture/README.md).
2. Review the [engineering standards](coding-rules.md) before changing code.
3. Check the [code examples](examples.md) before starting a new module.
4. Confirm [review and release authority](../../MAINTAINERS.md).

## 2. Project state

The [scan reference](../reference/cli.md) covers the nine
commands. TLS, SSH, IKE, certificate, wallet, DNS and email scans produce
a shared [scan result](../architecture/data-model.md). Directory and
image scans return a CycloneDX inventory from Theia.

For a reporting issue, [trace the first difference](review-process.md#trace-a-reporting-regression)
and check [open milestones](https://github.com/BreachSAFE/qureddy/milestones) for related work.

## 3. Set up a development environment

```bash
# Clone
git clone https://github.com/breachsafe/qureddy.git
cd qureddy

# Install uv if you don't have it
# https://github.com/astral-sh/uv

# Create the dev environment
just setup
# Or manually:
uv sync --locked --extra dev

# Install pre-commit hooks (one-time, per docs/engineering/coding-rules.md §23)
uv run --locked pre-commit install

# Verify
uv run --locked qureddy --help
just gates               # runs the full Tier 1 gate suite
just hooks               # runs pre-commit hooks against all files (CI-equivalent local check)
```

For TLS, [select a supported OpenSSL build](../getting-started/install.md#7-select-openssl-for-tls).
Run `uv run --locked qureddy capabilities` to check the local collector.
Exit code `3` indicates a local dependency issue.

For a native installation, install stock `ike-scan` separately to collect live IKE evidence.
The [container](../../Dockerfile) includes the executable. QuReddy invokes it as a subprocess.
Set `QUREDDY_IKE_LIVE_TARGET` to the host or `host:port` of a gateway you are
authorized to test. The [live IKE suite](../../tests/ike_lab/test_live_ike.py)
defaults to loopback. The [scan](../../scripts/smoke_all_scans.sh),
[CBOM](../../scripts/smoke_cbom_live.sh) and [Docker](../../scripts/docker_all_scans.sh)
smoke scripts print `SKIP` for IKE when the variable is empty or unset.
For container runs, use an address reachable from the container.

## 4. Workflow

1. **Open an issue** for substantial changes and confirm the scope with a maintainer.
2. **Branch from `main`**. Branch naming: `<type>/<short-description>` (e.g., `feat/cert-scanner`, `fix/openssl-version-parse`).
3. **Keep each PR focused.** Separate unrelated fixes, features and refactoring.
4. **Keep PRs independent.** [Verify each merge](coding-rules.md#section-27--branch-protection-and-merge-hygiene) on `main` before rebasing the next change.
5. **Run the gates locally** before pushing:

   ```
   just gates
   ```

6. **Open a PR** and complete the audit checklist.
7. **Review the diff.** Record the checks and results in the [PR template](../../.github/PULL_REQUEST_TEMPLATE.md).
8. **Verify platform coverage.** Check the [workflow matrix](../../.github/workflows/ci.yml) for the affected jobs. Report the operating systems you tested and identify any checks that did not run.
9. **Squash-and-merge** is the default merge strategy.

Before release work, run the repository-owned local gate:

```bash
just release-gate
```

The gate builds and audits exact wheel and source distribution bytes. See the
[local release gate](release/local-release-gate.md).

## 5. Coding style

See the [coding rules](coding-rules.md) and [examples](examples.md) for the full requirements.

- Python matching [`requires-python`](../../pyproject.toml), typed (`mypy --strict`), formatted (`ruff format`), linted (`ruff check`)
- Functions ≤ 30 lines normal, 50 ceiling
- Files ≤ 300 lines normal, 400 ceiling
- Classes ≤ 200 lines
- Pydantic models frozen by default with `extra="forbid"`
- `tuple[X, ...]` over `list[X]` unless mutation is required
- Catch specific exceptions
- Use argument lists, an explicit `timeout` and `shell=False` for subprocesses
- Structured logging with k/v pairs, never f-strings
- All datetimes timezone-aware UTC
- SPDX header on every source file

## 6. Testing

Choose the command that matches the change. Record which checks ran.

| Command | Scope |
| --- | --- |
| `just docs` | Documentation structure, local anchors and Markdown style |
| `just test-unit` | Excludes `tests/live/` and `tests/ike_lab/`. Enforces the 90% coverage floor. |
| `just test-live` | Runs the network checks in `tests/live/test_live_targets.py` |
| `just test-ike-live` | Uses an authorized IKE responder in the local lab |
| `just test` | Runs the default suite with the 90% floor, including live and lab tests |

`just gates` includes `just test`. See the [recipes](../../justfile) for the commands
and the [review process](review-process.md) for reporting retries.

### Local CLI regression tests

From the repository root, run `just test-cli-regressions` or use Bash directly.
Each run invokes `uv run --locked qureddy` from your checkout. The default suite
performs ten scans and prints the results in the terminal.

```bash
bash scripts/test-cli-regressions.sh           # Ten certificate, TLS and wallet scans
bash scripts/test-cli-regressions.sh cert      # RSA signer size and shared ML-DSA roles
bash scripts/test-cli-regressions.sh tls       # Local TLS server, score sources and coverage
bash scripts/test-cli-regressions.sh wallet    # Exact wei, nonce, account identity and repeat
bash scripts/test-cli-regressions.sh theia     # Directory, daemon, archives and local registry
```

Use Bash, jq, Ruby with CSV and JSON, and GNU `timeout` or `gtimeout`.
Certificate and TLS tests need a supported OpenSSL build. Set
`QUREDDY_OPENSSL` to its absolute path if needed. TLS and wallet tests need
`lsof`. The wallet test also needs curl and Foundry Anvil.
Set `ANVIL_BIN` to the executable path if Anvil is outside `PATH`.

Run `theia` separately with OpenSSL, cbomkit-theia, the CycloneDX CLI, curl,
and a local Docker daemon. Cache the registry image specified in the
[Theia script](../../scripts/cli-regressions/theia.sh) first. Docker's image
export must include an OCI layout. The test publishes a disposable image
containing one public certificate to a temporary loopback registry. It checks
the certificate path and public key in each CBOM and confirms registry reads
by tag and digest. Theia reports paths inside the image. Keep `sources.tsv`
with the CBOMs to trace each report back to its input.

The suite generates fresh certificates and starts its own loopback services.
The one-wei transfer uses disposable Anvil accounts. Ethereum checks assert
that Bitcoin pagination is absent. They do not exercise a Bitcoin indexer.
Missing prerequisites and mismatches exit nonzero. Set
`QUREDDY_KEEP_SMOKE_ARTIFACTS=1` to retain the report directory printed at exit.

### Check field loss across reports

Generate a standard bundle with `--output-dir`, adding `--format nuclei`,
`--format sarif` and `--format ocsf`. Keep ordinary run IDs. Then run
`bash scripts/check-report-parity.sh BUNDLE [BUNDLE ...]`. Each line reports
one scan and counts missing or changed fields against its own `scan.json`.
The check compares finding IDs, evidence links and selected cryptographic
fields in JSONL, CSV, Nuclei, SARIF and OCSF. CSV has no nested DKIM object.
For DNS and email it also resolves CBOM evidence links and score sources.
It excludes Theia inventories, which contain no native findings.

This diagnostic exits 1 for differences, including known omissions, and 2
for invalid inputs. A zero exit covers the fields checked only.

## 7. Dependencies

Explain how a new runtime dependency meets the requirements of [Rule 13.1](coding-rules.md#section-13--dependencies).

- Replaces ≥ 50 lines of code we would have written
- Actively maintained (commit in last 12 months)
- License and distribution terms compatible with LicenseRef-QuReddy-1.0, with all upstream notices preserved
- Recognizable maintainer

GPL, AGPL, and LGPL dependencies do not meet the documented dependency policy.
Reviewers verify license compatibility before accepting a runtime dependency.
The Python package calls `ike-scan` as a separate executable. The Docker image
installs the operating system package and retains its copyright notice.

## 8. Security

If you find a vulnerability, **do not open a public issue.** See [`SECURITY.md`](../../SECURITY.md) for the disclosure process.

Insecure shortcuts are forbidden in PRs (Rule 26.13). If you need to disable TLS verification, log secrets, use `shell=True`, or take any other insecure shortcut, the PR will be rejected. The right answer is a captured fixture, list-form arguments, or hash-only logging.

## 9. Commits

Conventional Commits format:

```
<type>(<scope>): <subject>

<body>

<footer>
```

Types we use: `feat`, `fix`, `docs`, `test`, `refactor`, `build`, `ci`, `chore`, `perf`, `security`.

Examples:

- `feat(scanner): add TLS 1.3 hybrid probe`
- `fix(parser): reject ClientHello-only X25519MLKEM768`
- `docs(coding-rules): clarify retry allowlist`

## 10. License

Code changes require separate permission from the rights holders. Confirm
your authority and contribution terms with the maintainers before submitting
a patch. Every first-party source file must carry this SPDX identifier.

```python
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
```

`reuse lint` enforces this in CI.

## 11. Code of Conduct

See [`CODE_OF_CONDUCT.md`](../../CODE_OF_CONDUCT.md). Be respectful, assume good faith and focus on the code.

## 12. Maintainers

[`MAINTAINERS.md`](../../MAINTAINERS.md) identifies the current project maintainer and the
review and release responsibilities that require maintainer approval. The repository's
[`CODEOWNERS`](../../.github/CODEOWNERS) file routes changes to the maintainer automatically.

Contributors do not need package-publishing credentials. Maintainers review the
[local release evidence](release/local-release-gate.md) and authorize publication.
Verify the published files on the [releases page](https://github.com/BreachSAFE/qureddy/releases/latest).
