# Contributing to QuReddy

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="docs/images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](README.md) › [Documentation](docs/README.md) › [Contributors](docs/contributors/README.md)

[![Issue tracker](https://img.shields.io/badge/feedback-GitHub%20Issues-blue?style=flat-square)](https://github.com/BreachSAFE/qureddy/issues)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-FE5196?style=flat-square&logo=conventionalcommits&logoColor=white)](https://www.conventionalcommits.org)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-D7FF64?style=flat-square&logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![Type Checked: mypy strict](https://img.shields.io/badge/type%20check-mypy%20strict-blue?style=flat-square)](https://mypy-lang.org/)
[![Coverage threshold of 90%](https://img.shields.io/badge/coverage%20threshold-90%25-blue?style=flat-square)](pyproject.toml)
[![QuReddy Use and Sharing License 1.0](https://img.shields.io/badge/license-QuReddy%201.0-blue?style=flat-square)](LICENSE)

Use [GitHub Issues](https://github.com/BreachSAFE/qureddy/issues) for feedback,
documentation corrections and reproducible bug reports. Follow [SECURITY.md](SECURITY.md)
for private security reports. The [license](LICENSE) permits unmodified use and
sharing. The development and pull request steps below apply to maintainers
and contributors with separate permission to make changes.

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

Read these in order:

1. [`README.md`](README.md); what QuReddy is and what state it's in.
2. [`docs/explanation/architecture.md`](docs/explanation/architecture.md); project orientation and settled architecture.
3. [`docs/contributors/coding-rules.md`](docs/contributors/coding-rules.md); engineering standards. **Source of truth.** Read fully before writing code.
4. [`docs/contributors/examples.md`](docs/contributors/examples.md); good-vs-bad code patterns. Read before writing the first file in a new module.
5. [`MAINTAINERS.md`](MAINTAINERS.md); review and release authority.

```mermaid
flowchart TD
    accTitle: Choose the right channel to contribute
    accDescr: Use private reporting for security concerns. Submit reproducible bugs and documentation feedback through issues. Follow the development workflow for authorized code changes.
    Proposal{"What are you sharing?"}:::focus
    Proposal -->|Security concern| Private["Private security report"]:::result
    Proposal -->|Bug or correction| Issue["GitHub issue"]:::result
    Proposal -->|Authorized change| Work["Development workflow"]
    Work --> Review["Pull request and review"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## 2. Project state

The [scan reference](docs/reference/cli.md#2-qureddy-scan) covers the nine
commands. TLS, SSH, IKE, certificate, wallet, DNS and email scans produce
a shared [scan result](docs/architecture/data-model.md). Directory and
image scans return a CycloneDX inventory from Theia.

For a reporting issue, identify the first missing observation, decision or
output field. Use the [milestone guide](docs/reference/milestones.md)
to find related work before filing a new issue.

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
uv sync --locked --python 3.15 --extra dev

# Install pre-commit hooks (one-time, per docs/contributors/coding-rules.md §23)
uv run --locked pre-commit install

# Verify
uv run --locked qureddy --help
just gates               # runs the full Tier 1 gate suite
just hooks               # runs pre-commit hooks against all files (CI-equivalent local check)
```

You also need OpenSSL 3.5.x LTS (minimum 3.5.8) on your `PATH` for the TLS scanner to work end-to-end:

- macOS: `brew install openssl@3.5` (the OpenSSL 3.5 LTS line)
- Linux: use a supported vendor build or the official OpenSSL source
- Windows: install a trusted OpenSSL 3.5.x LTS (minimum 3.5.8) build and set its path

QuReddy's capability check exits 3 with a clear message when OpenSSL is missing or too old.

For a native installation, install stock `ike-scan` separately to collect live IKE evidence.
The [container](Dockerfile) includes the executable. QuReddy invokes it as a subprocess.
Use `just test-ike-live` with `QUREDDY_IKE_LIVE_TARGET` set to an authorized compatible responder.

## 4. Workflow

1. **Open an issue first** for non-trivial changes. We will tell you if it's in scope for the current milestone before you write code.
2. **Branch from `main`**. Branch naming: `<type>/<short-description>` (e.g., `feat/cert-scanner`, `fix/openssl-version-parse`).
3. **One thing per PR.** Per Rule 1.3 in CODING_RULES, do not bundle a refactor with a feature with a bug fix. If your PR description splits into "Part 1" and "Part 2," it should be two PRs.
4. **Do not stack production PRs.** Follow [coding-rules Rule 27.2a](docs/contributors/coding-rules.md#section-27--branch-protection-and-merge-hygiene): branch from the latest `main`, never another open PR; merge one candidate, verify `main`, then rebase the next candidate.
5. **Run the gates locally** before pushing:

   ```
   just gates
   ```

6. **Open a PR.** Fill out the PR template. The audit checklist is non-negotiable.
7. **Review the diff.** Record the checks and results in the [PR template](.github/PULL_REQUEST_TEMPLATE.md).
8. **Verify platform coverage.** Check the [workflow matrix](.github/workflows/ci.yml) for the affected jobs. Report the operating systems you tested and identify any checks that did not run.
9. **Squash-and-merge** is the default merge strategy.

Before release work, run the repository-owned local gate:

```bash
just release-gate
```

The gate builds and audits exact wheel and source distribution bytes. See the
[local release gate](docs/contributors/local-release-gate.md).

## 5. Coding style

Read `docs/contributors/coding-rules.md` and `docs/contributors/examples.md`. The short version:

- Python 3.15 or newer, typed (`mypy --strict`), formatted (`ruff format`), linted (`ruff check`)
- Functions ≤ 30 lines normal, 50 ceiling
- Files ≤ 300 lines normal, 400 ceiling
- Classes ≤ 200 lines
- Pydantic models frozen by default with `extra="forbid"`
- `tuple[X, ...]` over `list[X]` unless mutation is required
- Specific exceptions, not bare `except` or broad `except Exception`
- Subprocess: list-form args, explicit `timeout`, `shell=False`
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

`just gates` includes `just test`. See the [recipes](justfile) for the commands
and the [review process](docs/contributors/review-process.md) for reporting retries.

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

Use Bash, jq 1.6+, Ruby with CSV and JSON, and GNU `timeout` or `gtimeout`.
Certificate and TLS tests need the supported OpenSSL 3.5.x. Set
`QUREDDY_OPENSSL` to its absolute path if needed. TLS and wallet tests need
`lsof`. The wallet test also needs curl and Foundry Anvil (tested with 1.7.1).
Set `ANVIL_BIN` to the executable path if Anvil is outside `PATH`.

Run `theia` separately with OpenSSL, cbomkit-theia, the CycloneDX CLI, curl,
and a local Docker daemon with `registry:2` already available. Docker's image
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

Adding a runtime dependency requires PR justification per Rule 13.1:

- Replaces ≥ 50 lines of code we would have written
- Actively maintained (commit in last 12 months)
- License and distribution terms compatible with LicenseRef-QuReddy-1.0; preserve all upstream notices
- Recognizable maintainer

GPL, AGPL, and LGPL dependencies do not meet the documented dependency policy.
Reviewers verify license compatibility before accepting a runtime dependency;
the current CI does not automate that decision with `pip-licenses`.
The Python package calls `ike-scan` as a separate executable. The Docker image
installs the operating system package and retains its copyright notice.

## 8. Security

If you find a vulnerability, **do not open a public issue.** See [`SECURITY.md`](SECURITY.md) for the disclosure process.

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

See [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). The short version: be respectful, assume good faith, focus on the code.

## 12. Maintainers

[`MAINTAINERS.md`](MAINTAINERS.md) identifies the current project maintainer and the
review and release responsibilities that require maintainer approval. The repository's
[`CODEOWNERS`](.github/CODEOWNERS) file routes changes to the maintainer automatically.

Contributors do not need package-publishing credentials. Maintainers review the
[local release evidence](docs/contributors/local-release-gate.md) and authorize publication.
Verify the published files on the [releases page](https://github.com/BreachSAFE/qureddy/releases/latest).
