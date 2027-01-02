# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Common dev commands. Run `just` to see the list. Run `just <task>` to invoke.
# Install just: https://github.com/casey/just

set shell := ["bash", "-cu"]

# Default: list available tasks.
default:
    @just --list

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

# Create the dev virtual environment with uv.
setup:
    uv sync --locked --extra dev

# Verify and import a signed catalog for a maintainer refresh, then build the package.
catalog-build bundle trusted_key approved_commit:
    uv run --locked python scripts/import_crypto_catalog.py -- {{quote(bundle)}} {{quote(trusted_key)}} {{quote(approved_commit)}}
    uv build

# Build the checkout's embedded template in the locked CLI environment.
report-tools:
    uv run --locked bash scripts/build-report-tools.sh

# ---------------------------------------------------------------------------
# Tier 1 quality gates (run on every code-touching task)
# ---------------------------------------------------------------------------

# Run the full Tier 1 gate suite.
gates: lint format-check typecheck size complexity test bandit pip-audit deptry reuse-lint

# Lint only.
lint:
    uv run --locked ruff check .

# Verify formatting (does NOT rewrite). Use `just format` for the rewrite.
format-check:
    uv run --locked ruff format --check .

# Rewrite formatting. Use only when explicitly doing a formatting-only task.
format:
    uv run --locked ruff format .

# Strict type check.
typecheck:
    uv run --locked mypy src/qureddy --strict

# Enforce source file, function, and class size ceilings.
size:
    uv run --locked python scripts/check_size_policy.py

# Match the CI cyclomatic-complexity ceiling locally.
complexity:
    uv run --locked xenon --max-absolute B --max-modules A --max-average A src/qureddy

# macOS exposes LibreSSL as /usr/bin/openssl. Give PATH-based tools the same
# OpenSSL directory QuReddy validated, scoped to the invoking recipe.
_resolve_openssl := "from qureddy.scanners.tls.openssl_probe import resolve_openssl_path; print(resolve_openssl_path(None))"
_openssl_runtime := 'openssl=$(uv run --locked python -c ' + quote(_resolve_openssl) + ') && ' \
    + 'export PATH="${openssl%/*}:$PATH" && [[ "$openssl" -ef "$(command -v openssl)" ]]'

# Run the test suite with coverage.
test: report-tools
    {{_openssl_runtime}} && uv run --locked pytest --cov=qureddy --cov-fail-under=90

# Run only hermetic tests (excludes network and local-lab suites).
test-unit: report-tools
    {{_openssl_runtime}} && uv run --locked pytest --ignore=tests/live --ignore=tests/ike_lab --cov=qureddy --cov-fail-under=90

# Replay the QuScore controls locally or collect JUnit results in Jenkins.
test-quscore:
    {{_openssl_runtime}} && uv run --locked --extra dev pytest --reruns=0 -q --tb=short tests/test_quscore*.py \
        --junitxml="${REPORT_DIR:-build/jenkins}/quscore.xml"

# Run only live tests (network required).
test-live:
    uv run --locked pytest tests/live/test_live_targets.py

# Run the opt-in IKE acceptance suite against an authorized local responder.
test-ike-live:
    uv run --locked pytest tests/ike_lab/test_live_ike.py

# Static security analysis.
bandit:
    uv run --locked bandit -r -ll src/qureddy scripts/

# Known vulnerable dependency scan.
pip-audit:
    uv run --locked pip-audit -r <(uv export --locked --no-dev --no-emit-project --format requirements.txt)

# Catch unused / missing dependencies.
deptry:
    uv run --locked deptry .

# Verify SPDX headers on all source files.
reuse-lint:
    uv run --locked reuse lint

# Verify that TLS OpenSSL subprocesses stay behind the single executor boundary.
openssl-boundary:
    uv run --locked python scripts/check_openssl_boundary.py

# Live verification scripts. These require the documented local network/runtime
# prerequisites and are intentionally not PR-blocking hosted jobs.
smoke-cbom-live:
    bash scripts/smoke_cbom_live.sh

smoke-tls-rich:
    bash scripts/smoke_tls_rich.sh

# Run the locked CLI with generated certificates, loopback TLS and disposable Anvil.
test-cli-regressions suite="all":
    bash scripts/test-cli-regressions.sh {{quote(suite)}}

starttls-matrix:
    bash scripts/run-starttls-matrix.sh

# Semgrep is report-only and runs in an isolated tool environment.
# It is deliberately outside the release/dev lock because Semgrep 1.171.0
# exact-pins a vulnerable MCP SDK that QuReddy does not use.
semgrep:
    uvx --from semgrep==1.171.0 semgrep scan --config auto .

# Run pre-commit hooks against all files (CI-equivalent local check).
hooks:
    uv run --locked pre-commit run --all-files

# Validate documentation structure and Markdown style locally. This target is
# intentionally local: QuReddy does not spend hosted-runner credits on docs.
docs:
    uv run --locked --extra dev python -m scripts.refresh_examples --check
    uv run --locked python scripts/check_docs.py
    npm exec --yes --package markdownlint-cli2@0.23.2 -- markdownlint-cli2

# Prepare the Docker Hub overview from README.md without publishing.
dockerhub-readme:
    mkdir -p dist/dockerhub
    uv run --locked python -m scripts.dockerhub_readme > dist/dockerhub/README.md

# Scan one loopback listener under three TLS policies, or reuse saved bundles.
[positional-arguments]
refresh-examples *args:
    uv run --locked --extra dev python -m scripts.refresh_examples "$@"

# Explicit manual release step. Publish only the overview and verify its public bytes.
publish-dockerhub-readme: dockerhub-readme
    docker-pushrm --file dist/dockerhub/README.md breachsafe/qureddy
    curl -fsSL --retry 2 https://hub.docker.com/v2/repositories/breachsafe/qureddy/ | jq -ej .full_description | cmp - dist/dockerhub/README.md

# Check external documentation links manually. Install Lychee first, for example
# with `brew install lychee` on macOS; external sites are not a PR-time gate.
docs-links:
    lychee --root-dir . --accept 200,206,429 --verbose --no-progress \
        "*.md" "docs/**/*.md" "tests/fixtures/**/*.md"

# Prove reproducible CBOM bytes are stable across host paths and Python hash
# seeds (#207/#196). Hermetic: no network, no cyclonedx-cli. The pinned
# independent-CLI cross-seed check runs inside the full `release-gate`.
cbom-determinism:
    uv run --locked pytest \
        tests/test_cbom_semantics.py::TestReproducibleHostPathCanonicalization -q

# Build and verify one release-candidate artifact set with local evidence.
release-gate:
    uv run --locked --python 3.15.3 python scripts/release_gate.py

# Secret scan. Requires gitleaks installed externally; falls back to trufflehog.
secrets:
    @if command -v gitleaks > /dev/null; then \
        gitleaks git --no-banner --log-opts=HEAD .; \
    elif command -v trufflehog > /dev/null; then \
        trufflehog filesystem --no-update .; \
    else \
        echo "neither gitleaks nor trufflehog installed; install one"; \
        exit 1; \
    fi

# ---------------------------------------------------------------------------
# Run the scanner.
# ---------------------------------------------------------------------------

# Scan a single TLS endpoint.
scan target:
    uv run --locked qureddy scan tls {{target}}

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

# Remove cache, build, and tooling artifacts.
clean:
    rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov dist build *.egg-info
    find . -type d -name __pycache__ -exec rm -rf {} +
