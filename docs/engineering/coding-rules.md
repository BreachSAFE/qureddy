# Coding Rules — BreachSAFE QuReddy

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

Use these rules for authorized changes to QuReddy. Start with the
[contribution policy](../../CONTRIBUTING.md) and [architecture](../explanation/architecture.md).
See the [code examples](examples.md) for short excerpts and the
[review process](review-process.md) for the evidence to include with a change.

## Contents

1. [Scope and Discipline](#section-1--scope-and-discipline)
2. [File and Function Size](#section-2--file-and-function-size)
3. [Naming](#section-3--naming)
4. [Type Hints and Static Typing](#section-4--type-hints-and-static-typing)
5. [Imports](#section-5--imports)
6. [Error Handling](#section-6--error-handling)
7. [Subprocess Discipline](#section-7--subprocess-discipline)
8. [Logging](#section-8--logging)
9. [Testing](#section-9--testing)
10. [Comments and Docstrings](#section-10--comments-and-docstrings)
11. [Output and CLI](#section-11--output-and-cli)
12. [Security Hygiene](#section-12--security-hygiene)
13. [Dependencies](#section-13--dependencies)
14. [Distribution and Platform Support](#section-14--distribution-and-platform-support)
15. [Uncertain behavior](#section-15--uncertain-behavior)
16. [Completion criteria](#section-16--completion-criteria)
17. [Scope exclusions](#section-17--scope-exclusions)
18. [Voice in Code](#section-18--voice-in-code)
19. [Reporting results](#section-19--reporting-results)
20. [Rule changes](#section-20--rule-changes)
21. [Hosted CI](#section-21--hosted-ci)
22. [Local quality gates](#section-22--local-quality-gates)
23. [Pre-commit Hooks](#section-23--pre-commit-hooks)
24. [Self-Scanning](#section-24--self-scanning)
25. [Documentation Link Discipline](#section-25--documentation-link-discipline)
26. [Security Bar](#section-26--security-bar-hard-merge-blockers)
27. [Branch Protection and Merge Hygiene](#section-27--branch-protection-and-merge-hygiene)
28. [Maintaining checks](#section-28--maintaining-checks)
29. [OpenSSF evidence](#section-29--openssf-evidence)

## Section 1 — Scope and Discipline

[![Separate unrelated work from the requested change. Keep mechanical formatting apart from behavior changes and review a focused diff with its tests.](../diagrams/engineering/scope-a-change.svg)](../diagrams/engineering/scope-a-change.svg)

<details>
<summary>Decide what belongs in one pull request</summary>

```mermaid
flowchart TD
    accTitle: Decide what belongs in one pull request
    accDescr: Separate unrelated work from the requested change. Keep mechanical formatting apart from behavior changes and review a focused diff with its tests.
    Change["Proposed edit"]:::focus --> Needed{"Required for this task?"}
    Needed -->|No| Followup["Record a follow-up"]
    Needed -->|Yes| Kind{"Formatting only?"}
    Kind -->|Yes| Style["Separate formatting change"]
    Kind -->|No| Scope["Smallest change with tests"]
    Scope --> Diff["Review one behavior change"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

**Rule 1.1 — Keep the change in scope.** Build only what the task requests.
Preserve unrelated work.

**Rule 1.2 — Make the smallest change that meets the requirement.** Introduce
a helper or abstraction when the current code needs it.

**Rule 1.3 — Address one concern per pull request.** Separate independent
features, fixes and refactors.

**Rule 1.4 — Record unrelated issues separately.** Link follow-up work
from the pull request. For a deferred code change, follow Rule 10.4.

**Rule 1.5 — Separate mechanical formatting from behavior changes.**
Keep broad formatting changes in their own pull request.

## Section 2 — File and Function Size

**Rules 2.1, 2.2 and 2.5 — Check the resulting size.** Run `just size`.
The [size checker](../../scripts/check_size_policy.py) examines Python
files under `src/qureddy/`. It counts nonblank lines and excludes the
measured file, function or class's own docstring. A module count still
includes the docstrings of functions and classes inside it.

| Scope | Review guidance | Checker warning starts at | Fails above |
| --- | --- | ---: | ---: |
| Function or method | Aim for 30 lines | None | 50 |
| File | Aim for 300 lines | 300 | 400 |
| Class | Review responsibilities | 100 | 200 |

**Rule 2.2.1 — Review files and functions near the limit.** Examine the
resulting size after the change. The [PR template](../../.github/PULL_REQUEST_TEMPLATE.md)
asks for linked follow-ups for files at 320–400 lines and functions at
31–50 lines. These are review prompts. The
[file-size workflow](../../.github/workflows/file-size-gate.yml) runs
the checker above and cannot waive a failure based on PR text. Apply the
same review to test files, which the source checker excludes.

**Rule 2.3 — Give each module one responsibility.** For example, keep TLS
[parsing](../../src/qureddy/scanners/tls/parse.py) separate from
[OpenSSL execution](../../src/qureddy/scanners/tls/openssl_probe/executor.py).

**Rule 2.4 — Name modules for their responsibility.** Avoid `utils.py`,
`common.py` and `helpers.py`. Put shared code next to the behavior it owns.

## Section 3 — Naming

**Rule 3.1 — Use names that describe the domain.** Prefer `parse_certificate_chain`
and `TLSEvidence`.

**Rule 3.2 — Spell out unfamiliar abbreviations.** Established protocol
and format names such as TLS, SNI, DNS, PEM and CBOM are appropriate.
Short local names are fine in a narrow scope.

**Rule 3.3 — Use lowercase singular module names in snake case.**
For example, put `scanner.py` inside a scanner package.

**Rule 3.4 — Use CapWords for classes.** Examples include `TLSScanner`
and `ScanTarget`.

**Rule 3.5 — Use UPPER_SNAKE_CASE for module constants.** Include units
where relevant, as in `DEFAULT_TIMEOUT_SECONDS`.

**Rule 3.6 — Name Booleans as predicates.** Use forms such as
`is_supported`, `has_hybrid_pq` and `should_redact`.

**Rule 3.7 — Keep vendor details in the adapter.** Name core abstractions
for the evidence they represent unless a type is vendor-specific.

## Section 4 — Type Hints and Static Typing

**Rule 4.1 — Type every public parameter and return value.** Keep the
signature and the docstring's description of behavior in sync.

**Rule 4.2 — Pass strict mypy.** Each `# type: ignore` needs an error
code and an explanation.

**Rule 4.3 — Use `from __future__ import annotations`** after the
module docstring.

**Rule 4.4 — Prefer specific types.** Explain any necessary use of `Any`.

**Rule 4.5 — Choose types that enforce the contract.** Use Pydantic
models for structured data, enums for fixed vocabularies and `pathlib.Path`
for filesystem paths.

**Rule 4.6 — Prefer `tuple[X, ...]` for fixed collections.** Use lists
when mutation is required.

**Rule 4.7 — Freeze models by default.** Use `ConfigDict(frozen=True,
extra="forbid")` unless there is a specific reason to allow mutation.
Reject unknown configuration fields at trust boundaries.

**Rule 4.8 — Use timezone-aware UTC datetimes.** For example, obtain
the current time with `datetime.now(UTC)`.

## Section 5 — Imports

**Rule 5.1 — Put imports at the top of the module.** Explain any
necessary lazy import.

**Rule 5.2 — Separate import groups with blank lines.** Order them as
standard library, third-party packages and QuReddy modules. Use Ruff
to check the order.

**Rule 5.3 — Use absolute imports.** For example, use
`from qureddy.core.models import ScanResult`.

**Rule 5.4 — Avoid wildcard imports.** Name each symbol explicitly.

**Rule 5.5 — Reserve re-exports for public APIs.** Keep internal imports
close to their defining module.

**Rule 5.6 — Read environment settings at the boundary.** Pass typed values
to the domain layer. See how the [CLI environment helper](../../src/qureddy/cli/_environment.py)
passes the internal-target setting to the parser.

## Section 6 — Error Handling

**Rule 6.1 — Use specific domain errors.** Reuse the
[exception hierarchy](../../src/qureddy/core/errors.py). Represent
observed TLS connection and handshake failures with
`FailureCategory` on the result so downstream reports retain the evidence.

**Rule 6.2 — Never swallow a failure silently.** Handle it, transform it
or propagate it. Document why any deliberate suppression is safe.

**Rule 6.3 — Catch the narrowest applicable exception.** A malformed
port can raise `ValueError`. Translate it to `TargetParseError` at the
[target parser](../../src/qureddy/core/targets.py).

**Rule 6.4 — Preserve the cause.** Use `raise ... from exc` when
translating exceptions. Use `from None` only when the cause adds no
useful information.

**Rule 6.5 — Keep broad exception handling at the CLI boundary.**
The [execution helper](../../src/qureddy/cli/_execute.py) handles
local OpenSSL errors before the broader `QureddyError` case. The
[entry point](../../src/qureddy/cli/main.py) handles unexpected exceptions.

**Rule 6.6 — Report a failure once.** Let the caller log a propagated
exception unless the lower layer has additional context that would
otherwise be lost.

## Section 7 — Subprocess Discipline

**Rule 7.1 — Route TLS subprocesses through one executor.** Under
`src/qureddy/scanners/tls/` only the
[OpenSSL executor](../../src/qureddy/scanners/tls/openssl_probe/executor.py)
may launch subprocesses. `run_openssl` returns an `OpenSSLOutcome`.
Use `raise_for_launch` for missing or unlaunchable tools and handle timeouts
and nonzero exits according to the caller's role. The
[boundary check](../../scripts/check_openssl_boundary.py) runs in CI and
the release gate. Give other external tools their own adapters.

**Rule 7.2 — Prefer `subprocess.run`.** Do not use `os.system`.
Document why a streaming adapter needs `Popen`.

**Rule 7.3 — Pass validated arguments as a list.** Keep `shell=False`.

**Rule 7.4 — Set an explicit timeout.** Use the limit for the operation.
The [TLS timeout](../../src/qureddy/scanners/tls/openssl_probe/_constants.py)
applies to each probe separately.

**Rule 7.5 — Capture both output streams.** A tool can report evidence
and errors on different streams.

**Rule 7.6 — Inspect the return code.** Use `check=False` where the
adapter needs to classify outcomes and preserve partial evidence.
A timeout can leave `returncode` unset.

**Rule 7.7 — Keep raw output out of new logs.** Use a digest to correlate
records where appropriate. Store only reviewed, sanitized fixtures.

## Section 8 — Logging

**Rule 8.1 — Use the shared logger.** Call `get_logger(__name__)` from
[core.logging](../../src/qureddy/core/logging.py).

**Rule 8.2 — Separate diagnostics and reports.** Logs go to stderr by
default or to the requested log file. Keep stdout available for results.

**Rule 8.3 — Log structured events.** Use a stable event name with named
fields, as in the [logging example](examples.md#4-structured-logging).

**Rule 8.4 — Choose the level by consequence.** Use DEBUG for diagnostic
detail, INFO for milestones, WARNING for recoverable problems and ERROR
for failures. Keep CRITICAL out of normal operation.

**Rule 8.5 — Never log secrets or full transcripts.** Exclude keys,
credentials, tokens, PEM bodies, traces and complete subprocess output.
The current [TLS debug logger](../../src/qureddy/scanners/tls/openssl_probe/_logging.py)
can include both raw streams in `subprocess.complete`. Treat debug captures
as sensitive and redact them before sharing.

**Rule 8.6 — Record subprocess context safely.** Capture the attempt,
timeout and redacted invocation at launch. Include the return code and
duration at completion. TLS probe lifecycle events use DEBUG.

**Rule 8.7 — Keep `print()` out of library code.** Return typed values or
raise a specific exception. Let the CLI and output adapters write reports.

## Section 9 — Testing

**Rule 9.1 — Test nontrivial behavior.** Cover branches, loops, parsing
and classification. Simple getters and data classes can be covered
through their callers.

**Rule 9.2 — Use real fixtures.** Prefer reviewed captures under
[tests/fixtures](../../tests/fixtures/). Explain why synthetic input
is necessary when a suitable capture is unavailable.

**Rule 9.3 — Keep tests discoverable.** Do not hide regressions behind
unconditional skips or marker exclusions. The default pytest invocation
collects under `tests/`. The CI unit jobs and local release gate explicitly
exclude `tests/live/` and `tests/ike_lab/`. Record omissions and skips.

**Rule 9.4 — Separate live evidence.** Default pytest and `just gates`
can contact public targets. Use them only with intentional, authorized
network access. `just test-live` selects
[public TLS tests](../../tests/live/test_live_targets.py), a subset
of the live suite. `just test-ike-live` selects the
[IKE lab](../../tests/ike_lab/test_live_ike.py), which can skip cases
when the executable or authorized responder is unavailable.

**Rule 9.5 — Review retries.** The [pytest configuration](../../pyproject.toml)
allows up to three reruns after the initial attempt, with a one-second
delay. Use `--reruns=0` to investigate first-attempt failures.

**Rule 9.6 — Make unit tests repeatable.** Control clocks, randomness
and environment settings. Avoid dependencies on test order.

**Rule 9.7 — Check one concept per test.** Multiple assertions can
describe the same normalized target or failure.

**Rule 9.8 — Give tests descriptive names.** Name the input and expected
behavior, as in `test_bare_hostname_uses_default_port`.

**Rule 9.9 — Parameterize related cases.** Separate successful inputs
from invalid inputs when the expected behavior differs.

**Rule 9.10 — Exercise the code under test.** Substitute dependencies
such as process or file I/O where needed.

**Rule 9.11 — Meet both coverage requirements.** The unit and release
gates require 90% coverage with branch measurement enabled. The
[changed-line job](../../.github/workflows/quality-gates.yml) separately
requires 100% of measured changed lines.

**Rule 9.12 — Cover errors and limits.** Exercise successful behavior,
documented exceptions, empty inputs and boundary values.

## Section 10 — Comments and Docstrings

**Rule 10.1 — Every public class and function has a docstring.**
Use Google style. Document intent and observable behavior. Include Args,
Returns and Raises sections when they add information beyond the signature.

**Rule 10.1.1 — Preserve context for reviewers and future agents.**
Explain the trade-off, invariant, responsible layer and consumers where
relevant. Describe how to interpret absence, uncertainty, timeout or
rejection. Preserve security and provenance constraints, compatibility
limits, temporary transitions and the regression a test guards against.
Keep the rationale beside the code that depends on it.

**Rule 10.2 — Explain the reason for a decision.** For example, the
[output writer](../../src/qureddy/cli/_render.py) stages a file beside
its destination so a rendering failure cannot truncate an earlier report.

```python
# Keep the previous report until the replacement has rendered successfully.
_commit_output(output_stream)
```

**Rule 10.2.1 — Explain the contract at the narrowest useful layer.**
Module docstrings explain ownership and source boundaries. Public docstrings
explain the callable contract. Inline comments explain a non-obvious branch,
ordering rule, security decision, compatibility constraint or test seam.
Link to a design decision and summarize only the local consequence.

**Rule 10.2.2 — Make claims checkable.** Link standards, issues or source
artifacts for externally derived claims. Name the schema, version or tool
behavior when compatibility depends on it. Verify claims about safeguards
against the implementation.

**Rule 10.2.3 — Update comments with behavior.** Correct or delete stale
comments in the same change. Avoid line numbers, blame, speculative promises
and descriptions that just paraphrase the next statement.

**Rule 10.2.4 — Explain the failure a test covers.** Identify the input,
boundary, expected contract and regression risk. Describe only the paths
the test exercises.

**Rule 10.3 — Delete commented-out code.**

**Rule 10.4 — Track deferred work.** A `# TODO(reason): description`
needs an owner and a linked issue.

**Rule 10.5 — Use diagrams to explain ownership or data flow.**
Label every branch. Avoid decorative banners.

**Rule 10.5.1 — Include a useful diagram for each new or modified source file.**
Show its role, inputs, outputs and key boundaries in the module docstring
or nearest source-level documentation. Use a tree for ownership, a flow
for control or data, a state map for a lifecycle or a table for mappings.

**Rule 10.5.2 — Revisit diagrams during fixes and cleanup.** Compare the
implementation, comments and diagram before approval. Update stale
ownership, flow, invariants, failure semantics and test intent together.

**Rule 10.6 — Avoid repeating type hints in docstrings.**

**Rule 10.7 — Explain suppressions.** Include the specific code and
reason for a `# noqa`. Explain the scope and reason for `# fmt: off`.

## Section 11 — Output and CLI

**Rules 11.1–11.3 — Preserve the public CLI contract.** Keep library code
free of `print()`. Check stdout, stderr and process status separately.
Follow the [CLI rules](cli-design-rules.md) and
[exit-code reference](../reference/exit-codes.md). A successful command
can report high-severity findings or incomplete coverage. QuReddy has
no severity-based exit code.

**Rule 11.4 — Treat JSON as a public API.** Preserve field names,
types and meanings. Removing or renaming fields requires a schema version
change. Update the [JSON reference](../reference/json-schema.md)
alongside the model and examples.

**Rule 11.5 — Use the [native renderer](../../src/qureddy/output/json.py).**
It serializes the ordered result with `model_dump(mode="json")` and
applies the finding identity rules.

**Rule 11.6 — Preserve defined ordering and identity.** Keep evidence in
the order the format requires. Ordinary reports include run-specific
values. Test reproducibility against the
[deterministic CBOM contract](../reference/cbom.md).

## Section 12 — Security Hygiene

**Rule 12.1 — Preserve TLS verification in trusted connections.**
Keep observations about a scanned endpoint separate from claims that
a peer's identity is verified. Follow the
[threat model](../explanation/threat-model.md).

**Rule 12.2 — Validate paths at the boundary.** Resolve user-supplied
paths, enforce any permitted root and protect input files from replacement
through aliases. See [output validation](../../src/qureddy/cli/_render.py).

**Rule 12.3 — Use `secrets` for security-sensitive randomness.**

**Rule 12.4 — Treat external data as untrusted.** Never apply `eval`,
`exec` or `pickle.loads` to it.

**Rule 12.5 — Redact sensitive data at the boundary.** Test both
diagnostic and report paths.

**Rule 12.6 — Clean up resources.** Use context managers or explicit
cleanup for files, temporary directories and subprocesses.

**Rule 12.7 — Avoid mutable global state.** Keep run-specific values
in the context of that run.

## Section 13 — Dependencies

**Rule 13.1 — Justify each new runtime dependency.** Record the code it
replaces (at least 50 lines), a maintenance commit in the last year, the
recognized maintainer or organization and a review of distribution terms.
Preserve upstream notices.

**Rule 13.2 — Commit and review dependency updates in `uv.lock`.**

**Rule 13.3 — Apply the [dependency policy](development.md#7-dependencies).**
It excludes GPL, AGPL and LGPL Python runtime dependencies. License
compatibility requires review. REUSE checks metadata and cannot decide
compatibility.

**Rule 13.4 — Prefer the standard library** when it meets the requirement.

## Section 14 — Distribution and Platform Support

Use stable Python matching [`requires-python`](../../pyproject.toml).
For reproducible checks, use the CPython interpreter specified in
[`just release-gate`](../../justfile). Follow the [installation guide](../how-to/install.md) for
runtime dependencies and the [Docker guide](../how-to/docker.md) for
the image. Use `pathlib.Path` and the appropriate tool resolver for each
command. Avoid hardcoded host paths.

The [package](../../.github/workflows/release.yml) and
[container](../../.github/workflows/container.yml) workflows build and
publish separately. TestPyPI is the only configured Python release index.
Verify each distribution against its own evidence. See
[hosted CI](#section-21--hosted-ci) for platform coverage.

## Section 15 — Uncertain behavior

Check the relevant implementation and tests before relying on a name,
default or behavior. Identify unresolved assumptions and their impact
in the pull request.

## Section 16 — Completion criteria

Demonstrate the requested behavior and its failure paths. Update affected
documentation and add a [changelog entry](../../CHANGELOG.md#unreleased)
for user-visible changes. Complete the [review process](review-process.md)
and record any outstanding checks or exceptions.

## Section 17 — Scope exclusions

Avoid speculative abstractions, unused boilerplate and unrelated file
moves. Keep library APIs explicit and command entry points in the CLI.
Use metaclasses, decorators and complex inheritance only when the
requirement calls for them.

## Section 18 — Voice in Code

Write plain English in comments and docstrings. Avoid marketing language,
em dashes, emoji and decorative banners in source files.

## Section 19 — Reporting results

Record commands, exit codes and the scope of the evidence. Distinguish
a failed check from a check that never ran. Include the reason for each
`NOT RUN` item. Agents follow the [repository handoff format](../../AGENTS.md#handoff-format).

## Section 20 — Rule changes

Propose changes to these rules in a pull request with supporting evidence.
Follow the existing rule pending review. For an urgent exception, link
the issue and record `ANTIPATTERN ACCEPTED: <rule>, because <reason>`.
A note cannot override an automated check. Security exceptions also
follow Rule 26.12.

## Section 21 — Hosted CI

The [CI workflow](../../.github/workflows/ci.yml) defines seven phases.
The build follows integration directly. The live jobs and their audit
run only on a schedule or manual dispatch.

| Job | Platform | Scope |
| --- | --- | --- |
| Phase 1 | Linux and macOS | Provenance, OpenSSL boundary, Ruff, strict mypy, Bandit, dependency audit, deptry and REUSE. Linux also runs Gitleaks. |
| Phase 2 | Linux and macOS | Unit suite with the exclusions and coverage threshold in [Section 9](#section-9--testing). |
| Phase 2 IKE | Windows | `tests/test_ike_*.py` only. |
| Phase 3 | Linux and macOS | OpenSSL integration against the workflow's verified build. |
| Phase 6 | Linux | Build distributions and audit exported runtime dependencies. |
| CBOM conformance | Linux | Validate the installed wheel's [final CBOM bytes](cbom-conformance.md). |
| Packaging | Linux | Build, inspect archives, verify hashes and audit installed runtime dependencies. |
| Clean install | Linux, macOS and Windows | Verify package hashes, install wheel and source archive, exercise pipx and check installed CLI behavior. |

The [release-gate workflow](../../.github/workflows/release-gate.yml)
runs independently on Linux and macOS. Review the separate
[quality checks](../../.github/workflows/quality-gates.yml),
[CodeQL](../../.github/workflows/codeql.yml) and any applicable
[duplicate-code](../../.github/workflows/duplicate-code.yml) and
[container](../../.github/workflows/container.yml) jobs. A workflow file
describes scheduled work. Check GitHub for the actual run and enforcement.

## Section 22 — Local quality gates

After [development setup](development.md#3-set-up-a-development-environment),
use the [justfile](../../justfile) from the repository root. Only run
commands that contact live targets when that access is authorized.

| Command | Scope |
| --- | --- |
| `just test-unit` | Coverage run excluding public live and IKE lab suites. |
| `just gates` | Ruff, strict mypy, size, complexity, default pytest including live tests, Bandit, pip-audit, deptry and REUSE. |
| `just openssl-boundary` | Check TLS subprocess ownership. |
| `just secrets` | Run an installed Gitleaks against Git history or TruffleHog against the filesystem. These have different coverage. |
| `just release-gate` | Use the [clean-checkout procedure](release/local-release-gate.md) to build, inspect and install one candidate artifact set. |

These commands exit nonzero on failure. Record which checks actually ran
before a failure stopped the sequence. Hooks and documentation checks
have separate targets.

## Section 23 — Pre-commit Hooks

Install the [pinned hooks](../../.pre-commit-config.yaml) once with
`uv run --locked pre-commit install`. Use `just hooks` for all files.
Ruff and whitespace hooks can edit files. Inspect those edits and rerun
the hooks. The separate `just typecheck` target runs strict mypy.
Review pin changes in a pull request.

## Section 24 — Self-Scanning

In hosted CI, phase 4 runs the public TLS tests on Linux and macOS.
Phase 5 collects TLS and SSH reports on Linux. Phase 7 uses the
[artifact audit](../../scripts/audit_phase.py) to examine coverage,
test reports, self-scan targets, expected statuses and distribution
files. These scheduled or manually requested jobs are advisory for
pull requests. A completed scan can still contain findings.

For scanner or output changes, follow the
[output verification procedure](../../AGENTS.md#output-conformance)
when authorized network access is available. Keep the CLI exit code
for each target and the validation result for its bundle. A skipped
live check remains open.

Document accepted findings as
`SELF-SCAN ACCEPTED: <finding>, because <reason>, expires <date or issue>`
and obtain reviewer approval. Review expiration explicitly before release.

## Section 25 — Documentation Link Discipline

Verify changed links and case-sensitive anchors, including release notes.
Run `just docs` with npm available for the
[contents and local anchor checker](../../scripts/check_docs.py) and
Markdown lint. Install Lychee and use `just docs-links` for a separate
manual link check with network access. Review the accepted HTTP statuses
in the [justfile](../../justfile) before reporting external availability.

Remove broken badges. Link status claims to current provider evidence
and recheck release notes before tagging.

## Section 26 — Security Bar (Hard Merge Blockers)

Apply the following rules in review. The
[threat model](../explanation/threat-model.md) identifies the trust
boundaries for each scanner.

| Rule | Block the change if it introduces |
| --- | --- |
| 26.1 | Disabled TLS verification where the client must authenticate a peer. |
| 26.2 | Shell execution with `shell=True`. |
| 26.3 | Secret, credential, private key, PEM body or raw transcript logging. |
| 26.4 | Evaluation or unsafe deserialization of untrusted input. |
| 26.5 | Unvalidated user paths or missing checks against a required root. |
| 26.6 | Network or subprocess calls without timeouts. |
| 26.7 | Suppression of security failures, including failed verification, parsing or capability checks. |
| 26.8 | Predictable randomness for security-sensitive values. |
| 26.9 | Silent acceptance of unknown configuration fields at trust boundaries. |
| 26.10 | Changes to findings, severity or supporting evidence without focused tests. |

**Rule 26.11 — Document security-sensitive changes.** Include tests for
unsafe inputs, sanitized secret-scan results and Bandit results at the
medium threshold. Review vulnerabilities and license compatibility for
dependency changes. Explain any residual risk.

**Rule 26.12 — Track reviewed, time-bounded security exceptions.** Record
`SECURITY EXCEPTION ACCEPTED: <rule>, because <reason>, expires <date or issue>`
in the PR and maintain the exception record described in the
[PR template](../../.github/PULL_REQUEST_TEMPLATE.md).

**Rule 26.13 — Refuse insecure shortcuts.** Preserve verification,
argument handling and redaction even for temporary workarounds.

**Rule 26.14 — Follow [SECURITY.md](../../SECURITY.md)** for private
disclosure, contacts and response targets.

**Rule 26.15 — Separate observed algorithms from security choices.**
Use FIPS-aligned primitives where applicable. Limit SHA-1 to documented
legacy compatibility checks and MD5 to documented non-security checksums.
Do not select RSA below 2048 bits for security operations. Use random
IVs of at least 96 bits for AES-GCM.

## Section 27 — Branch Protection and Merge Hygiene

**Rule 27.1 — Verify protection on `main`.** Check the active GitHub
ruleset and required status checks before merging or releasing and
after repository settings change. These are review requirements.
Workflow definitions alone cannot establish enforcement.

1. Confirm a pull request, current base, required approvals, resolved
   conversations, linear history and restrictions on force pushes and
   deletions.
2. Check the latest candidate against the applicable
   [CI matrix](#section-21--hosted-ci), Linux and macOS release gates,
   MAX quality checks, changed-line coverage and CodeQL. Check for
   unreported jobs and bypass actors.
3. Confirm approval and any re-review required below. If protection is
   absent, restore it before release. Do not substitute a direct push or
   an administrator merge.

**Rule 27.2 — Keep a pull request record for every change.** Direct pushes
to `main` are forbidden. Follow the [review process](review-process.md).

**Rule 27.2a — Do not stack pull requests.** Branch from current `main`.
Never depend on an unmerged change. Merge one candidate at a time, verify
`main` and rebase the next candidate before merging it.

**Rule 27.3 — Squash by default.** Use a
[Conventional Commit](development.md#9-commits) for the merge.

**Rule 27.4 — Obtain review.** Follow the
[maintainer policy](../../MAINTAINERS.md#review-and-release-authority)
and the active approval rules. Retain the review record even for solo
work. An author who performs the merge still needs all required approvals.
Self-review cannot satisfy an independent approval requirement.

**Rule 27.5 — Restrict and document emergency changes.** During an active
security incident or hosted outage, the maintainer may temporarily
change a ruleset only after the same commit passes the complete local
release gate. Record the reason, manifest digest and follow-up in an
issue or private security advisory as appropriate. Restore the ruleset
and pass normal protected checks before any package release.

**Rule 27.6 — Refresh sensitive reviews.** Re-review the updated candidate
after changes to workflows, packaging, release scripts, dependency locks
or security policy. Verify whether GitHub dismissed stale approvals.

**Rule 27.7 — Prune merged branches.** Flag open branches after 30 days
of inactivity for review or deletion.

## Section 28 — Maintaining checks

Require actionable output from new CI jobs. Investigate unreliable tests,
slow checks and coverage gaps. Keep thresholds intact and review workflow
changes with the same care as source changes.

## Section 29 — OpenSSF evidence

The [Scorecard workflow](../../.github/workflows/scorecard.yml) runs
weekly, on branch protection events and by manual dispatch. Verify the
result for the relevant run. Follow the [repository evidence guide](release/oss-standards.md)
before reporting a badge or signing status.
