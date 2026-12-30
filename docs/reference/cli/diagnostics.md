<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Output streams and exit codes

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

Check the process status first. Use the report to decide whether the scan measured the required controls.

## Contents

1. [Standard output and errors](#standard-output-and-errors)
2. [Verbosity and diagnostics](#verbosity-and-diagnostics)
3. [Process status](#process-status)
4. [Interpreting success](#interpreting-success)

## Standard output and errors

A single machine format such as JSON or CBOM goes to stdout unless you
select a destination. Multiple formats and document reports go to files.
Diagnostics use stderr. At default verbosity, a successful JSON or CBOM
scan produces one parseable document with empty stderr.

A typed scan failure can still produce a report. A usage error can leave
stdout empty. Save the process exit status before parsing the report.

## Verbosity and diagnostics

| Flag | Effect |
| --- | --- |
| `-v`, `--v`, `--verbose` | INFO |
| `-vv`, `--vv` | DEBUG |
| `-vvv`, `--vvv` | DEBUG with extra Rich detail and tracebacks |
| `--json-logs` | Structured diagnostic logs |
| `-q`, `--quiet` | Suppress non-error logs on stderr |
| `--log PATH` | TLS only. Save INFO and above even with `-q`. Honors `--json-logs`. A bad path exits `4`. |

Repeat `--verbose` to increase detail. See [option availability](../cli.md#shared-scan-options).
Keep stderr separate for automation. Explicit verbosity can mix logs into
the JSON if the shell merges streams with `2>&1`.

## Process status

| Exit | Meaning | Next check |
| --- | --- | --- |
| `0` | Command succeeded | Review coverage, findings and assessment scope. |
| `2` | Target or collection failed | Read `summary.failure_category` and any partial report. |
| `3` | Required local tool unavailable or unusable | Inspect tool paths and versions. [Theia failures](artifacts.md#inventory-bytes-and-errors) exit `2`. |
| `4` | Usage, configuration or path error | Check arguments, permissions and output conflicts. |
| `70` | Internal, rendering or publication failure | Preserve sanitized diagnostics and inspect the destination. |

## Interpreting success

A failed signature, a silent IKE gateway and an ungraded snapshot can all
produce exit `0`. Severity thresholds belong in the consuming policy.
A live mail policy check with only BIMI available exits `2`, as can an
unavailable inbox or a failed SMTP connection. See the
[exit code guide](../exit-codes.md#2-the-codes) for examples.

[Failure categories](../failure-categories.md) · [JSON for CI](../../how-to/json-output-for-ci.md)
