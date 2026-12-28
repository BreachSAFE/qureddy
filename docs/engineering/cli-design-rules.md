<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# CLI design rules

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

Use these rules when changing command parsing, diagnostics or report
delivery. The [CLI reference](../reference/cli.md) lists each command's
options. The [exit codes](../reference/exit-codes.md) are part of the
public interface.

## Contents

1. [Commands and options](#1-commands-and-options)
2. [Typer and validation](#2-typer-and-validation)
3. [Output and exit status](#3-output-and-exit-status)
4. [Verbosity and errors](#4-verbosity-and-errors)

## 1. Commands and options

Keep scanning commands under `qureddy scan`. Give each scanner a name
that identifies its input. Use positional arguments for the input and
named options for settings such as `--sni`. Keep documented shortcuts
in the [root group](../../src/qureddy/cli/main.py) so they reach the
same parser as the explicit command.

- Give options descriptive long names. Reserve short forms for frequent
  operations, such as `-o` for `--output` where supported. The shared
  format selector is `--format`.
- Use presence flags for Boolean switches and document their defaults.
  Document ranges, units and conflicts in command help.
- Keep root help focused on discovery, group help on scanner selection
  and command help on valid inputs, examples and failure modes.
- Explicit `--help` and the root `--version` or `-V` write to stdout
  and exit `0`. Keep the version banner on one line. A version flag
  after a subcommand produces a root-level hint and exit `4`.

## 2. Typer and validation

Use `Annotated` to separate parameter types and Typer metadata.
Reuse [shared option declarations](../../src/qureddy/cli/_options.py)
such as `TargetArg`, `SniOpt` and `FormatOpt`. Set defaults on the command
signature. Extract a shared declaration when three or more commands need
the same option.

Declare numeric limits with Typer's `min` and `max`. Check combinations
before starting work. For example, `select_output` rejects `--output`
with `--output-dir` and handles repeated `--format` values. Keep text
that needs literal line breaks in the command's `epilog` using the
paragraph convention in the [TLS command](../../src/qureddy/cli/scan.py).

Keep the [installed entry point](../../pyproject.toml) at
`qureddy.cli:main`. The wrapper maps Click and Typer usage errors to
`4`, leaving `2` for collection failures. Use `typer.Exit` with the
[shared constants](../../src/qureddy/cli/_errors.py) inside commands.
An in-process call to `app` bypasses the wrapper.

## 3. Output and exit status

Send results to the selected destination. Keep logs and progress off
stdout. Use [structured logging](../../src/qureddy/core/logging.py)
for diagnostic events. Respect `NO_COLOR` for terminal output.

For native scans, pass one result to the [renderer](../../src/qureddy/cli/_render.py).
For [directories and images](../../src/qureddy/cli/artifact.py), preserve
Theia's CycloneDX inventory. Check the command's
[output contract](../reference/cli.md#10-output-formats) before adding
a format.

[![For a CLI test, capture standard output, standard error and the process exit status independently. Parse the report when expected, inspect diagnostics and compare the status with the documented code.](../diagrams/engineering/cli-outputs.svg)](../diagrams/engineering/cli-outputs.svg)

<details>
<summary>Test a JSON command through three separate outputs</summary>

```mermaid
flowchart TD
    accTitle: Test a JSON command through three separate outputs
    accDescr: For a CLI test, capture standard output, standard error and the process exit status independently. Parse the report when expected, inspect diagnostics and compare the status with the documented code.
    Command["CLI test with --format json"]:::focus
    Command --> Out["stdout"]
    Command --> Err["stderr"]
    Command --> Code["Exit status"]
    Out --> Parse["Check the expected document"]:::result
    Err --> Logs["Check diagnostics"]:::result
    Code --> Status["Check the documented code"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

Every output change needs a test that captures stdout, stderr and exit
status separately. A JSON failure report can accompany a nonzero exit.
Check the actual document and code. Where a failure report must survive
`2>&1`, exercise merged file descriptors in a subprocess as in the
[machine output tests](../../tests/test_cli/test_machine_output.py).

Propose new exit codes in an issue. Explain why the existing codes cannot
express the failure, document the compatibility impact and obtain
maintainer approval. Update the reference, tests and PR checklist together.

## 4. Verbosity and errors

On commands that accept `VerboseOpt`, verbosity is a counter. The
[CLI wrapper](../../src/qureddy/cli/main.py) normalizes double-dash
aliases before parsing. Repeating `--verbose` increments the same count.

| Level | Accepted forms | Effect without quiet mode |
| --- | --- | --- |
| 1 | `-v`, `--v` | INFO logs |
| 2 | `-vv`, `--vv` | DEBUG logs |
| 3 | `-vvv`, `--vvv` | DEBUG logs and additional Rich command detail where available |

For an unexpected exception at the top level, the wrapper exits `70`
and prints an explicit traceback to stderr at verbosity three or higher.
`--vvvv` and `--verbos` are usage errors. See the
[option tests](../../tests/test_cli/test_main.py) and
[error handling tests](../../tests/test_cli/test_execute.py).

The shared logging setup suppresses non-error logs for machine output
at verbosity zero. `--quiet` limits stderr logging to errors. An explicit
`--log` file captures INFO and above even in quiet mode. Treat DEBUG
logs as sensitive and redact them before sharing.
