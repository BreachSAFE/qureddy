# Reference: Exit codes

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

Exit `0` means the command succeeded. Readiness can still be unknown
and findings can require action. Use the [code table](#2-the-codes)
to diagnose failures and the [JSON report](../how-to/json-output-for-ci.md#4-read-fields-with-jq)
to evaluate coverage and findings.

## Contents

1. [Applicability by scanner](#1-applicability-by-scanner)
2. [The codes](#2-the-codes)
3. [Why these values](#3-why-these-values)
4. [Worked examples](#4-worked-examples)
5. [Implementation note](#5-implementation-note)
6. [Related documentation](#6-related-documentation)

## 1. Applicability by scanner

| Scan | What can happen on exit `0` |
| --- | --- |
| Certificate | A chain can contain high-severity findings and have an `insufficient` grade. Check `findings[]` and `summary.quscore_reason`. |
| DNS | An incomplete DNS snapshot can leave the domain ungraded. Check `summary.quscore.gaps` for the missing controls. |
| [Live SMTP](cli/smtp.md#smtp-server-targets) | A verified session can lack a certificate inventory. Check coverage for both the session and the certificate. |
| IKE | Silence or explicit rejection can leave `scan.status` at `no_response` or `rejected` with unknown readiness. |

TLS and certificate scans can exit `3` for an unusable OpenSSL installation.
IKE can exit `3` for an unusable `ike-scan`. SSH collection requires neither
tool. A requested output format can have its own dependencies.

## 2. The codes

| Code | Name | Meaning and next action |
| --- | --- | --- |
| **0** | `EXIT_OK` | Command succeeded. Review the assessment scope, coverage and findings before accepting the result. |
| **2** | `EXIT_TARGET_FAILED` | Collection failed. Check connectivity, protocol requirements or input parsing. Inspect `summary.failure_category` when available. |
| **3** | `EXIT_LOCAL_DEPENDENCY` | A required tool is missing or unsupported. Check the executable and version inside the environment running QuReddy. |
| **4** | `EXIT_USAGE` | Invalid argument or configuration. Check flags, input paths, mounts and output permissions. A positive `--retries` requires `--retry-on`. |
| **70** | `EXIT_INTERNAL_ERROR` | Internal, rendering or output publication failure. Check the destination, retain sanitized diagnostics and report a reproducible failure. |

Treat other nonzero statuses as failures too. Check the shell, Docker and
job logs for a launch error or an interrupted run. QuReddy has no exit
code for a severity threshold. A policy tool such as `jq` has its own
exit status.

## 3. Why these values

Use `2` to investigate the input or target. For example, a required
STARTTLS upgrade that the server never advertised produces a report and
exits `2`. A connection failure can also exit `2`, so the code alone
cannot establish that the server responded.

Fix the runner for `3` and the invocation for `4` before retrying.
Code `70` separates software or publication errors from observations about
the target. Preserve the original status even if a later diagnostic
command succeeds.

[![Save the original exit code. Review findings and coverage on success. For failures, diagnose the cause and preserve the code for the caller.](../diagrams/reference/exit-codes.svg)](../diagrams/reference/exit-codes.svg)

<details>
<summary>How to handle a scan exit code</summary>

```mermaid
flowchart TD
    accTitle: How to handle a scan exit code
    accDescr: Save the original exit code. Review findings and coverage on success. For failures, diagnose the cause and preserve the code for the caller.
    Status["Save the exit code"]:::focus --> Outcome{"Command succeeded?"}
    Outcome -->|0| Review["Review coverage and findings"]:::result
    Outcome -->|Nonzero| Failure{"Failure code"}
    Failure -->|2| Target["Input or target"]
    Failure -->|3 or 4| Runner["Tools or arguments"]
    Failure -->|70| Logs["Output or internal error"]
    Failure -->|Other| Job["Job logs"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 4. Worked examples

Use Bash, Docker and `jq` in a fresh writable directory. Docker pulls
`latest` from the registry. Both exercises run without external network
access inside the container.

<a id="ci-pipeline-that-fails-on-bad-targets-but-tolerates-infra-hiccups"></a>

### Distinguish a failed connection from a missing tool

This container has no TLS server on its loopback interface. The command
exits `2` and writes a JSON failure report. Capture the status before
running `jq` so the shell can display both results.

```bash
status=0
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan tls 127.0.0.1:443 --format json > failed.json 2> failed.log || status=$?
printf 'Exit %s\n' "$status"
jq '{status: .scan.status, failure: .summary.failure_category}' failed.json
```

Expect `target_connect_failed`. To exercise exit `3`, repeat in a fresh
directory with `--openssl /no-openssl` after `--format json`. Expect
`local_openssl_missing`. Both reports describe a failure. In CI,
[return the original nonzero status](../how-to/json-output-for-ci.md#3-branch-on-the-exit-code).

<a id="bash-trap-that-distinguishes-operator-vs-target-problems"></a>

### Recognize a missing input file

The following path does not exist in the image. QuReddy exits `4` and
explains the missing path on stderr. The shell creates `missing.json`
before Docker starts, so the file exists even though it contains no report.

```bash
status=0
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan cert /missing.pem --format json > missing.json 2> missing.log || status=$?
printf 'Exit %s\n' "$status"
cat missing.log
```

Check the path inside the container. For a working input, use
`/tests/artifacts/certs/ml_dsa_87.pem` from the
[CI example](../how-to/json-output-for-ci.md#2-capture-a-result).

## 5. Implementation note

The installed entry point `qureddy.cli.main` maps Click usage errors to
`4`, keeping `2` available for collection failures. Calling
`qureddy.cli.app` directly from Python bypasses that mapping.
Code `70` corresponds to BSD `EX_SOFTWARE`.

## 6. Related documentation

- [CLI options](cli.md)
- [Failure categories](failure-categories.md)
- [Capture machine-readable output for CI](../how-to/json-output-for-ci.md)
- [Documentation index](../README.md)
