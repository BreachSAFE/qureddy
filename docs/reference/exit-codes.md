# Reference: Exit codes

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

The `qureddy` CLI uses POSIX exit codes to signal what happened. Scripts and CI pipelines should branch on the exit code, not on parsing stdout.

## Contents

1. [Applicability by scanner](#1-applicability-by-scanner)
2. [The codes](#2-the-codes)
3. [Why these values](#3-why-these-values)
4. [Worked examples](#4-worked-examples)
5. [Implementation note](#5-implementation-note)
6. [Related documentation](#6-related-documentation)

## 1. Applicability by scanner

Exit 3 applies to `scan tls` when OpenSSL is unusable and to `scan ike` when
`ike-scan` is unusable. `scan ssh` uses exits 0, 2, and 4; exit 70 remains the
process-wide last-resort internal-error code.

For [live SMTP](cli.md#smtp-server-targets), a verified session exits `0`
even if local OpenSSL cannot inventory the peer certificate. Check both
coverage entries. Missing required STARTTLS, a failed peer check or an
unreachable server produces a report and exits `2`. Read
`summary.failure_category` to distinguish them.

## 2. The codes

| Code | Name | Meaning | When it fires |
|---|---|---|---|
| **0** | `EXIT_OK` | Scan succeeded | The scan produced a canonical result. IKE silence and explicit rejection also exit `0` with unknown posture because neither is a process failure. |
| **2** | `EXIT_TARGET_FAILED` | Target scan failed | A target probe timed out, failed, or produced malformed or over-limit output. |
| **3** | `EXIT_LOCAL_DEPENDENCY` | Required local executable is missing or unsupported | TLS and certificate scans require OpenSSL 3.5.x LTS (minimum 3.5.8). IKE requires a usable stock `ike-scan` executable. |
| **4** | `EXIT_USAGE` | Usage or configuration error | Bad flag value (e.g. `--format yaml`), unknown retry category, `--retries` without `--retry-on`, malformed target string. |
| **70** | `EXIT_INTERNAL_ERROR` | Internal qureddy or output-publication failure | An unhandled exception escaped to `main()`'s last-resort catch, or QuReddy could not publish a completed output bundle. **This is qureddy's problem, not yours.** Open an issue with the printed error message and a reproducer. Code 70 is BSD `sysexits.h` `EX_SOFTWARE`. |

## 3. Why these values

- **0 and non-zero is universal**; every shell, every CI runner, every script handles `if exit == 0` correctly.
- **2 for "the operation didn't succeed"** matches `grep` and most CLIs that distinguish "no match" (1) from "I failed" (2). QuReddy doesn't have a "no match" outcome; failure is always a real failure.
- **3 separates the operator's problem from the target's problem.** If your CI shows exit 3, you fix your runner image. If it shows exit 2, you investigate the target.
- **4 separates "you typed something wrong" from "the scan didn't work".** This is the same convention `git`, `ssh`, and `curl` use.
- **70 (BSD `sysexits.h` `EX_SOFTWARE`) is reserved for "qureddy itself crashed".** Without a distinct code, an internal bug exits 2 (target failed); indistinguishable from a real target problem. CI scripts that branch on exit 2 must be able to trust that 2 means the target, not qureddy.

## 4. Worked examples

### CI pipeline that fails on bad targets but tolerates infra hiccups

```bash
qureddy scan tls api.example.com --format json > scan.json
case $? in
  0)
    echo "PQ-ready"
    ;;
  2)
    echo "Target reachable but PQ scan failed; investigate"
    cat scan.json | jq -r '.summary.failure_category'
    exit 1
    ;;
  3)
    echo "Runner is misconfigured (OpenSSL missing, broken, outside 3.5.x, or lacks the required group)"
    exit 1
    ;;
  4)
    echo "Bug in this script; bad CLI flags"
    exit 1
    ;;
  70)
    echo "Internal qureddy bug; open an issue at github.com/breachsafe/qureddy"
    exit 1
    ;;
esac
```

### Bash trap that distinguishes operator vs target problems

```bash
qureddy scan tls "$TARGET" --format json > scan.json
case $? in
  3) echo "::error::Supported OpenSSL 3.5.x LTS missing on this runner" ;;
  2) echo "::warning::Scan against $TARGET failed" ;;
  4) echo "::error::Bad flags in CI config" ;;
esac
```

## 5. Implementation note

The Typer-based CLI's `main()` wrapper translates Click's default `UsageError` exit code (Click's 2) to QuReddy's `EXIT_USAGE` (4) so usage errors never collide with the documented "target scan failed" exit code. This means you can run `qureddy` from any shell and get the documented codes; Click's defaults stay internal to Click.

If you invoke `qureddy.cli.app` directly from Python (skipping `main()`), you get Click's defaults instead. Use `qureddy.cli.main` if you need the documented exit codes from a Python wrapper.

## 6. Related documentation

- [Reference: CLI options](cli.md); what triggers exit 4
- [Reference: Failure categories](failure-categories.md); what triggers exit 2 and exit 3
- [How-to: Capture machine-readable output for CI](../how-to/json-output-for-ci.md); using exit codes in pipelines
