<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# QuReddy parser fuzzing

Coverage-guided [Atheris](https://github.com/google/atheris) fuzz harnesses for
the parsers that consume untrusted external input: user-supplied target strings,
OpenSSL subprocess output, and the cleartext SSH `KEXINIT` a remote server
sends. See [#1459](https://github.com/BreachSAFE/qureddy/issues/1459) for the
current Python compatibility blocker.

## Contents

1. [Overview](#overview)
2. [Harnesses](#harnesses)
3. [Run a harness locally](#run-a-harness-locally)
4. [Atheris fuzzing in CI](#atheris-fuzzing-in-ci)

## Overview

`atheris` is an optional, fuzz-only dependency: it is not installed by the
normal `dev` extra or the release gate, and it builds only against
libFuzzer/Clang (Linux). The harness files are named `fuzz_*.py`, so `pytest`
never collects them, and every harness imports `atheris` behind a guard, so the
module still imports in an environment where `atheris` is absent. Each harness
asserts the same contract: for any input the parser either returns a valid
result or raises only its declared exception type, never an unhandled crash.

## Harnesses

| Harness | Parser under test | Declared exception |
| --- | --- | --- |
| `fuzz_target.py` | `qureddy.core.targets.parse_target` | `TargetParseError` |
| `fuzz_ssh_target.py` | `qureddy.core.targets.parse_ssh_target` | `TargetParseError` |
| `fuzz_tls_parse.py` | `qureddy.scanners.tls.parse.parse_brief_output` | none (total) |
| `fuzz_ssh_kexinit.py` | SSH packet framing + `KEXINIT` name-list parsing | `SSHProbeError` |
| `fuzz_cert_sig.py` | `qureddy.scanners.tls.cert_sig.parse_certificate_signature` | none (total) |

## Run a harness locally

Use Python 3.15 or newer. The locked `fuzz` extra currently excludes Atheris
on all supported interpreters. Verify that the engine imports before running
a harness. If this check fails, report fuzzing as **NOT RUN**.

```bash
uv sync --locked --python 3.15.3 --extra fuzz
uv run --locked --extra fuzz python -c 'import atheris'
```

Once a compatible engine is available, run a bounded session or replay a
saved input from the same environment.

```bash
uv run --locked --extra fuzz python tests/fuzz/fuzz_target.py -max_total_time=60
uv run --locked --extra fuzz python tests/fuzz/fuzz_ssh_kexinit.py path/to/crash-input
```

## Atheris fuzzing in CI

The CIFuzz workflow selects CPython 3.15.3 on Linux amd64. A missing
engine fails the job before the harness loop. When the engine loads, the
workflow gives each harness 45 seconds. A successful dependency sync alone
does not establish that any inputs ran.
