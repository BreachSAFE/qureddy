<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# QuReddy parser fuzzing

The `fuzz` extra uses Hypothesis on stable Python 3.15 or newer. It exercises
the five parser contracts with generated inputs. The job counts passing
examples. It does not measure libFuzzer edge coverage.

## Contents

1. [Harnesses](#harnesses)
2. [Run locally](#run-locally)
3. [CI checks](#ci-checks)

## Harnesses

| Harness | Parser under test | Declared exception |
| --- | --- | --- |
| `fuzz_target.py` | `qureddy.core.targets.parse_target` | `TargetParseError` |
| `fuzz_ssh_target.py` | `qureddy.core.targets.parse_ssh_target` | `TargetParseError` |
| `fuzz_tls_parse.py` | `qureddy.scanners.tls.parse.parse_brief_output` | none (total) |
| `fuzz_ssh_kexinit.py` | SSH packet framing + `KEXINIT` name-list parsing | `SSHProbeError` |
| `fuzz_cert_sig.py` | `qureddy.scanners.tls.cert_sig.parse_certificate_signature` | none (total) |

## Run locally

```sh
uv sync --locked --python 3.15.3 --extra fuzz
uv run --locked --extra fuzz python -m pytest -q -o addopts= \
  --hypothesis-show-statistics tests/fuzz/fuzz_*.py
```

Select a single file to repeat a check. Pass `--hypothesis-seed=1234` for a
repeatable sequence with the locked dependencies. Explicit file paths select
these checks separately from the default unit suite. Clearing pytest's
project options keeps this environment independent of development plugins.

## CI checks

CIFuzz verifies that the engine imports, then runs each file in its own
process on Linux. Each process gets 45 seconds and a 4 GiB virtual memory
limit. A missing module, failed test, timeout, skip or fewer than 1,000
passing examples in any file fails the job. The SSH packet check uses an
in-memory socket. No endpoint is contacted.
