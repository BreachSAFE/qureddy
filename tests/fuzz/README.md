<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy parser fuzzing

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../docs/images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../docs/images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../../docs/README.md) › [Engineering](../../docs/engineering/README.md)

The `fuzz` extra uses Hypothesis on stable Python 3.15 or newer. It exercises
the five parser contracts with generated inputs. The job counts passing
examples. It does not measure libFuzzer edge coverage.

## Contents

1. [Harnesses](#harnesses)
2. [Run locally](#run-locally)
3. [CI checks](#ci-checks)

## Harnesses

```mermaid
flowchart TD
    accTitle: How to read a parser fuzzing run
    accDescr: Each harness sends generated input to its parser. Returned values and allowed rejections are checked under the parser contract. Unexpected exceptions are failures.
    Inputs["Generated inputs"]:::focus --> Parse["Call one parser"]
    Parse --> Result{"Parser outcome"}
    Result -->|Value| Check["Check returned value"]
    Result -->|Declared exception| Reject["Expected rejection"]
    Result -->|Other exception| Failure["Investigate failing case"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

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
