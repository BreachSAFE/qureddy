# Code examples for contributors

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

Use these short examples alongside the [coding rules](coding-rules.md)
before starting a module. Each excerpt illustrates one decision. Follow
the source links for complete definitions and surrounding error handling.

## Contents

1. [Pydantic models](#1-pydantic-models)
2. [pytest tests](#2-pytest-tests)
3. [Subprocess calls](#3-subprocess-calls-openssl-probe)
4. [Structured logging](#4-structured-logging)
5. [Custom exceptions](#5-custom-exceptions)
6. [Docstrings](#6-docstrings)
7. [CLI command body](#7-cli-command-body-typer)
8. [JSON output](#8-json-output)

## 1. Pydantic models

A bare `port: int` accepts values beyond the valid range. In
[ScanTarget](../../src/qureddy/core/target_models.py), the field
declaration also constrains values supplied by callers that bypass the
CLI. The module's `FROZEN` configuration rejects extra fields and
prevents reassignment.

```python
model_config = FROZEN
port: int = Field(ge=MIN_PORT, le=MAX_PORT)
```

Use an enum for a closed vocabulary. Reuse the
[existing values](../../src/qureddy/core/vocabulary.py) when adding a
report or command.

## 2. pytest tests

An assertion such as `assert result` would miss a parser that returned
the wrong port or server name. The
[hostname test](../../tests/test_targets.py) checks each property that
defines the normalized endpoint.

```python
result = parse_target("example.com")
assert result.host == "example.com"
assert result.port == 443
assert result.sni == "example.com"
assert result.locator == "tls://example.com:443"
```

For an IP literal, [parse_target](../../src/qureddy/core/targets.py)
leaves Server Name Indication (SNI) unset by default. A valid override
sets the server name without changing the connection address. Check
malformed input separately with `pytest.raises(TargetParseError)`.

[![The examples cover hostname and port normalization, IP addresses with and without an explicit server name, and malformed inputs that raise TargetParseError.](../diagrams/engineering/target-parser.svg)](../diagrams/engineering/target-parser.svg)

<details>
<summary>Test the TLS target parser with specific assertions</summary>

```mermaid
flowchart TD
    accTitle: Test the TLS target parser with specific assertions
    accDescr: The examples cover hostname and port normalization, IP addresses with and without an explicit server name, and malformed inputs that raise TargetParseError.
    Input["Target parser examples"]:::focus
    Input --> Host["Hostname"]
    Input --> IP["IP address"]
    Input --> Invalid["Malformed target"]
    Host --> Defaults["Check port and SNI"]:::result
    IP --> Default["SNI absent by default"]:::result
    IP --> Override["Check SNI override"]:::result
    Invalid --> Error["Expect TargetParseError"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 3. Subprocess calls (OpenSSL probe)

Calling `subprocess.run` inside a TLS probe would bypass the
[OpenSSL executor](../../src/qureddy/scanners/tls/openssl_probe/executor.py).
Pass the validated argument list and timeout to that executor instead.
The [capability check](../../src/qureddy/scanners/tls/openssl_probe/_capability_io.py)
starts with these calls.

```python
from qureddy.scanners.tls.openssl_probe.executor import raise_for_launch
from qureddy.scanners.tls.openssl_probe.executor import run_openssl as execute

outcome = execute(args, timeout_seconds=timeout_seconds)
raise_for_launch(outcome, args[0])
```

A successful launch can still time out or exit nonzero. The capability
check treats either as a local dependency problem. A
[network probe](../../src/qureddy/scanners/tls/openssl_probe/probe.py)
retains timeout evidence and classifies the process output.

## 4. Structured logging

Text such as `log.info(f"attempt {attempt_number} timed out")` makes
the attempt number part of the message. Use named fields so a reader
can filter events without parsing the message.

```python
from qureddy.core.logging import get_logger

log = get_logger(__name__)
log.warning("probe.timeout", attempt_number=attempt_number, timeout_seconds=timeout_seconds)
```

Use a warning for a recoverable timeout. Keep raw responses, credentials
and certificate bodies out of new log events. The
[logging setup](../../src/qureddy/core/logging.py) selects the level,
format and destination.

## 5. Custom exceptions

A generic `ValueError` for a malformed URL would bypass the CLI's
target-specific handling. The [target parser](../../src/qureddy/core/targets.py)
preserves the cause and identifies the input error.

```python
try:
    port = parsed.port if parsed.port is not None else DEFAULT_PORT
except ValueError as exc:
    raise TargetParseError("URL contains an invalid port") from exc
```

The [CLI parser wrapper](../../src/qureddy/cli/_environment.py)
maps `TargetParseError` to exit `4`. For a TLS handshake failure,
preserve the observed failure category in the result. The
[domain error definitions](../../src/qureddy/core/errors.py) explain
which failures use exceptions.

## 6. Docstrings

A description such as “optional string, defaults to None” repeats the type
hint. Explain how the value changes the operation. For a TLS parser,
document the name sent to a virtual host and the input error callers
need to handle.

```python
"""Normalize a TLS endpoint before collection.

Args:
    input_str: Hostname, IP address or endpoint URL.
    sni_override: Optional server name for a name-based virtual host.
    block_internal: Reject internal addresses and known metadata names.

Raises:
    TargetParseError: The endpoint or server name is invalid.
"""
```

The guard checks literal addresses and a set of names. It does not
resolve every hostname. Document that boundary where callers choose
the policy. See the [commenting contract](coding-rules.md#section-10--comments-and-docstrings).

## 7. CLI command body (Typer)

Avoid splitting a target at a colon or maintaining a second list of
formats in the command. Both would bypass shared validation. The
[TLS command](../../src/qureddy/cli/scan.py) uses these helpers at
different stages of the run.

```python
output_format, output = select_output(formats, output, output_dir)
parsed = parse_target_or_fail(parse_target, target, sni_override=sni)
```

[Shared options](../../src/qureddy/cli/_options.py) handle repeated
formats and conflicting destinations. The parser handles bracketed
IPv6 addresses and applies the internal-target setting. Send the
result through [output dispatch](../../src/qureddy/cli/_render.py) and
preserve the [process status](../reference/exit-codes.md).

## 8. JSON output

Using `json.dumps(result.__dict__)` bypasses the report's serializers.
Call the [native JSON renderer](../../src/qureddy/output/json.py)
with the selected stream and formatting option.

```python
from qureddy.output.json import render_json

render_json(result, stream=stream, compact=compact)
```

The renderer applies wire ordering, serializes the model in JSON mode
and supplies canonical finding hashes. It writes one document and a
trailing newline. Capture diagnostics separately as described in the
[CLI design rules](cli-design-rules.md#3-output-and-exit-status).
