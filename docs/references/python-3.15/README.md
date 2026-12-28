# Python 3.15 runtime references

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Sources](../README.md)

These are local copies of authoritative Python 3.15 documentation used while reviewing
QuReddy's TLS subprocess and collector concurrency behavior.

## Contents

1. [Sources](#sources)
2. [SHA-256](#sha-256)
3. [QuReddy relevance](#qureddy-relevance)

## Sources

| Local file | Source |
|---|---|
| `concurrent.futures.rst` | <https://raw.githubusercontent.com/python/cpython/3.15/Doc/library/concurrent.futures.rst> |
| `subprocess.rst` | <https://raw.githubusercontent.com/python/cpython/3.15/Doc/library/subprocess.rst> |
| `whatsnew-3.15.rst` | <https://raw.githubusercontent.com/python/cpython/3.15/Doc/whatsnew/3.15.rst> |
| `pep-0790.rst` | <https://raw.githubusercontent.com/python/peps/main/peps/pep-0790.rst> |

The rendered reference documentation used for this review is Python 3.15.3, released 2026-12-08.
The CPython source files follow the maintained `3.15` branch and may contain updates after the
3.15.3 documentation build; refresh the copies and their digests when making a later runtime
decision.

## SHA-256

```text
concurrent.futures.rst  cd50e0dd4f11239649ef82916e0131e1895ba6f86d825954f3c7cc2bbb26fbcc
subprocess.rst          6903893142f922f60324abb666976245c489e2e3eaeeba5258133f85f34106b5
whatsnew-3.15.rst       8e456ab364434f2254a57b2c1435b41453bb936b4fa8b43ee3f14a1940645c20
pep-0790.rst            2a23a1b3045a4ea922623511c7d3d0552abf26cc3350fd110cc6cff90964671f
```

## QuReddy relevance

- `ThreadPoolExecutor` cancellation cannot stop a running worker.
- Executor shutdown can wait for running workers even when the caller no longer wants the result.
- `subprocess` timeouts must be paired with explicit child cleanup.
- Python 3.15 improves process-wait efficiency but does not provide a scan-wide deadline.

```mermaid
flowchart TD
    accTitle: What a cancellation request can stop
    accDescr: A pending future can be cancelled. A running worker continues, so a timed-out subprocess needs explicit cleanup and executor shutdown may wait for the worker.
    Cancel["Request cancellation"]:::focus --> State{"Future state"}
    State -->|Pending| Pending["Cancellation can succeed"]:::result
    State -->|Running| Worker["Worker continues"]
    Worker -->|Subprocess timeout| Child["Clean up the child process"]
    Worker -->|Executor shutdown| Wait["May wait for the worker"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```
