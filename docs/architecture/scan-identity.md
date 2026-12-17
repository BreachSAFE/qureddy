# Scan and asset identity

## Contents

1. [Scope](#scope)
2. [Current state](#current-state)
3. [Decision](#decision)
4. [Pressure test](#pressure-test)
5. [Migration boundary](#migration-boundary)

## Scope

This decision records the identity contract implemented for issue #1330. It covers
logical assets and scan executions. Evidence and finding identity remain in the
legacy path until issue #1331.

## Current state

```text
collector -> new_id("asset") -> per-run asset identifier
collector -> new_id("scan")  -> short random run identifier
       |
       v
  ScanResult -> JSON, JSONL, CBOM, Rich
```

The old asset identifier changed on every rerun. The old scan identifier carried
neither a target hint nor a timestamp. Every scanner called the same random
helper, but the helper had no distinction between stable and run-scoped records.

## Decision

Use two identity classes in `qureddy.core.ids`.

| Option | Score | Steelman | Result |
|---|---:|---|---|
| A. Random IDs for every record | 4/10 | Collision resistance is simple and callers need no canonicalization | Loses rerun joins and stable inventory identity |
| B. Deterministic IDs for every record | 6/10 | Rebuilds and cross-format comparisons are straightforward | A scan execution cannot be distinguished from a rerun |
| C. Stable asset hash plus run-unique scan ID | 9/10 | Separates inventory identity from execution provenance while retaining readable hints | Selected |

`asset_id` hashes a canonical JSON object containing scheme, host, port, SNI,
subject, STARTTLS mode, and protocol. Its visible form is
`qr-asset-<bounded-hint>-<20-hex>`. `scan_id` contains a bounded target hint,
UTC second timestamp, and 80 bits from `secrets.token_hex`. The digest is the
identity mechanism. The hint is for operators and is bounded and sanitized.

## Pressure test

The focused regression suite passed with 140 tests after the change. The same
real CLI target was scanned twice:

```text
asset: qr-asset-tls-example-com-443-b6a505f3e865ed3ad26c
run 1: qr-scan-tls-example-com-443-20261217T023009Z-67262d3387a5fb1cc53f
run 2: qr-scan-tls-example-com-443-20261217T023012Z-b2ebefa2536f17a8563d
```

A real Bitcoin scan produced a subject-derived asset identifier:

```text
qr-asset-btc-1a1zp1ep5qgefi2dmptftl5slmv7divfna-443-55d31b42af1a8acd4efd
```

The bundle validator baseline remains FAIL because the strict JSONL projection
omits its optional summary while the validator currently requires one. That
contract is outside this issue and is recorded for the milestone evidence.

## Migration boundary

Issue #1331 will replace legacy evidence and finding IDs with asset-scoped
deterministic identities. Issue #1335 will refine wallet identity so indexer
host and port remain provenance while chain and subject define the logical asset.
The Rich4 renderer will consume these canonical fields and will not derive IDs.
