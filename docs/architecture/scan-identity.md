# Scan and asset identity

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](../explanation/architecture.md)

## Contents

1. [Scope](#scope)
2. [Current state](#current-state)
3. [Decision](#decision)
4. [Evidence and finding identity](#evidence-and-finding-identity)
5. [Pressure test](#pressure-test)
6. [Migration boundary](#migration-boundary)

## Scope

This decision records the identity contract implemented for issues #1330 and #1331.
It covers logical assets, scan executions, evidence facts, and policy
findings. Output adapters project these fields and do not derive identities.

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

```mermaid
flowchart TD
    accTitle: Two scans of the same logical asset
    accDescr: One asset ID links both scans. Each execution has its own scan ID with a target hint, UTC timestamp and random suffix.
    target["Same logical target"] --> first["First scan"]
    target --> repeat["Repeat scan"]
    first --> one["First scan ID"]:::result
    first --> asset["Same asset ID"]:::focus
    repeat --> asset
    repeat --> two["New scan ID"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## Evidence and finding identity

```text
collector -> ScanResult finalization -> canonical evidence/finding hashes
                                      ├─▶ JSON / JSONL / Nuclei / CBOM
                                      └─▶ Rich projection (later #1329)
```

Evidence identity is a hash of the observed fact: asset, collector source,
runtime, protocol and version, algorithm or cipher, parameters, probe role,
and populated protocol discriminators. Finding identity is a hash of the policy
conclusion: asset, rule, runtime, protocol, algorithm or group, parameters,
severity, readiness, confidence, and CWE. Supporting evidence IDs are excluded
from the finding hash so the same conclusion remains stable when evidence
collection is reordered or re-addressed.

| Option | Score | Steelman | Result |
|---|---:|---|---|
| A. Let each renderer hash its own fields | 3/10 | A renderer can optimize for its wire format | Cross-format IDs drift and policy logic is duplicated |
| B. Generate random evidence/finding IDs per run | 4/10 | No canonical serialization is needed | Rerun comparison and downstream deduplication lose their join key |
| C. Finalize once in `core.ids`, then project | 9/10 | One versioned boundary serves every output and preserves evidence links | Selected; legacy fallback remains only for hand-built pre-canonical fixtures |

The full SHA-256 is stored in canonical JSON as `identity_hash` for assets and
evidence and `finding_hash` for findings. The visible 20-hex suffix is an
operator-facing compact form, not the integrity value. JSONL and Nuclei carry
the canonical finding, asset, evidence, and scan links in their metadata.

For a parsed certificate, both the observation and its findings include
the SHA-256 fingerprint of the certificate DER in their hash inputs. Each
finding uses its primary observation. Reordering or rewrapping PEM blocks
preserves the IDs. Identical copies share full hashes and receive distinct
visible IDs with duplicate suffixes. Existing IDs can change once on upgrade.

For a recorded SMTP session, the rule stays `email.smtp.session`. The typed
outcome supplies the final part of `finding_type`. Each of `encrypted`,
`plaintext`, `starttls_unavailable`, `starttls_failed` and `unknown` is a
different conclusion, even when there is no recorded negotiation. An absent
session remains `email.delivery`. The hash distinguishes certificate checks
that passed, failed, were explicitly unchecked or were never reported.
Timestamps, connection IDs, score changes and translated titles do not
change the peer verdict. An import may receive a new key on upgrade.

For `email.postmaster`, a finding records supplied requirements, states and
standalone verdicts with their reason codes. A changed conclusion changes
the finding hash. Reordered requirements, new measurement dates and daily
rate samples keep the same compliance identity. The full measurements remain
in evidence. Reports with only daily rates have no compliance assessment.

Prisma CSV and Nuclei use the canonical finding hash in the policy name and
template ID for DKIM, SMTP, Postmaster, message format and DANE conclusions.
A batch can contain several deliveries for one domain. Each delivery's
asset locator includes its delivery run ID. That asset contributes to the hash
even for unsigned and unexamined messages. Existing child keys may change once
on upgrade. Reversing the input order keeps the new keys stable.
Email CSV maps the
domain asset to `Cloud Account Id` and keeps the execution ID in `scan_id`.
Importers can distinguish a changed outcome from a repeated export.

## Pressure test

The focused regression suite passed with 143 tests after the change. The same
real CLI target was scanned twice:

```text
asset: qr-asset-tls-example-com-443-b6a505f3e865ed3ad26c
run 1: qr-scan-tls-example-com-443-20261217T023009Z-67262d3387a5fb1cc53f
run 2: qr-scan-tls-example-com-443-20261217T023012Z-b2ebefa2536f17a8563d
```

Issue #1331 repeated the live check after evidence and finding finalization:

```text
asset: qr-asset-tls-example-com-443-b6a505f3e865ed3ad26c
run 1: qr-scan-tls-example-com-443-20261217T032306Z-f93e4af0ec8f1a7f5e07
run 2: qr-scan-tls-example-com-443-20261217T032308Z-b792b31bf6fd20bc7d7f
evidence: stable IDs and full hashes matched across both JSON runs
findings: stable IDs, hashes, and evidence links matched across both JSON runs
JSONL: 7/7 emitted finding IDs matched scan.json
Nuclei JSONL: canonical finding, asset, evidence, and scan links present
RC4-MD5 live run: 16 evidence records, unique IDs, one deterministic `-dup-02`
  suffix for a repeated identical legacy candidate fact
```

A real IKE target also produced stable asset and evidence identities while the
local `ike-scan` executable returned its typed `local_ike_scan_broken` result.
This proves the failure path is canonicalized; it does not prove a successful
remote IKE negotiation.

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
