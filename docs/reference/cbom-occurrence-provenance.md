# CBOM occurrence provenance grammar

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

Read `evidence.occurrences[]` on both `metadata.component` and each
cryptographic component in a [QuReddy CBOM](cbom.md#7-findings-evidence-and-verdicts).
Each occurrence names the scan target in `location` and records its
source in `additionalContext`. The same observation can appear on several
components. Some components have no occurrences of their own.

## Contents

1. [Grammar](#1-grammar)
2. [Fields](#2-fields)
3. [Example](#3-example)
4. [Stability](#4-stability)

## 1. Grammar

```
additionalContext := pair ("; " pair)*
pair              := key "=" value
key               := [a-z][a-z0-9_]*
value             := percent-encoded text
```

The [encoder](../../src/qureddy/output/cbom_provenance.py) writes
`grammar_version=qureddy.cbom.provenance.v1` first. It percent-encodes
`%`, `;`, `=`, spaces, carriage returns and newlines inside values.
Split the encoded string into pairs **before** decoding each value once.
This preserves delimiters that were part of a source label.

```python
from urllib.parse import unquote


def parse(context: str) -> dict[str, str]:
    version, *pairs = context.split("; ")
    if version != "grammar_version=qureddy.cbom.provenance.v1":
        raise ValueError("Unsupported occurrence grammar")
    fields = {"grammar_version": version.split("=", 1)[1]}
    for pair in pairs:
        key, value = pair.split("=", 1)
        fields[key] = unquote(value)
    return fields
```

[![Check the version before decoding. Split pairs first, separate keys and values, then percent-decode each value once. Match observations by their evidence reference in this document.](../diagrams/reference/occurrence-grammar.svg)](../diagrams/reference/occurrence-grammar.svg)

<details>
<summary>Reading version 1 occurrence provenance</summary>

```mermaid
flowchart TD
    accTitle: Reading version 1 occurrence provenance
    accDescr: Check the version before decoding. Split pairs first, separate keys and values, then percent-decode each value once. Match observations by their evidence reference in this document.
    Context["additionalContext"]:::focus --> Split["Split into pairs"]
    Split --> Version{"Version 1 marker first?"}
    Version -->|No| Stop["Unsupported grammar"]
    Version -->|Yes| Keys["Separate keys and values"]
    Keys --> Decode["Percent-decode each value once"]
    Decode --> ID["Look up evidence_id in this CBOM"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 2. Fields

Use the keys below to read the decoded values. Optional fields depend
on the underlying evidence and probe. A declaration in a saved message
can identify the algorithm without any subprocess or handshake.

| Key | Presence | Meaning |
| --- | --- | --- |
| `grammar_version` | Always first | `qureddy.cbom.provenance.v1` |
| `evidence_id` | Always | Document-local reference such as `evidence/0000`. The number is the zero-based position in the CBOM writer’s input. |
| `observation` | Always | [Observation type](json-schema.md#11-enumerated-values), including failed or inconclusive observations |
| `evidence_type` | Always | Signal such as `tls.negotiation` or `ssh.kex` |
| `confidence` | Always | Evidence confidence of `high`, `medium` or `low` |
| `source` | Always | Scanner module or source label, such as `Imported SMTP session` |
| `runtime` | When recorded | Probe runtime name and release recorded by the collector |
| `cipher_suite` | When co-observed on another subject | Suite name recorded alongside a group or protocol |
| `role` | When recorded | Probe role such as `hybrid_readiness` or `classical_control` |
| `expected` | When recorded | Group the probe requested |
| `protocol_identifiers` | When recorded | `namespace:value` entries joined with `\|` |
| `notify` | IKE notification | Name reported for the rejection |
| `ike_exchange_mode` | IKE mode evidence | `ikev1_main`, `ikev1_aggressive` or `ikev2` |
| `transport` | IKE mode evidence | `udp`, `nat_t` or `unknown` |
| `probe_state` | IKE mode evidence | Canonical probe state or `unknown` |
| `probe_identity` | IKE mode evidence or when supplied | Probe identity without a host path, or `unknown` for an unidentified IKE probe |
| `attempt_number` | When supplied with IKE mode or probe identity | One-based attempt number |
| `return_code` | Probe result or recorded IKE exit | Process exit code |
| `command_sha256` | Probe result | SHA-256 of the command representation described [below](#4-stability) |
| `duration_ms` | Timed probe outside deterministic mode | Probe duration in milliseconds |

## 3. Example

In the [saved delivery CBOM](../../tests/artifacts/reports/delivery.cdx.json),
the signing algorithm `crypto/algorithm/rsa-sha256` carries this occurrence
context.

```text
grammar_version=qureddy.cbom.provenance.v1; evidence_id=evidence/0000; observation=observed; evidence_type=email.dkim.signature; confidence=high; source=Imported%20DKIM%20verifier%20receipt
```

The negotiated group `crypto/algorithm/x25519mlkem768` carries the SMTP
observation. After decoding, `source` reads `Imported SMTP session`.
Neither record has a local probe command.

```text
grammar_version=qureddy.cbom.provenance.v1; evidence_id=evidence/0001; observation=negotiated; evidence_type=tls.negotiation; confidence=high; source=Imported%20SMTP%20session; cipher_suite=TLS_AES_256_GCM_SHA384; protocol_identifiers=iana:0x13,0x02|iana:TLS_AES_256_GCM_SHA384|iana:TLSv1.3|iana:x25519mlkem768
```

## 4. Stability

Match `evidence_id` to [finding properties](cbom.md#finding-scoped-verdict-properties)
and occurrences in this document. An additional record can shift subsequent
numbers. Native JSON can also [reorder the TLS chain](../../src/qureddy/output/index.py)
to match the wire. Never use the occurrence number as an array index in
`scan.json`. Use the [finding hash](cbom.md#10-stable-references-and-volatile-fields)
to correlate unchanged conclusions across runs.

For a recorded probe, the [exporter](../../src/qureddy/output/cbom_metadata.py)
joins the executable and arguments in order with one space, encodes that
string as UTF-8 and computes SHA-256. It adds no shell quoting. In default
mode the executable is exactly the recorded string, which can include
its path. In `--deterministic` mode the exporter takes
`PurePosixPath(executable).name` and keeps the arguments unchanged.
It omits `duration_ms`. The digest identifies that command representation.
For standard output and error digests, use the
[JSON probe result](json-schema.md#8-probe-result).
