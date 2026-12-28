# CBOM occurrence provenance grammar

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

Each CycloneDX crypto-asset component in a QuReddy CBOM attaches its observations as
`component.evidence.occurrences` (#287). Every occurrence carries an `additionalContext`
string that records how that observation was made. Since CycloneDX 1.7 gives an occurrence
no dedicated fields for scan provenance, QuReddy encodes it in `additionalContext` as a
strict, queryable `key=value` grammar (#307) rather than a prose sentence.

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

A versioned occurrence begins with `grammar_version=qureddy.cbom.provenance.v1`.
The producer percent-encodes `%`, `;`, `=`, spaces, carriage returns, and newlines
inside values. A consumer can parse both the versioned form and the legacy unversioned
form with:

```python
from urllib.parse import unquote

def parse(context: str) -> dict[str, str]:
    tokens = context.split("; ")
    versioned = tokens[:1] == ["grammar_version=qureddy.cbom.provenance.v1"]
    fields = {}
    for token in tokens:
        key, _, value = token.partition("=")
        fields[key] = unquote(value) if versioned else value
    return fields
```

No value contains `"; "` or `"="`, so this split never loses data.

```mermaid
flowchart TD
    accTitle: Reading occurrence provenance
    accDescr: Separate the pairs and split each at its first equals sign. Decode percent escapes only in versioned values before matching the evidence ID.
    Context["additionalContext"]:::focus --> Split["Split into pairs"]
    Split --> Keys["Separate keys and values"]
    Keys --> Version{"Version 1 marker?"}
    Version -->|Yes| Decode["Percent-decode values"]
    Version -->|Unversioned| Literal["Keep literal values"]
    Decode --> ID["Match evidence_id to a finding"]:::result
    Literal --> ID
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## 2. Fields

The pairs are emitted in this order. `evidence_id`, `observation`, `evidence_type`,
`confidence`, and `source` are always present; the rest appear when the underlying evidence
carries them.

| Key | Always | Meaning |
|---|---|---|
| `evidence_id` | yes | Stable QuReddy evidence ID. Finding annotations list these IDs so a consumer can resolve a finding to its occurrence records. |
| `observation` | yes | Observation type: `negotiated`, `offered`, `observed`, `not_offered`, `not_testable`. |
| `grammar_version` | yes | Codec identifier: `qureddy.cbom.provenance.v1`. |
| `evidence_type` | yes | Source signal, e.g. `tls.negotiation`, `tls.legacy.cipher`, `ssh.kex`. |
| `confidence` | yes | Evidence confidence: `high`, `medium`, `low` (#326). |
| `source` | yes | QuReddy scanner module that produced the observation. The occurrence `location` separately names the scanned target where the asset was found. |
| `protocol_identifiers` | when recorded | Namespaced protocol identifiers, joined with `\|` as `namespace:value`; unknown values use namespace `unknown`. |
| `cipher_suite` | when co-observed | The negotiated TLS cipher suite, when it is not itself the occurrence subject (#326). |
| `role` | when probed | Probe role, e.g. `hybrid_readiness`, `classical_control`. |
| `expected` | when probed | Group the probe forced, e.g. `X25519MLKEM768`. |
| `notify` | IKE rejection | NOTIFY name on the endpoint occurrence for this exchange. |
| `ike_exchange_mode` | IKE evidence | Canonical exchange mode. |
| `transport` | IKE evidence | `udp` or `nat_t`. |
| `probe_state` | IKE evidence | Parser/collector state, separate from `observation`. |
| `probe_identity` | IKE evidence | Path-free collector/mode/transport identity. |
| `attempt_number` | IKE evidence | One-based local probe attempt. |
| `runtime` | when recorded | Probe runtime identity, e.g. `openssl/3.5.8` or `openssl-legacy/1.0.2u`. |
| `return_code` | when probed | Probe process exit code. |
| `command_sha256` | when probed | SHA-256 over the probe command. Attributed by executable basename, so it stays byte-stable across hosts and in `--deterministic` (#207). |
| `duration_ms` | non-deterministic only | Probe wall-clock time. Omitted under `--deterministic` (#162). |

## 3. Example

```
grammar_version=qureddy.cbom.provenance.v1; observation=negotiated; evidence_type=tls.negotiation; confidence=high; source=qureddy.scanners.tls.parse; role=hybrid_readiness; expected=X25519MLKEM768; return_code=0; command_sha256=25b212e8621b880aeb82ad7143dfb3ba93c4553d9618a6f4c9367e7880e364e1
```

The minimal form, for a signal with no probe record:

```
observation=offered; evidence_type=ssh.cipher; confidence=high; source=qureddy.scanners.ssh.probe
```

## 4. Stability

This grammar is a supported output contract. A consumer that keyed on the previous prose
form (`"<observation> on <evidence_type> (...)"`) must migrate to the split-and-partition
parse above. The producer is `qureddy.output.cbom_metadata.evidence_occurrences`.
