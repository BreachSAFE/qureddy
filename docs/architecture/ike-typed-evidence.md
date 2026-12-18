# Typed IKE probe evidence

## Contents

1. [Decision](#decision)
2. [Canonical fields](#canonical-fields)
3. [State mapping](#state-mapping)
4. [Projection rules](#projection-rules)

## Decision

The IKE collector records one typed probe context on every evidence record:

```text
ike-scan process
      │
      ├── mode + transport + parser state
      ├── attempt + return code + duration
      └── path-free probe identity
              │
              ▼
        Evidence / Finding
          │       │
          ▼       ├── JSONL/Nuclei finding metadata
      JSON       └── CBOM occurrence context
```

The raw command remains in `probe_result`. `probe_identity` contains only the
collector source, exchange mode, and transport; it never contains a target,
temporary path, PSK artifact, or command argument.

Stable evidence and finding identities include semantic probe state and mode,
but exclude `duration_ms`; timing is execution provenance, not a new
cryptographic fact. Finding identity also excludes attempt and return-code
details so retries do not create a new finding for the same conclusion.

Option A, the selected design, promotes the shared fields into the canonical
model once. It scored 9/10 because every projection gets the same values and a
failed collection remains visible even when it produces zero findings.

Option B, parsing `Evidence.notes` in each renderer, scored 2/10. It preserves
backward compatibility but makes every consumer duplicate a fragile string
parser and cannot represent local failure versus responder non-response safely.

Option C, adding a separate IKE result object, scored 5/10. It is explicit but
duplicates the existing evidence graph and would force JSON, JSONL, CBOM, and
Rich4 to join two canonical sources.

## Canonical fields

| Field | Meaning |
|---|---|
| `ike_exchange_mode` | `ikev1_main`, `ikev1_aggressive`, or `ikev2` |
| `transport` | `udp` or `nat_t` |
| `probe_state` | Canonical state: `negotiated`, `offered`, `not_offered`, `not_testable`, or `failed` |
| `attempt_number` | One-based invocation attempt |
| `return_code` | Local process return code |
| `duration_ms` | Local process duration |
| `probe_identity` | Path-free collector/mode/transport label |

`observation_type` remains the evidence semantics used by policy. A successful
stock `ike-scan` response is `offered`, not `negotiated`: discovery does not
prove authenticated IKE_AUTH or an installed SA.

## State mapping

| Condition | `observation_type` | `probe_state` |
|---|---|---|
| Local tool failure or timeout | `not_testable` | `not_testable` |
| No responder response | `not_testable` | `not_testable` + `ike_target_no_response` |
| Responder rejected proposal | `observed` | `failed` |
| Response could not be bound | `observed` | `failed` |
| Transform identifiers returned | `observed` | `offered` |

This keeps the public IKE failure distinction intact: a broken local
`ike-scan`, a timeout, a silent target, a rejection, and a transform response
are not collapsed into one clean or unknown result.

## Projection rules

JSON serializes the complete canonical evidence. JSONL and Nuclei copy the
fields onto findings only when all evidence supporting that finding agrees; a
finding that spans multiple modes carries `ike_exchange_modes` rather than
choosing one. The JSONL bundle also carries `ike_probes` and
`ike_dependency_status` on its summary record, so a failed zero-finding scan
is visible. Strict Nuclei output remains finding-only by its external contract.
CBOM places the same fields in occurrence `additionalContext` and namespaced
scan properties when no crypto component exists; the zero-component property
projection is isolated in `output/cbom_ike_metadata.py`; it does not re-parse
notes.
Rich4 consumes the canonical fields and does not maintain an IKE-specific
classification table. The normal Rich projection remains stable until Rich4
parity is proven.
