# Typed IKE probe evidence

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](../explanation/architecture.md)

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

`observation_type` describes the individual fact. `probe_state` describes the
exchange. A Main Mode reply can therefore have an observed responder and
negotiated policy parameters. [RFC 2409 §5](https://www.rfc-editor.org/rfc/rfc2409.html#section-5)
places authentication later in this Historic protocol.

QuReddy recognizes a single returned SA matching the stock
[ike-scan 1.9.5 Main Mode offer](https://github.com/royhills/ike-scan/blob/1.9.5/ike-scan.c#L2065-L2113).
It requires a nonzero responder cookie and a successful single-response summary.
This is a tool-reported Phase 1 selection. The adapter cannot independently
verify packet binding, authentication or tunnel establishment.

## State mapping

```mermaid
flowchart TD
    accTitle: How IKE outcomes map to probe states
    accDescr: An unavailable probe or a silent target is not testable. A rejection or unbound reply maps to failed. A Main Mode selection and other reported transforms have different states.
    outcome["IKE probe outcome"]:::focus -->|Tool failure or silence| absent["not_testable"]
    outcome -->|Rejection or unbound reply| failed["failed"]
    outcome -->|Reported transforms| selection{"Main Mode selection?"}
    selection -->|Yes| selected["negotiated"]:::result
    selection -->|No| offered["offered"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

| Condition | `observation_type` | `probe_state` |
|---|---|---|
| Local tool failure or timeout | `not_testable` | `not_testable` |
| No responder response | `not_testable` | `not_testable` + `ike_target_no_response` |
| Responder rejected proposal | `observed` | `failed` |
| Response could not be bound | `not_testable` | `failed` |
| Responder presence | `observed` | `negotiated` for a selection, otherwise `offered` |
| Main Mode policy selection | `negotiated` | `negotiated` |
| Other reported transform identifiers | `offered` | `offered` |

A clean response makes a mixed run `completed`. Each rejected attempt keeps
its own NOTIFY. A rejection without a successful response yields `rejected`.
A rejection or experimental responder presence alone leaves both hygiene
assessments `unknown`. A selected classical group produces
`ike_classical_kex_selected`. An offer alone retains
`ike_classical_kex_offered`. See the
[confidence rules](./ike-scan-backend-adr.md#5-trust-and-claim-limits).

## Projection rules

JSON serializes the complete canonical evidence. JSONL and Nuclei copy the
fields onto findings only when all evidence supporting that finding agrees; a
finding that spans multiple modes carries `ike_exchange_modes` rather than
choosing one. Each JSONL `ike_probes` row includes the evidence ID, type,
algorithm or NOTIFY name, observation type and confidence. The summary
also includes `ike_dependency_status` for scans without findings. Strict Nuclei output remains finding-only by its external contract.
CBOM places the same fields in occurrence `additionalContext` and namespaced
scan properties when no crypto component exists; the zero-component property
projection is isolated in `output/cbom_ike_metadata.py`; it does not re-parse
notes.
Rich groups records by observation type and displays the exchange mode,
transport, probe state and confidence beside each record.
