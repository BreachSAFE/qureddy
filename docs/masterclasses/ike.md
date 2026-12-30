<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# IKE masterclass

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md)

**The same strongSwan gateway rejected all three default proposals, then
accepted a matching IKEv1 Main Mode proposal.** Compare the
[ungraded report](../samples/ike/strongswan-rejected.pdf) with the
[300 (F) report](../samples/ike/strongswan-confirmed.pdf). The walkthrough
below reconstructs the first run.

## Contents

1. [Read the exchange](#1-read-the-exchange)
2. [Reconstruct a rejection](#2-reconstruct-a-rejection)
3. [Distinguish offers from selections](#3-distinguish-offers-from-selections)
4. [Assess a quantum protection claim](#4-assess-a-quantum-protection-claim)

## 1. Read the exchange

IKE establishes security associations (SAs) for IPsec. In IKEv2 the
initial exchange negotiates algorithms and exchanges key material.
IKE_AUTH authenticates the parties and normally creates the first Child
SA. The Child SA determines how user traffic is protected. Discovery
observes only part of this process.

[The IKE guide](../how-to/scan-ike.md) covers collection. This lesson
starts with the resulting `scan.json`. Read the three exchange modes
separately. IKEv1 Main and Aggressive Mode describe legacy behavior.
[RFC 9395](https://www.rfc-editor.org/rfc/rfc9395.html) deprecated IKEv1.
For the IKEv2 exchange boundaries see
[RFC 7296 §1.2](https://www.rfc-editor.org/rfc/rfc7296.html#section-1.2).

[![No reply leaves support unknown. A rejection confirms a reply. A selection gives limited policy evidence. Authentication and Child SA details require separate session evidence.](../diagrams/masterclasses/ike-response-limits.svg)](../diagrams/masterclasses/ike-response-limits.svg)

<details>
<summary>What an IKE reply can establish</summary>

```mermaid
flowchart TD
    accTitle: What an IKE reply can establish
    accDescr: No reply leaves support unknown. A rejection confirms a reply. A selection gives limited policy evidence. Authentication and Child SA details require separate session evidence.
    Q["One exchange on one transport"]:::focus --> Reply{"What arrived?"}
    Reply -->|Nothing| U["Support unknown"]
    Reply -->|Rejection| N["Rejected this proposal"]:::result
    Reply -->|Transforms| P["Inspect mode and binding"]
    P --> M["Matching IKEv1 Main Mode<br/>Phase 1 selection"]
    P --> O["Other transform reports<br/>offers only"]
    M -.-> Gap["Still need authenticated session<br/>and Child SA evidence"]
    O -.-> Gap
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 2. Reconstruct a rejection

The local capture recorded `scan.status = rejected` and
`scan.total_attempts = 3`. Each attempt produced a mode record and a
notification. The `ike.proposal.rejected` finding links the three
notifications. Follow those links to recover the exact spelling in
each response.

```bash
jq -r '
  INDEX(.evidence[]; .id) as $records
  | .findings[] | select(.rule_id == "ike.proposal.rejected")
  | .evidence_ids[] as $id | $records[$id]
  | [.ike_exchange_mode, .transport, .observation_type, .probe_state, .algorithm]
  | @tsv' scan.json
```

| Exchange | Transport | Observation | Probe state | Recorded notification |
| --- | --- | --- | --- | --- |
| `ikev1_main` | `udp` | `observed` | `failed` | `NO-PROPOSAL-CHOSEN` |
| `ikev1_aggressive` | `udp` | `observed` | `failed` | `NO-PROPOSAL-CHOSEN` |
| `ikev2` | `udp` | `observed` | `failed` | `NO_PROPOSAL_CHOSEN` |

**Why can an observed probe fail?** The reply arrived, so the observation
is real. The proposal failed. The [classifier](../../src/qureddy/scanners/ike/classify.py)
leaves the finding's algorithm empty because the notification names a
reason for rejection. Copying that label into an algorithm inventory
would create a fictitious cryptographic asset.

## 3. Distinguish offers from selections

The [probe plan](../../src/qureddy/scanners/ike/scanner.py) handles each
mode independently. With NAT traversal enabled, QuReddy tries UDP 4500
first. An observed responder for that mode suppresses its fallback.
A result on one transport cannot describe all other routes.

| Evidence | Confidence in the recorded claim | What the reviewer can say |
| --- | --- | --- |
| Named rejection | High | A responder rejected that proposal. Its identity still needs authentication. |
| Matching Main Mode selection | Medium | A Phase 1 policy choice was observed for the submitted exchange. |
| Other reported transforms | Low | Treat them as offers. No authenticated session is established by this evidence. |
| Silence | No demonstrated support | A missing reply cannot distinguish a silent policy from a filtered or lost packet. |

The [evidence builder](../../src/qureddy/scanners/ike/evidence.py) keeps
the exchange mode, transport and attempt together. Inspect those fields
before combining answers. One mode can return an explicit rejection
while another produces a usable response.

## 4. Assess a quantum protection claim

Suppose a gateway's documentation advertises additional key exchanges.
Which exchanges completed in the session that carried the traffic?
[RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html) defines how IKEv2
can combine multiple key exchanges. An advertised transform does not
establish completion.

For a tunnel review, match the gateway's authenticated session record to
the peer, completed key exchanges and negotiated Child SA for the traffic
in question. Keep the authentication algorithm separate from the key
exchange. A signing certificate alone cannot describe the traffic keys.

The rejected proposals leave `summary.readiness` at `unknown` and
`summary.quscore` empty. In the second run the matching proposal produced
`ike.mode.responded`. Follow `evidence/0000` in the [PDF](../samples/ike/strongswan-confirmed.pdf)
from the protocol factor to the **CWE-327** finding. That response meets
the [IKEv1 exposure rule](../quscore-methods.md#7-ikev1-exposure).
