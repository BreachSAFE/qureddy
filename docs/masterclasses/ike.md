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

**Can a VPN gateway reject all three probes and still accept IKEv1?**
Our strongSwan gateway did. Compare the [three rejections, 600 C](../samples/ike/strongswan-default-replay.pdf)
with the [Main Mode reply, 300 F](../samples/ike/strongswan-main-replay.pdf).
These reports replay the recorded replies. The earlier [lab report](../samples/ike/strongswan-matrix.pdf)
also shows an IKEv2 cookie challenge and six authenticated tunnel tests.

## Contents

1. [Read the exchange](#1-read-the-exchange)
2. [Reconstruct a rejection](#2-reconstruct-a-rejection)
   1. [Why did strongSwan reject IKEv1?](#21-why-did-strongswan-reject-ikev1)
3. [Distinguish offers from selections](#3-distinguish-offers-from-selections)
4. [Assess a quantum protection claim](#4-assess-a-quantum-protection-claim)

## 1. Read the exchange

IKE establishes security associations (SAs) for IPsec. In IKEv2 the
initial exchange negotiates algorithms and exchanges key material.
IKE_AUTH authenticates the parties and normally creates the first Child
SA. The Child SA determines how user traffic is protected. Discovery
observes only part of this process.

Use the [IKE guide](../scans/ike.md#5-interpret-the-result) to interpret
each reply in `scan.json`. Read the three exchange modes separately.
IKEv1 Main and Aggressive Mode describe legacy behavior.
[RFC 9395](https://www.rfc-editor.org/rfc/rfc9395.html) deprecated IKEv1.
For the IKEv2 exchange boundaries see
[RFC 7296 §1.2](https://www.rfc-editor.org/rfc/rfc7296.html#section-1.2).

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

An `observed` reply tells you the gateway answered. The `failed` state
describes the proposal. The [classifier](../../src/qureddy/scanners/ike/classify.py)
keeps the notification out of the algorithm inventory.

### 2.1 Why did strongSwan reject IKEv1?

The same gateway [rejected the default proposals](../samples/ike/strongswan-default-replay.pdf)
and [selected a Main Mode policy](../samples/ike/strongswan-verified.pdf)
when the lab client changed its offer. The gateway configuration stayed
the same. The strongSwan log explains why the results differ.

| Exchange | What strongSwan recorded | What to check |
| --- | --- | --- |
| IKEv1 Main Mode, default | The received proposals included 3DES with SHA-1 or MD5 and MODP 1024. The log recorded `no proposal found`. | Compare each complete client proposal with the gateway policy. |
| IKEv1 Main Mode, matched | The responder selected AES-256-CBC, SHA-256 and MODP 2048. | Check the authentication method and lifetime in the selected policy. This run used RSA signatures and 28,800 seconds. |
| IKEv1 Aggressive Mode | Both runs used the default proposals. Both recorded `no proposal found`. | Review the policy for this mode separately. |
| IKEv2 | Both runs recorded `no IKE config found` for the client address. | Check which connection profile matches the client and gateway addresses. |

The client saw notification 14 for both kinds of failure. Only the gateway
log distinguished them. Treat a rejection as evidence about that attempt.
A gateway can reject every default proposal and still support IKEv1.

## 3. Distinguish offers from selections

The [probe plan](../../src/qureddy/scanners/ike/scanner.py) handles each
mode independently. With NAT traversal enabled, QuReddy tries UDP 4500
first. An observed responder for that mode suppresses its fallback.
A result on one transport cannot describe all other routes.

| Evidence | Confidence in the recorded claim | What the reviewer can say |
| --- | --- | --- |
| Named rejection | High | A responder rejected that proposal. Its identity still needs authentication. |
| Matching Main Mode selection | Medium | The entire reply matched a complete sender proposal recorded for that attempt. |
| Other reported transforms | Low | Treat them as offers. No authenticated session is established by this evidence. |
| Silence | No demonstrated support | A missing reply cannot distinguish a silent policy from a filtered or lost packet. |

The [evidence builder](../../src/qureddy/scanners/ike/evidence.py) keeps
the exchange mode, transport and attempt together. Inspect those fields
before combining answers. One mode can return an explicit rejection
while another produces a usable response. The Main Mode handshake alone
confirms IKEv1 support. Stock `ike-scan` omits the sender alternatives,
so the transform rows default to `offered`.

In the [loopback check](../scans/ike.md#5-interpret-the-result), the client
encoded a 28,800-second lifetime in four bytes. The responder used two bytes
and reordered the attributes. [IANA permits either lifetime encoding](https://www.iana.org/assignments/ipsec-registry/ipsec-registry.xhtml).
QuReddy compares decoded values within a single numbered transform and
checks the exchange cookies against the reply. A match establishes which
Phase 1 policy the responder selected. Peer authentication comes later.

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

In the [first replay](../samples/ike/strongswan-default-replay.pdf),
`evidence/0001` carries **600 C** for the reply. The two other
notifications add zero points. `summary.readiness` stays `unknown`
because the responder selected no algorithms. In the [second replay](../samples/ike/strongswan-main-replay.pdf),
follow `evidence/0000` from the protocol factor to **CWE-327**. This
Main Mode reply confirms IKEv1 support and triggers
the [IKEv1 exposure rule](../reports/quscore-methods.md#7-ike-exposure).
