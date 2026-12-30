<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# Scan an IKE endpoint

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

Use the optional stock `ike-scan` executable to collect lower-trust IKE discovery evidence from
an endpoint you are authorized to test.

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Run a direct scan](#2-run-a-direct-scan)
3. [Probe NAT-T](#3-probe-nat-t)
4. [Write machine output](#4-write-machine-output)
5. [Interpret the result](#5-interpret-the-result)
6. [Troubleshoot](#6-troubleshoot)
7. [Verify against a local responder](#7-verify-against-a-local-responder)
8. [Related documentation](#8-related-documentation)

## 1. Prerequisites

The [Docker image](docker.md) includes `ike-scan`. For a native installation,
install [QuReddy](install.md) and stock `ike-scan`. Check both executables.

```bash
ike-scan --version
qureddy scan ike --help
```

Direct IKE normally targets UDP 500. NAT traversal (`--nat-t`) normally
targets UDP 4500. Both modes pass a source port of `0` to `ike-scan` by
default, which asks the operating system for an ephemeral port. Use
`--source-port` if a gateway requires a specific source port. Binding
a low port may require additional privileges.

If the executable is not on `PATH`, select it explicitly:

```bash
qureddy scan ike free-nl.hide.me --ike-scan /absolute/path/to/ike-scan
```

## 2. Run a direct scan

The default target port is UDP/500:

```bash
qureddy scan ike free-nl.hide.me
```

Use an explicit target port when required:

```bash
qureddy scan ike ike://free-nl.hide.me:500
```

## 3. Probe NAT-T

Use `--nat-t` to probe RFC 3947 framing on UDP/4500 first. QuReddy probes the target port for an
individual exchange mode only when the NAT-T probe did not return an observed responder record.

```bash
qureddy scan ike free-nl.hide.me --nat-t
```

## 4. Write machine output

Each command below starts a new scan. Use the final command to write
several reports from one capture.

```bash
qureddy scan ike free-nl.hide.me --nat-t --format json > vpn.json
qureddy scan ike free-nl.hide.me --nat-t --format jsonl > vpn.jsonl
qureddy scan ike free-nl.hide.me --nat-t --format cbom > vpn.cdx.json
qureddy scan ike free-nl.hide.me --nat-t --output-dir evidence/vpn
```

To save a PDF and its supporting JSON from one scan, choose a fresh directory.

```bash
qureddy scan ike free-nl.hide.me --nat-t --format pdf --format json -o evidence/vpn-review
```

In `evidence/vpn-review/`, open the PDF named for the gateway, port and
UTC completion time. Use `scan.json` to check each proposal. For a PDF
alone, use `--format pdf -o gateway.pdf`.
See [PDF requirements](../reference/cli.md#10-output-formats).

## 5. Interpret the result

Read each exchange separately. A `completed` scan can include rejected attempts.
A NOTIFY applies only to its own probe. Silence leaves support unknown.

[![Silence leaves support unknown. A rejection applies to that probe. A matching Main Mode selection describes Phase 1 policy, while other reported transforms count as offers.](../diagrams/scanners/ike-probe.svg)](../diagrams/scanners/ike-probe.svg)

<details>
<summary>Interpret one IKE probe at a time</summary>

```mermaid
flowchart TD
    accTitle: Interpret one IKE probe at a time
    accDescr: Silence leaves support unknown. A rejection applies to that probe. A matching Main Mode selection describes Phase 1 policy, while other reported transforms count as offers.
    Probe["One IKE probe"]:::focus
    Probe -->|Silence| Unknown["Support unknown"]
    Probe -->|Rejection| Notify["Record the NOTIFY"]
    Probe -->|Transforms| Mode{"Matching Main Mode SA?"}
    Mode -->|Yes| Selected["Phase 1 policy selection"]:::result
    Mode -->|No| Offered["Reported offers"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

**When does IKE score 300 (F)?** A confirmed IKEv1 Main or Aggressive
Mode response triggers `ike.v1.present` and [CWE-327](https://cwe.mitre.org/data/definitions/327.html).
QuReddy assigns its minimum score once, even if the gateway also supports
IKEv2. The factor cites the responding mode. Tunnel authentication and
traffic protection remain unassessed.

[RFC 9395 §3](https://www.rfc-editor.org/rfc/rfc9395.html#section-3)
deprecates IKEv1. [NIST SP 800-77 Rev. 1 §3.11](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-77r1.pdf#page=52)
advises against new deployments and recommends migration to IKEv2 where
possible. The numeric score comes from [QuReddy policy](../../src/qureddy/core/protocol_score.py).

**Why is QuScore blank?** Silence, a rejected proposal or an IKEv2 response
alone cannot confirm IKEv1 support.

Follow [three strongSwan rejections](../masterclasses/ike.md#2-reconstruct-a-rejection)
from six evidence records to one finding. The saved report explains
why `summary.quscore` is absent in `summary.quscore_reason`.

Confidence is high for responder presence and named rejections. A matching
Main Mode SA is a medium-confidence `negotiated` selection of Phase 1 policy.
Other transform reports, including experimental IKEv2 inventory, remain
low-confidence offers. Findings inherit the lowest confidence among their
supporting records.

The backend does not prove a bound accepted proposal, peer authentication, IKE_AUTH, Child-SA,
ESP/AH, tunnel establishment, RFC 9370 additional key exchange completion, favorable post-quantum
readiness, or HNDL protection. Overall IPsec HNDL exposure remains unknown.

## 6. Troubleshoot

Check whether the tool completed. A probe can finish without a reply.
That leaves the responder’s policy unknown. A process timeout interrupts
the measurement and carries a separate failure category.

| Exit | Meaning | Action |
| ---: | --- | --- |
| `0` | Scan completed, including silence or explicit rejection | Inspect the structured status and findings |
| `2` | The `ike-scan` process timed out or its output was malformed | Recheck reachability, timeout, and tool output |
| `3` | `ike-scan` is missing or unusable | Install it or pass `--ike-scan /absolute/path` |
| `4` | Target or option is invalid | Correct the command syntax |

Use `-vv` for bounded process diagnostics. Diagnostic logs go to standard error.

## 7. Verify against a local responder

In our strongSwan lab the gateway listened on UDP 500, published on
loopback as UDP 1500. With that port mapping in place, run the native CLI
from the host and choose a fresh output directory.

```bash
qureddy scan ike localhost:1500 --format pdf --format json --format rich -o reports/strongswan
```

| Two scans of the same strongSwan gateway | Gateway response | QuScore |
| --- | --- | --- |
| [Default proposals](../samples/ike/strongswan-rejected.pdf) | Three `NO_PROPOSAL_CHOSEN` replies | Ungraded |
| [Lab proposal matched to the responder](../samples/ike/strongswan-confirmed.pdf) | IKEv1 Main Mode accepted, `ike.v1.present` | **300 (F)** |

The second run used a custom lab proposal. The command above sends the
default proposals. If the gateway rejects them, compare the proposed
transforms with its configured policy before drawing conclusions about
IKEv1 support.

[Check the IKEv1 scoring rule](../quscore-methods.md#7-ikev1-exposure) · [Trace the rejection](../masterclasses/ike.md#2-reconstruct-a-rejection)

## 8. Related documentation

- [CLI reference](../reference/cli.md)
- [Failure categories](../reference/failure-categories.md)
- [Generate a CBOM](generate-a-cbom.md)
- [How QuReddy assigns IKE probe states](../../src/qureddy/scanners/ike/evidence.py)
