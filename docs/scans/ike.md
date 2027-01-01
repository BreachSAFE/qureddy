<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# Scan an IKE endpoint

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Scans](README.md)

Check whether a VPN gateway responds to Internet Key Exchange (IKE)
probes, whether it accepts IKEv1 and which algorithms it reports.
Replace `vpn.example.org` with
a gateway you are authorized to test. To review the evidence offline,
[compare responses from the same lab gateway](#4-write-machine-output).

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Run a direct scan](#2-run-a-direct-scan)
   1. [Read an installed session](#21-read-an-installed-session)
3. [Probe NAT-T](#3-probe-nat-t)
4. [Write machine output](#4-write-machine-output)
5. [Interpret the result](#5-interpret-the-result)
6. [Troubleshoot](#6-troubleshoot)
7. [Verify against a local responder](#7-verify-against-a-local-responder)
   1. [Trace the selection in KRYPTONITE](#71-trace-the-selection-in-kryptonite)
8. [Check the tunnels](#8-check-the-tunnels)
   1. [Review strongSwan sessions offline](#81-review-strongswan-sessions-offline)
   2. [Compare two tunnels in KRYPTONITE](#82-compare-two-tunnels-in-kryptonite)
9. [Import findings into DefectDojo](#9-import-findings-into-defectdojo)
10. [Related documentation](#10-related-documentation)

## 1. Prerequisites

With saved strongSwan initiator logs, [go straight to offline review](#81-review-strongswan-sessions-offline).
Live discovery requires `ike-scan`. A local VPN client is optional.

The [Docker image](../getting-started/docker.md) includes `ike-scan`. For a native installation,
install [QuReddy](../getting-started/install.md) and stock `ike-scan`. Check both executables.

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
qureddy scan ike vpn.example.org --ike-scan /absolute/path/to/ike-scan
```

## 2. Run a direct scan

The default target port is UDP/500:

```bash
qureddy scan ike vpn.example.org
```

Use an explicit target port when required:

```bash
qureddy scan ike ike://vpn.example.org:500
```

QuReddy asks `ike-scan` to try IKEv1 Main Mode, IKEv1 Aggressive Mode
and IKEv2. It records a separate result for each mode. A reply tells
you how the gateway handled the proposal it received. Other proposals
can produce different replies from that same gateway.

### 2.1 Read an installed session

The gateway can use any IKE implementation. If this machine already has
a strongSwan tunnel, QuReddy also asks the local client for its
[installed sessions](https://docs.strongswan.org/docs/latest/swanctl/swanctlListSas.html).
The client must allow `swanctl` to read `/var/run/charon.vici`.
QuReddy skips this step if the tool or socket is unavailable.
Use `--no-local-sessions` to collect gateway replies alone.

QuReddy matches the peer IP and current UDP port. A hostname must resolve
to one distinct IP. The client must have initiated the session and have an
installed ESP Child SA, the part of the tunnel that protects data traffic.
The report lists the selected IKE and ESP algorithms and any packet counts.
It leaves the authentication method and IKEv1 exchange mode unspecified.

[Compare two scans with active tunnels](../samples/ike/installed-sessions.pdf).
Both gateways stayed silent during discovery. The local client reported
an IKEv2 session on UDP 1501 and an IKEv1 session on UDP 1502.
Each tunnel had carried two packets in each direction. The scan preserved
`no_response` for the new attempts and reported each tunnel separately.

## 3. Probe NAT-T

Use `--nat-t` to probe RFC 3947 framing on UDP/4500 first. QuReddy probes the target port for an
individual exchange mode only when the NAT-T probe did not return an observed responder record.

```bash
qureddy scan ike vpn.example.org --nat-t
```

## 4. Write machine output

Use a fresh directory to keep the replies, findings and inventory
from one scan together.

```bash
qureddy scan ike vpn.example.org --format nuclei --output-dir evidence/vpn
```

Open the files in `evidence/vpn/` to trace a result from reply to finding.

| File | What to check |
| --- | --- |
| `scan.json` | Each mode, the response and the evidence behind each finding |
| `scan.cdx.json` | Cryptographic inventory for a CBOM viewer |
| `scan.nuclei.jsonl` | Findings for [DefectDojo](#9-import-findings-into-defectdojo) |

These [exposure reports](../reports/quscore-methods.md#7-ike-exposure)
replay four sets of recorded lab replies. A notification can carry the score
even when the gateway selected zero algorithms. In the two strongSwan runs,
only the client's Main Mode proposal changed.

| Report | Score | CBOM components | Nuclei findings | Scored evidence |
| --- | ---: | ---: | ---: | --- |
| [strongSwan rejected all three proposals](../samples/ike/strongswan-default-replay.pdf) | **600 C** | [0](../samples/ike/strongswan-default-replay.cdx.json) | [1](../samples/ike/strongswan-default-replay.nuclei.jsonl) | `evidence/0001` |
| [strongSwan accepted IKEv1 Main Mode](../samples/ike/strongswan-main-replay.pdf) | **300 F** | [4](../samples/ike/strongswan-main-replay.cdx.json) | [3](../samples/ike/strongswan-main-replay.nuclei.jsonl) | `evidence/0000` |
| [Libreswan rejected IKEv2 setup](../samples/ike/libreswan-reply.pdf) | **600 C** | [0](../samples/ike/libreswan-reply.cdx.json) | [1](../samples/ike/libreswan-reply.nuclei.jsonl) | `evidence/0003` |
| [OpenIKED reported group 2](../samples/ike/openiked-weak.pdf) | **450 D** | [5](../samples/ike/openiked-weak.cdx.json) | [3](../samples/ike/openiked-weak.nuclei.jsonl) | `evidence/0006` |

Find the same report-local ID in the PDF and the CBOM's
`qureddy:scan.quscore_factors` property. In `scan.json`, follow
`summary.quscore.factors[0].source` to the matching `evidence[].id`.

To write a PDF and its supporting JSON, run the following command.

```bash
qureddy scan ike vpn.example.org --nat-t --format pdf --format json -o evidence/vpn-review
```

In `evidence/vpn-review/`, open the PDF named for the gateway, port and
UTC completion time. Use `scan.json` to check each proposal. For a PDF
alone, use `--format pdf -o gateway.pdf`.
See [PDF requirements](../reference/cli/output.md).

## 5. Interpret the result

Start with `scan.status`. A collection failure takes precedence over these outcomes.

| Status | Evidence | Next step |
|---|---|---|
| `completed` | At least one mode returned a handshake. | Review each responding mode and any rejected attempts separately. |
| `rejected` | Every reported notification was `NO_PROPOSAL_CHOSEN`. Some attempts may have been silent. | Compare the client's IKE settings with the approved VPN policy. Correct any mismatch and retry. |
| `notified` | The gateway sent a different notification, such as an IKEv2 cookie challenge or key exchange mismatch. | Read the notification and the recommended action for that attempt. |
| `no_response` | The scan recorded neither a handshake nor a notification. | Check the gateway address and the network path from this client. |

The report names all three failed modes only when each attempt has a matching rejection.
Use the mode, transport and attempt number to trace each reply in `scan.json`.

[![Silence leaves support unknown. A rejection applies to that probe. A matching Main Mode selection describes Phase 1 policy, while other reported transforms count as offers.](../diagrams/scanners/ike-probe.svg)](../diagrams/scanners/ike-probe.svg)

**When does IKE score 300 (F)?** A confirmed IKEv1 Main or Aggressive
Mode response triggers `ike.v1.present` and [CWE-327](https://cwe.mitre.org/data/definitions/327.html).
QuReddy assigns its minimum score once, even if the gateway also supports
IKEv2. The factor cites the responding mode. Tunnel authentication and
traffic protection remain unassessed.

[RFC 9395 §3](https://www.rfc-editor.org/rfc/rfc9395.html#section-3)
deprecates IKEv1. [NIST SP 800-77 Rev. 1 §3.11](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-77r1.pdf#page=52)
advises against new deployments and recommends migration to IKEv2 where
possible. BreachSAFE assigns the [exposure points](../../src/qureddy/data/registry.json).

**What can a reply prove?** A notification or IKEv2 handshake earns
[600 C](../reports/quscore-methods.md#7-ike-exposure) for limited exposure.
The [Libreswan replay](../samples/ike/libreswan-reply.pdf) shows a rejected
proposal. The [OpenIKED replay](../samples/ike/openiked-weak.pdf) shows
group 2, which lowers the score to **450 D**. Silence and collection
errors alone leave the score absent.

Follow [three strongSwan rejections](../masterclasses/ike.md#2-reconstruct-a-rejection)
from six evidence records to one finding. The original strongSwan reports
below preserve the earlier IKEv1-only scoring method.

**Did the gateway select this policy?** The handshake confirms IKEv1 support
and sets the score. Stock `ike-scan` prints the reply and omits the sender’s
alternatives. By default the algorithms stay `offered`.

For a responder on your own machine, verify the selection during the same run.
The example assumes the responder listens on loopback UDP 1500.

```bash
qureddy scan ike 127.0.0.1:1500 --source-port 34567 --verify-main --format json -o scan.json
```

On macOS and Linux, `--verify-main` requires `dumpcap` with loopback capture
permission and `tshark` on `PATH`. Use `127.0.0.1` and a free, distinct source
port. The option also works with `--nat-t`. QuReddy observes up to two initial
Main Mode messages on that port pair for up to three seconds, then removes
the temporary capture. The client sends the same proposals as before.

| What the evidence shows | What the report says |
| --- | --- |
| One complete sender alternative matches the reply, transform number and tool output for this exchange | `probe_state=negotiated`. The PDF says **Phase 1 policy selected**. Inspect `probe_result.ike_main_offers` for the alternatives. |
| The tool returns a handshake but the capture is incomplete, unsupported or inconsistent | The algorithms stay `offered`. The PDF says **Handshake returned**. |
| The responder rejects the proposal | Read the notification and compare the client proposal with the gateway policy. |

Peer authentication, tunnel establishment, additional key exchanges and HNDL
protection require separate [tunnel evidence](#8-check-the-tunnels).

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

**Why did the gateway reject the exchange?** Run with `-vv --json-logs`
and look for `ike_scan.completed` on standard error. Each event pairs the
mode and transport with the `ike-scan` exit code and the gateway reply.
For example, `return_code=0`, `status=rejected` and `notify_code=14`
mean that the tool finished and received `NO_PROPOSAL_CHOSEN`.

In the loopback lab, strongSwan logged two reasons for that same reply.
The Aggressive Mode proposals had no match. The IKEv2 peer configuration
covered a different client address. Correlate the timestamp and client
address with the gateway log. Check which peer profile matched before
comparing the allowed proposals. The notification alone cannot identify
the failed policy check.

## 7. Verify against a local responder

The lab maps loopback UDP 1500 to strongSwan UDP 500 and loopback UDP 4500
to its NAT traversal listener. With those listeners running, compare discovery
from the same client. `--no-local-sessions` isolates the replies.

```bash
qureddy scan ike 127.0.0.1:1500 --no-local-sessions
qureddy scan ike 127.0.0.1:4500 --nat-t --no-local-sessions
```

| Listener | Framing | Lab result |
| --- | --- | --- |
| UDP 1500 | Direct | Three proposal rejections, **600 C** |
| UDP 4500 | NAT-T | Three proposal rejections, **600 C** |
| UDP 4500 | Direct | Three unanswered attempts, unscored |

The port selects the destination. `--nat-t` selects the framing. The last
two rows show why a silent probe can miss a working gateway.

[Open the earlier lab report](../samples/ike/strongswan-matrix.pdf).
Page 1 compares the two experiments. Pages 2 through 6 preserve the five
original scanner reports under the earlier IKEv1-only scoring method.
Each report has a matching inventory and finding export below.

| Page | Path | Main Mode proposal | IKEv2 reply | Inventory | Findings |
| --- | --- | --- | --- | --- | --- |
| [2](../samples/ike/strongswan-rejected.pdf) | UDP | Default, rejected | Rejected | [CBOM](../samples/ike/strongswan-rejected.cdx.json) | [Nuclei](../samples/ike/strongswan-rejected.nuclei.jsonl) |
| [3](../samples/ike/strongswan-confirmed.pdf) | UDP | Matched, **300 F** | Rejected | [CBOM](../samples/ike/strongswan-confirmed.cdx.json) | [Nuclei](../samples/ike/strongswan-confirmed.nuclei.jsonl) |
| 4 | NAT-T | Default, rejected | Rejected | [CBOM](../samples/ike/strongswan-natt-rejected.cdx.json) | [Nuclei](../samples/ike/strongswan-natt-rejected.nuclei.jsonl) |
| 5 | NAT-T | Matched, **300 F** | Rejected | [CBOM](../samples/ike/strongswan-natt-confirmed.cdx.json) | [Nuclei](../samples/ike/strongswan-natt-confirmed.nuclei.jsonl) |
| 6 | NAT-T | Matched, **300 F** | Cookie challenge | [CBOM](../samples/ike/strongswan-cookie.cdx.json) | [Nuclei](../samples/ike/strongswan-cookie.nuclei.jsonl) |

The loopback gateway rejected Aggressive Mode in all five scans. The lab
adapter disabled storage of authentication material and restricted the target
to loopback. For the matched runs it supplied the gateway's Main Mode profile
(AES-256-CBC, SHA-256, MODP 2048 and RSA signatures). The command above uses
the default proposals. On page 6, the target shows the fallback port 1500.
All three replies arrived over NAT-T on UDP 4500.

**Compare the same client profile with verification enabled.** In the
[verified report](../samples/ike/strongswan-verified.pdf), the response changes
from **Handshake returned** on page 3 to **Phase 1 policy selected**. The
[CBOM](../samples/ike/strongswan-verified.cdx.json) records `negotiated` for
Main Mode. The [Nuclei export](../samples/ike/strongswan-verified.nuclei.jsonl)
keeps the same three findings. The score stays **300 F** because both runs
confirm IKEv1 support.

### 7.1 Trace the selection in KRYPTONITE

[Save the verified CBOM in CRYPT](../reports/sample-output.md#4-save-a-cbom-in-crypt).
Open its revision in **Reporting** and choose **Explore in KRYPTONITE**.
The saved lab revision retained the four components, three findings and
**300 F**. The downloaded CBOM matched the original JSON after parsing.

Follow the IKEv1 node to `AES_256`, `SHA2-256` and `modp2048`. The graph
links the High finding **Deprecated IKEv1 supported** to CWE-327. To see
why the other exchanges failed, [compare the responder log with the client
results](../masterclasses/ike.md#21-why-did-strongswan-reject-ikev1).

## 8. Check the tunnels

Two isolated strongSwan 5.9.12 peers used RSA certificates to authenticate
each mode. They installed a Child SA with AES-256-GCM, sent two echo
requests and received two replies. Both peers counted 168 bytes in each
direction on each of the six Child SAs. The test used native ESP first
and forced UDP encapsulation for the second pass.

The scanner and the peers answered different questions. A rejection
describes the proposal that reached the gateway. An installed Child SA
with increasing packet counters shows that the configured peers exchanged
protected traffic. [Trace the evidence](../masterclasses/ike.md#3-distinguish-offers-from-selections).

### 8.1 Review strongSwan sessions offline

**Which modes actually established a Child SA?** Open the [three-mode PDF](../samples/ike/strongswan-sessions.pdf).
Each exchange lists the IKE policy that authenticated the peers and the
separate ESP policy for data traffic.

From the repository root, replay three sanitized transcripts from the lab.

```bash
logs=tests/fixtures/ike-discovery
qureddy scan ike 192.0.2.20 \
  --strongswan-log "$logs/strongswan-main.txt" \
  --strongswan-log "$logs/strongswan-aggressive.txt" \
  --strongswan-log "$logs/strongswan-v2.txt" \
  --format pdf --format nuclei --output-dir ike-sessions
```

| Client log | IKE selection | ESP selection |
| --- | --- | --- |
| [Main Mode](../../tests/fixtures/ike-discovery/strongswan-main.txt) | AES-256-CBC, SHA-256, MODP 2048 | AES-256-GCM |
| [Aggressive Mode](../../tests/fixtures/ike-discovery/strongswan-aggressive.txt) | AES-256-CBC, SHA-256, MODP 2048 | AES-256-GCM |
| [IKEv2](../../tests/fixtures/ike-discovery/strongswan-v2.txt) | AES-256-GCM, SHA-384 PRF, ECP 384 | AES-256-GCM |

The [inventory](../samples/ike/strongswan-sessions.cdx.json) contains nine
components. The [three findings](../samples/ike/strongswan-sessions.nuclei.jsonl)
cover deprecated IKEv1, a recorded IKEv2 session and classical key exchange.
The IKEv1 exposure score remains **300 F**. Use the IKEv2 log alone to
review that session separately.

For your own review, supply one complete English
[`swanctl --initiate` transcript](https://docs.strongswan.org/docs/latest/swanctl/swanctlInitiate.html)
per file. Use the responder IP and initial port recorded in the transcript.
Include the network and exchange events, selected policies, successful
authentication for both peers and the completion line. QuReddy accepts up
to 16 files of 256 KiB each. A duplicate, incomplete or mismatched record
stops the whole import. Keep the original logs private. The report stores
a SHA-256 digest for each input and omits peer identities and SPIs.

The report time is the time of the review. The transcript supplies the
session history. UDP 4500 records IKE transport and can also appear with
MOBIKE. Check the [installed Child SA and traffic counters](https://docs.strongswan.org/docs/latest/swanctl/swanctlListSas.html)
on both peers to verify encapsulation and traffic.

### 8.2 Compare two tunnels in KRYPTONITE

**Both tunnels carried traffic with AES-256-GCM. Why did only one earn 300 F?**
The gateway on UDP 1502 accepted IKEv1 Aggressive Mode. QuReddy scores
that exposure even when ESP uses the same cipher as the IKEv2 tunnel.

[![KRYPTONITE compares the IKEv2 session on UDP 1501 with the IKEv1 Aggressive Mode session on UDP 1502.](../images/ike/ike-v2-vs-aggressive.png)](../images/ike/ike-v2-vs-aggressive.png)

| Lab endpoint | Peer authentication | Highest severity | Open the evidence |
| --- | --- | --- | --- |
| 192.0.2.20:1501 · IKEv2 | Pre-shared key (PSK) | Low · Classical key exchange, ECP 384 | [Graph](../images/ike/ike-1501-graph.png) · [PDF](../samples/ike/ikev2-psk.pdf) · [CBOM](../samples/ike/ikev2-psk.cdx.json) |
| 192.0.2.21:1502 · IKEv1 Aggressive Mode | RSA certificate | High · Deprecated IKEv1 | [Graph](../images/ike/ike-1502-graph.png) · [PDF](../samples/ike/ikev1-aggressive-rsa.pdf) · [CBOM](../samples/ike/ikev1-aggressive-rsa.cdx.json) |

[Save both CBOMs in CRYPT](../reports/sample-output.md#4-save-a-cbom-in-crypt).
In **KRYPTONITE → Compare**, select the two endpoints above. Open **Explore**
for UDP 1502 and follow the [CWE-327 path](../images/ike/ike-1502-cwe.png).
The [Main Mode comparison](../images/ike/ike-main-vs-aggressive.png) shows
how the same IKEv1 score can accompany different exchange evidence.

Each authenticated tunnel carried two echo requests and two replies.
Both peers counted 168 bytes in each direction. Under the current policy,
the IKEv2 session earns **600 C**. Its Low finding describes the classical
key exchange. PSK strength remains outside the exposure score.

A separate IKEv1 Aggressive Mode attempt with a PSK returned
`AUTHENTICATION_FAILED`. The responder logged `Aggressive Mode PSK disabled
for security reasons`. The responder kept that restriction. The successful
IKEv1 report above covers certificate authentication.

## 9. Import findings into DefectDojo

Select **Nuclei Scan** and minimum severity **Info**. Import one Nuclei file
per test so each finding stays with its scan. Match the evidence IDs in the
description to the original `scan.json` from your bundle. The report uses
short references such as `evidence/0005` for the sixth evidence record.

The [verified Nuclei file](../samples/ike/strongswan-verified.nuclei.jsonl)
contains one High finding for IKEv1, one Low finding for classical key
exchange and one Info finding for the two rejected proposals. A read-only
check with DefectDojo 3.6.201 parsed all three and the twelve findings
from the five earlier samples. The CycloneDX parser returned zero
vulnerability findings. QuReddy records cryptographic assets, exchange
properties and finding annotations in its CBOM. Keep that file for inventory.
[Read the export guide](../reference/cli/finding-exports.md#nuclei-and-email-exports).

## 10. Related documentation

- [CLI reference](../reference/cli.md)
- [Failure categories](../reference/failure-categories.md)
- [Generate a CBOM](../reports/cbom.md)
- [How QuReddy assigns IKE probe states](../../src/qureddy/scanners/ike/evidence.py)
