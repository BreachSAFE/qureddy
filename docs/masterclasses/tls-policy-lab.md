<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Verify TLS from the client through the gateway to the origin

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md) › [TLS security](tls-security.md)

**Why did a gateway rated 765 A return HTTP 502 on a request to an origin
rated 820 A+?** Both listeners passed QuReddy’s trust checks for `localhost`.
On one test request, the gateway expected a different service name and
rejected the origin’s certificate before forwarding the request.

A gateway terminates TLS. It reads the request and acts as a new TLS client
when it contacts the origin. The two connections have separate identities,
key exchanges and session histories. To establish which protections carried
a request, follow its ID across both connections.

[![A resumed client connection and a new origin connection carry the same request. A second request stops at the gateway when the origin name fails verification.](../diagrams/masterclasses/tls-delivery.svg)](../diagrams/masterclasses/tls-delivery.svg)

**Inspect this run** · [Gateway PDF](../samples/tls/delivery/gateway.pdf) · [Origin PDF](../samples/tls/delivery/origin.pdf) · [HTTP receipts](../samples/tls/delivery/receipts.jsonl) · [Certificate rejections](../samples/tls/delivery/rejections.jsonl)

## Contents

1. [Run the isolated lab](#1-run-the-isolated-lab)
2. [Match four observations to one request](#2-match-four-observations-to-one-request)
3. [Locate the failed trust check](#3-locate-the-failed-trust-check)
4. [Read the two QuScores](#4-read-the-two-quscores)

## 1. Run the isolated lab

From a QuReddy checkout, use Bash and Docker with Linux containers.
The [launcher](../../scripts/run-tls-policy-lab.sh) uses the QuReddy image
for the client, gateway, origin and scanner.

```bash
docker pull docker.io/breachsafe/qureddy:latest
./scripts/run-tls-policy-lab.sh
```

The first line of output gives the evidence directory. To choose where
to keep it, pass an existing parent directory to the launcher. Each run
creates a new subdirectory. A successful run ends with this line.

```text
PASS · 2 deliveries · 4 certificate rejections · 2 verified listener reports
```

The container runs with `--network none`. All services bind to loopback.
The [lab driver](../../scripts/tls_policy_lab.py) generates separate ML-DSA-87
identities in temporary memory and gives each client its own trust anchor.
A third, temporary listener presents an expired certificate for one check.
The reports contain public certificates. The host trust store stays unchanged.

## 2. Match four observations to one request

Open the [ten HTTP observations](../samples/tls/delivery/receipts.jsonl) or
your own `receipts.jsonl`. Each line records one side of an HTTP exchange. The **request** field joins the two connections.
The **source** and **destination** ports pair the two ends of each connection.
Ports change on every run.

**Trace A in the diagram.** The first request, `full`, established two new TLS sessions.
For `resume`, the client used a ticket from the first session. The gateway
opened a fresh TLS connection to the origin. These four observations
correspond to the upper trace in the diagram.

| Role | Source → destination | Reported TLS group | Resumed | HTTP |
| --- | --- | --- | --- | --- |
| `client` | 34868 → 38545 | **X25519MLKEM768** | Yes | 204 |
| `gateway-in` | 34868 → 38545 | **X25519MLKEM768** | Yes | 204 |
| `gateway-out` | 35142 → 35477 | **MLKEM1024** | No | 204 |
| `origin` | 35142 → 35477 | **MLKEM1024** | No | 204 |

Both legs reported **TLS 1.3** and `TLS_AES_256_GCM_SHA384`. The cipher
suite alone would hide the change in key exchange at the gateway.
The [TLS resumption rules](https://www.rfc-editor.org/rfc/rfc9846.html#section-2.2)
also matter here. A resumed connection uses state from an earlier session.
The lab checks the reported group and resumption flag at both peers.
It sends the request after the handshake and leaves early data disabled.

To see the four observations for `resume`, run this optional `jq` command in
your evidence directory or in [the saved sample directory](../samples/tls/delivery/).
The application logs each response as it returns, so the **origin** appears first.

```bash
jq -r 'select(.request == "resume") |
  [.role, .source, .destination, .protocol, .group, .resumed, .status] |
  @tsv' receipts.jsonl
```

**What if an origin record is missing?** The driver removes the origin
observation from an in-memory copy and repeats the check. The result is
`unresolved`. The original records stay intact. On a production gateway,
check the cache decision and upstream request logs before declaring delivery.

## 3. Locate the failed trust check

**Trace B in the diagram.** For `upstream-name`, the client verified the gateway at `localhost`.
The gateway connected to the same loopback origin but checked its certificate
against `other.invalid`. The certificate lists `localhost` and `127.0.0.1`.
The [service identity check](https://www.rfc-editor.org/rfc/rfc9525.html#section-6)
failed at the gateway.

1. The **gateway** logged verification error `62` under `gateway-out` in `rejections.jsonl`.
2. The **client and gateway** recorded HTTP 502 on port 38545.
3. The **origin** received a TLS connection attempt. Its HTTP handler received no request.

To see the failure from both ends, join the [rejections](../samples/tls/delivery/rejections.jsonl)
and [receipts](../samples/tls/delivery/receipts.jsonl) on the request ID.
The first row identifies the verifier. The next two identify the peers that saw the HTTP response.

```bash
jq -r 'select(.request == "upstream-name") |
  [.request, .role, (.code // .status), (.reason // .group)] |
  @tsv' rejections.jsonl receipts.jsonl
```

The codes below come from the lab's OpenSSL verifier.

| Request ID | Peer check that failed | Last HTTP observation |
| --- | --- | --- |
| `client-name` | Client expected a different gateway name (62) | None |
| `client-trust` | Client trusted only the origin certificate (18) | None |
| `expired` | Client rejected an expired test certificate (10) | None |
| `upstream-name` | Gateway expected a different origin name (62) | Gateway returned 502 |

For an upstream name mismatch, compare the gateway's configured service name
with the origin certificate's **subject alternative names**. Correct the route
or provision a certificate for the intended service. Keep name verification
enabled. Repeat the request and match the `gateway-out` and `origin` records.

## 4. Read the two QuScores

QuReddy scanned each listener separately using `localhost` as the expected
name. Both listeners verified successfully under the lab's trust anchors.
Both rejected the scanner's **X25519-only** control.

| Measured listener | Scope in `scan.json` | Key exchange points | QuScore in this run |
| --- | --- | ---: | ---: |
| [Gateway PDF](../samples/tls/delivery/gateway.pdf) | `session` | X25519MLKEM768 · +125 | **765 A** |
| [Origin PDF](../samples/tls/delivery/origin.pdf) | `tls_probe` | MLKEM1024 · +180 | **820 A+** |

The [55-point difference](../reports/quscore-methods.md#2-tls-and-starttls)
came entirely from the key exchange. Both assessments earned 300 base
points, 140 for the protocol, 110 for the cipher and 90 for the leaf issuer.
QuReddy observed the origin's group in its *alternate probe*. Each score
belongs to its own listener.

**Read the evidence IDs within each PDF.** The gateway selected its group
at `evidence/0000`. The origin declined that probe and negotiated MLKEM1024
at `evidence/0005`. Each report records the X25519-only rejection at
`evidence/0006` and the verified leaf at `evidence/0013`. Match the port
and scan ID before following an evidence reference across files.

For a fresh run, start with `summary.json`, written after both scans pass the lab checks.
In `gateway/` and `origin/`, compare the **PDF** and `scan.rich.txt` with
the observations in `scan.json`. The driver compares each certificate
fingerprint with that listener's public certificate and checks that
`scan.cdx.json` carries the same score, grade and scope.

For a deployment review, keep **listener policy**, **peer identity** and
**HTTP delivery** separate. The [wire capture](../concepts/why-hybrid-pq.md)
shows how to verify a listener's negotiation policy. The four records above
show how to follow a particular request through a gateway.
