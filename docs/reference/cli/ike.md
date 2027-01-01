<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# `qureddy scan ike`

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

```text
qureddy scan ike [OPTIONS] TARGET
```

## Contents

1. [Target syntax](#target-syntax)
2. [IKE options](#ike-options)
3. [Destination port selection](#destination-port-selection)
4. [Discovery outcomes](#discovery-outcomes)

## Target syntax

Use brackets around IPv6 addresses with a port. Omit credentials, paths, query strings and fragments.

| Accepted forms | Examples |
| --- | --- |
| Host or IP, UDP 500 by default | `vpn.example.org`, `vpn.example.org:4500` |
| `ike://` | `ike://vpn.example.org`, `ike://[2001:db8::1]:500` |

## IKE options

Set [`QUREDDY_OPENSSL`](environment.md#openssl-selection) to the absolute path
of the OpenSSL executable for native IKE. QuReddy checks it before the first
request. The Docker image supplies the path. Offline replay skips this check.

Use an [IKE target](#target-syntax) with an optional UDP port (default 500).
The [shared options](../cli.md#shared-scan-options) apply.

| Option | Default | Effect |
| --- | --- | --- |
| `--no-local-sessions` | Off | Skip the read-only check for [installed strongSwan sessions](../../scans/ike.md#21-read-an-installed-session) on this client. Discovery runs either way. |
| `--strongswan-log FILE` | Off | [Review one completed strongSwan session](../../scans/ike.md#81-review-strongswan-sessions-offline) per file. Repeat for the same target IP and initial port. Offline input excludes live probe settings. |
| `--ike-scan PATH` | `ike-scan` | Select the stock executable by name or path |
| `--timeout SECONDS` | `8` | Allow 1 to 300 seconds per probe |
| `--source-port PORT` | `0` | Pass a value from 0 to 65535 to `ike-scan --sport`. Zero requests an ephemeral port. |
| `--nat-t` | Off | Try NAT traversal on UDP 4500 first |
| `--verify-main` | Off | [Verify the Main Mode selection](../../scans/ike.md#5-interpret-the-result) on `127.0.0.1`. Requires a distinct nonzero source port, `dumpcap` and `tshark`. |

## Destination port selection

Specifying `:4500` sets the destination port. Add `--nat-t` to send NAT
traversal framing. [Compare the same listener with both formats](../../scans/ike.md#7-verify-against-a-local-responder).

With `--nat-t`, each mode that gets no reply on 4500 tries the target port
if it differs from 4500. The source port is a separate option.

```sh
qureddy scan ike vpn.example.org:4500 --nat-t --format json
```

## Discovery outcomes

[IKE exposure](../../reports/quscore-methods.md#7-ike-exposure) scores a
valid reply **600 C**, a weak IKEv2 transform **450 D** and confirmed
IKEv1 support **300 F**. Silence alone leaves the score absent.
[Silence or rejection](../failure-categories.md#1-category-table) can exit
`0` with `unknown` readiness. Exit status records whether the scan completed.
Readiness describes the cryptography that the evidence establishes.

[Shared options](../cli.md#shared-scan-options) · [IKE walkthrough](../../scans/ike.md) · [Output formats](output.md)
