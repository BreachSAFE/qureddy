<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# `qureddy scan ssh`

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

```text
qureddy scan ssh [OPTIONS] TARGET
```

## Contents

1. [Target syntax](#target-syntax)
2. [SSH and SFTP inputs](#ssh-and-sftp-inputs)
3. [Server offers](#server-offers)

## Target syntax

Use brackets around IPv6 addresses with a port. Omit credentials, paths, query strings and fragments.

| Accepted forms | Examples |
| --- | --- |
| Host or IP, TCP 22 by default | `example.org`, `example.org:2222`, `[2001:db8::1]:22` |
| `ssh://`, `sftp://` | `ssh://example.org`, `sftp://example.org:2222` |

## SSH and SFTP inputs

Use an [SSH target](#target-syntax) with optional port (default 22).
`--timeout SECONDS` sets a socket timeout from 1 to 300 seconds, default
`8`. The [shared options](../cli.md#shared-scan-options) apply.

```sh
qureddy scan ssh ssh://host.example.org --format json
qureddy scan ssh sftp://files.example.org:2222 --format cbom
```

## Server offers

The scanner reads the server identification and KEXINIT proposal, then
disconnects before login. The [offer QuScore](../../how-to/scan-ssh.md#4-read-the-verdict)
describes advertised algorithms. A hybrid offer can earn a grade while
`summary.readiness` stays `unknown`.

[Shared options](../cli.md#shared-scan-options) · [SSH walkthrough](../../how-to/scan-ssh.md) · [Output formats](output.md)
