# How to scan an SSH / SFTP endpoint

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Scans](README.md)

Use `qureddy scan ssh` to see which algorithms an SSH or SFTP server
offers before login. The **SSH offer QuScore** shows how the strongest
exchange and the weakest alternatives affect the grade. To identify the
algorithm a specific transfer used, check the client or server session log.

## Contents

1. [Scan an endpoint](#1-scan-an-endpoint)
2. [OpenSSL is not required](#2-openssl-is-not-required)
3. [Machine output](#3-machine-output)
4. [Read the verdict](#4-read-the-verdict)
5. [Scan an allowlisted endpoint](#5-scan-an-allowlisted-endpoint)
6. [Related documentation](#6-related-documentation)

## 1. Scan an endpoint

[Install QuReddy](../getting-started/install.md) and replace the example hostname with a
server you are authorized to test. The first command uses TCP port 22.
The second checks an SFTP listener on port 2222.

```bash
qureddy scan ssh ssh.example.org
qureddy scan ssh sftp.example.org:2222
```

## 2. OpenSSL is not required

QuReddy reads the identification string and the server’s `KEXINIT` packet
over a TCP socket. The server advertises its algorithms before encryption
starts, so this scan runs without OpenSSL.

[![QuReddy reads the KEXINIT algorithm lists, closes the connection before login and grades the server’s offers.](../diagrams/scanners/ssh-before-login.svg)](../diagrams/scanners/ssh-before-login.svg)

## 3. Machine output

Use a fresh directory for the bundle. The query below requires `jq`.

```bash
qureddy scan ssh ssh.example.org:22 --output-dir reports/ssh
```

Read the grade and its evidence references from the same scan. The
[CycloneDX inventory](../reference/cbom.md#3-metadata) is in
`reports/ssh/scan.cdx.json`.

```sh
jq '.summary | {readiness, quscore_reason,
    offer: (.quscore | {scope, score, rating, factors})}' reports/ssh/scan.json
```

## 4. Read the verdict

**An SSH offer can earn a B while readiness stays `unknown`.** The
[offer grade](../reports/quscore-methods.md#3-ssh-offers) measures the server’s choices.
The scan stops before the client selects one.

In this [controlled comparison](../../tests/test_quscore_ssh.py), only
the key exchange list changed. Each server offered `ssh-ed25519` (+75),
`aes128-ctr` (+100) and `hmac-sha2-256` (+50). With the 300-point base,
those three factors account for 525 points.

| Key exchanges offered | Best | Weakest | QuScore | Readiness |
| --- | ---: | ---: | ---: | --- |
| `curve25519-sha256` | +50 | +50 | **625 (C)** | `quantum_vulnerable` |
| Both exchanges | +125 | +50 | **700 (B)** | `unknown` |
| `mlkem768x25519-sha256` | +125 | +125 | **775 (A)** | `unknown` |

Adding a hybrid exchange raised the best offer by 75 points. Removing the
classical fallback raised the weakest offer by another 75. Check client
support before removing any exchange.

- **`classically_weak`** indicates a weak offer. Follow each finding’s
  `evidence_ids` to the exchange, host key, cipher or MAC that triggered it.
- **No grade** means the scan lacked a qualifying set of offers. Check
  `summary.quscore_reason` and the [evidence requirements](../reports/quscore-methods.md#3-ssh-offers).

## 5. Scan an allowlisted endpoint

If a vendor limits SFTP access by source IP, run QuReddy from an
approved network or jump host. A filtered connection cannot supply
the server’s offer list. On [exit `2`](../reference/cli/diagnostics.md#process-status),
check `summary.failure_category` in the saved report before requesting
a firewall change. The scanner can also receive a malformed SSH response.

## 6. Related documentation

- [How to generate a CBOM](../reports/cbom.md)
- [CLI reference](../reference/cli.md)
