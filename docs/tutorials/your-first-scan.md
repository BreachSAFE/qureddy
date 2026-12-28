# Your first post-quantum readiness scan

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Tutorials](README.md)

[![Diátaxis tutorial](https://img.shields.io/badge/Di%C3%A1taxis-tutorial-2ea44f?style=flat-square)](https://diataxis.fr/tutorials/)

This tutorial starts with an SSH endpoint because that path has no OpenSSL
prerequisite. It then adds the local OpenSSL collector and runs a TLS scan.
You will finish with one human report and one parseable JSON result.

## Contents

1. [Install QuReddy](#1-install-qureddy)
2. [Check the command](#2-check-the-command)
3. [Scan an SSH endpoint](#3-scan-an-ssh-endpoint)
4. [Read the SSH result](#4-read-the-ssh-result)
5. [Prepare OpenSSL](#5-prepare-openssl)
6. [Scan a TLS endpoint](#6-scan-a-tls-endpoint)
7. [Capture JSON](#7-capture-json)
8. [What you verified](#8-what-you-verified)
9. [Next steps](#9-next-steps)

## 1. Install QuReddy

Follow the [installation guide](../how-to/install.md) to verify and install
the [latest release](https://github.com/BreachSAFE/qureddy/releases/latest).
The examples below use the installed `qureddy` command.

If you prefer [Docker](../../README.md#2-docker-quick-start), replace the
initial `qureddy` in each command with
`docker run --rm --pull=always docker.io/breachsafe/qureddy:latest`.
Docker checks for updates before every run. Skip the OpenSSL setup in
step 5 because the image includes both OpenSSL runtimes.

## 2. Check the command

Check the installed version. The native command works offline.

```bash
qureddy --version
```

QuReddy prints its version and repository URL.

```text
BreachSAFE QuReddy <version> -- https://github.com/breachsafe/qureddy
```

## 3. Scan an SSH endpoint

The following command opens a read-only connection to `github.com` on TCP
port 22:

```bash
qureddy scan ssh github.com
```

The scan reads the server identification and the offered SSH key exchange and
host key algorithms. It does not authenticate or open a shell.

## 4. Read the SSH result

The report separates key exchange posture from host key posture:

- `transitional_hybrid` means the server offered a recognized post-quantum
  hybrid key exchange.
- `quantum_vulnerable` means the observed key exchange offer was classical
  only.
- `classically_weak` means the server offered a deprecated weak host key
  algorithm such as `ssh-dss`.
- `unknown` means the available evidence could not establish the posture.

Exit `0` means the scan completed. It does not mean that the target received a
favorable readiness result.

```mermaid
flowchart TD
    accTitle: Read key exchange and host key evidence separately
    accDescr: The SSH server advertises both key exchanges and host key algorithms. Check for hybrid key exchange and weak host key options independently, then review both findings together.
    Offer["SSH server offer"]:::focus
    Offer --> Kex["Key exchanges"]
    Offer --> Host["Host key algorithms"]
    Kex --> Hybrid{"Hybrid option offered?"}
    Host --> Weak{"Weak host key offered?"}
    Hybrid --> Combined["Review both answers together"]:::result
    Weak --> Combined
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## 5. Prepare OpenSSL

For native installations, follow the [OpenSSL setup instructions](../how-to/install.md)
for your platform. Check the selected executable and verify that the group
list includes `X25519MLKEM768`.

```bash
"${QUREDDY_OPENSSL:-openssl}" version
"${QUREDDY_OPENSSL:-openssl}" list -tls1_3 -tls-groups
```

## 6. Scan a TLS endpoint

The following command opens bounded TLS handshakes to
`pq.cloudflareresearch.com` on TCP port 443:

```bash
qureddy scan tls pq.cloudflareresearch.com
```

The scan records:

- hybrid TLS 1.3 key exchange behavior;
- a classical TLS 1.3 control;
- offered TLS 1.0, 1.1, and 1.2 protocols and cipher suites;
- the observed leaf certificate signature algorithm.

The result does not establish certificate trust, revocation, remote software
identity, or a complete cryptographic inventory.

## 7. Capture JSON

Run the SSH scan in machine mode:

```bash
qureddy scan ssh github.com --format json > github-ssh.json
python -m json.tool github-ssh.json > /dev/null
```

The document begins with `schema_version: "qureddy.scan.v1"` and contains the
scan, target, dependencies, assets, evidence, findings, and summary objects.
Identifiers and timestamps change on every run, so automation should select
named fields instead of comparing the whole document byte for byte.

## 8. What you verified

You used an installed command to:

1. scan SSH without OpenSSL;
2. distinguish scan completion from readiness;
3. select a suitable local OpenSSL binary for TLS;
4. run the TLS evidence pipeline;
5. capture one parseable JSON document.

## 9. Next steps

- [Generate and validate a CycloneDX 1.7 CBOM](../how-to/generate-a-cbom.md)
- [Scan an SSH or SFTP endpoint](../how-to/scan-ssh.md)
- [Capture machine output for CI](../how-to/json-output-for-ci.md)
- [Review every CLI option](../reference/cli.md)
