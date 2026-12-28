# How to generate a CBOM

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

Use `--format cbom` with a scanner to write a CycloneDX Cryptography
Bill of Materials to standard output.

## Contents

1. [TLS endpoint](#1-tls-endpoint)
2. [SSH endpoint](#2-ssh-endpoint)
3. [IKE endpoint](#3-ike-endpoint)
4. [Validate the final bytes](#4-validate-the-final-bytes)
5. [Evidence limits](#5-evidence-limits)
6. [Related documentation](#6-related-documentation)

## 1. TLS endpoint

TLS scanning requires a supported OpenSSL 3.5.x LTS binary (minimum 3.5.8):

```bash
qureddy scan tls example.com --format cbom > example-tls.cbom.json
```

For one verified SMTP connection, use the current source build and replace
the example host with your server. Use a fresh directory.

```sh
qureddy scan email smtp.example.org:587 --output-dir ./smtp-run
```

Open `smtp-run/scan.cdx.json` in your CycloneDX viewer. Use
`smtp-run/scan.json` to check session and certificate coverage. The
[SMTP walkthrough](scan/masterclass/email-security.md#check-a-live-smtp-connection)
shows how to follow the public key and issuer signature references.

## 2. SSH endpoint

SSH scanning has no OpenSSL dependency:

```bash
qureddy scan ssh github.com --format cbom > github-ssh.cbom.json
```

QuReddy writes the CBOM document to stdout. Redirect it to a file as shown
above, and use the process exit code to distinguish a successful scan from a
target, local-dependency, usage, or internal failure.

## 3. IKE endpoint

IKE scanning uses stock `ike-scan`. Each CBOM occurrence records the exchange mode,
probe state and [evidence confidence](./scan-ike.md#5-interpret-the-result).

```bash
qureddy scan ike free-nl.hide.me --nat-t --format cbom > vpn-ike.cbom.json
```

A negotiated Main Mode transform describes the reported Phase 1 policy selection.
Peer authentication, tunnel establishment, Child SA parameters and traffic
protection remain unverified.

## 4. Validate the final bytes

QuReddy emits a CycloneDX 1.7 document. The release gate validates the final
bytes against the pinned CycloneDX 1.7.2 conformance schemas, `cyclonedx-cli`
0.33.1, and QuReddy's semantic checks. In other words, `specVersion` remains
`1.7`; 1.7.2 identifies the pinned conformance revision and assets. See the
[CBOM conformance procedure](../contributors/cbom-conformance.md) for the
reproducible validator commands and pinned digests.

```mermaid
flowchart TD
    accTitle: Check an exported CBOM before interpreting it
    accDescr: Test the saved file for valid JSON and CycloneDX 1.7 conformance. Handle file errors separately from scan status and the observations in a valid document.
    File["Saved CBOM"]:::focus --> Parse{"Valid JSON?"}
    Parse -->|No| Stream["Check stdout and logs"]
    Parse -->|Yes| Schema{"Valid CycloneDX 1.7?"}
    Schema -->|No| Details["Read validator errors"]
    Schema -->|Yes| Status["Check the scan status"]
    Status --> Scope["Review observed assets and limits"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

Check JSON syntax with Python:

```bash
python -m json.tool github-ssh.cbom.json > /dev/null
```

Then validate with CycloneDX CLI 0.33.1:

```bash
cyclonedx --version
cyclonedx validate \
  --input-file github-ssh.cbom.json \
  --input-format json \
  --input-version v1_7 \
  --fail-on-errors
```

Use the checksum-pinned platform asset recorded in
[`tests/conformance/cyclonedx-cli-v0.33.1.json`](../../tests/conformance/cyclonedx-cli-v0.33.1.json)
when reproducing release evidence. The repository-owned release gate downloads
and verifies that asset before running the validator.

Confirm the declared version:

```bash
python -c 'import json; print(json.load(open("github-ssh.cbom.json"))["specVersion"])'
```

The expected value is `1.7`.

## 5. Evidence limits

The CBOM reports observations made by QuReddy. It is not a claim of complete
cryptographic inventory, remote implementation identity, certificate trust,
or revocation validation.

## 6. Related documentation

- [CLI options](../reference/cli.md)
- [Exit codes](../reference/exit-codes.md)
- [Capture machine-readable output for CI](json-output-for-ci.md)
