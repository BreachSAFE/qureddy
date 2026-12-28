# Threat model and scope

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

[![Diátaxis explanation](https://img.shields.io/badge/Di%C3%A1taxis-explanation-8250df?style=flat-square)](https://diataxis.fr/explanation/)

QuReddy assumes an authorized operator and a trustworthy scanner host.
A report describes the evidence available to one scan. A TLS inventory,
a verified SMTP connection and an imported DNS snapshot establish different
facts about the same service.

## Contents

1. [Operator assumptions](#1-operator-assumptions)
2. [Scanner host assumptions](#2-scanner-host-assumptions)
3. [Network assumptions](#3-network-assumptions)
4. [Target assumptions](#4-target-assumptions)
5. [Target selection and SSRF boundary](#5-target-selection-and-ssrf-boundary)
6. [In-scope protections](#6-in-scope-protections)
7. [Out-of-scope threats](#7-out-of-scope-threats)
8. [Privacy and data handling](#8-privacy-and-data-handling)
9. [Report a vulnerability](#9-report-a-vulnerability)
10. [Related documentation](#10-related-documentation)

## 1. Operator assumptions

Choose targets, files, mail sources and registries you have permission to
inspect. Endpoint probes and provider lookups can appear in service logs.
Preserve the result's exit status and coverage gaps when sharing a report.
The operator controls any remediation.

## 2. Scanner host assumptions

The scanner trusts its Python environment, operating system and the tools
it runs. A replaced binary can fabricate output or execute with the
operator's privileges.

The [TLS runtime resolver](../../src/qureddy/scanners/tls/openssl_probe/resolver.py)
checks `--openssl` first, then `QUREDDY_OPENSSL`. Without an override it
checks platform-specific candidates for the required capabilities.
The [artifact adapter](../../src/qureddy/scanners/artifact/adapter.py)
uses `QUREDDY_THEIA` or finds `cbomkit-theia` on `PATH`. HTML and PDF
conversion runs [`breachsafe-pdf`](../../src/qureddy/output/document.py).
Tool discovery and capability checks cannot verify the supply chain.

SSH scanning uses its own protocol parser. The IKE collector resolves
`--ike-scan` as an executable path or a command on `PATH`. QuReddy runs it
without a shell, limits runtime and combined output, and records tool
provenance and output digests. Serialized results exclude raw parser input.

## 3. Network assumptions

TLS and SSH use TCP. IKE uses UDP, typically port 500 or 4500. Firewalls,
proxies, load balancers and changes in routing or name resolution can alter
which peer answers each probe.

DNS response availability and DNSSEC trust are separate. A system resolver
reply leaves DNSSEC indeterminate. QuReddy can use an authenticated DNS
over TLS validator or check a direct positive answer against a configured
test-zone DNSKEY. [DNS coverage](../architecture/dns-evidence.md) records
the source of trust. Local chain validation remains `not_run`.
A saved DNSSEC label cannot establish a live validation result.

## 4. Target assumptions

TLS targets return protocol output that the supported OpenSSL collector can
parse. SSH targets return an SSH identification string and KEXINIT packet
within the configured timeout. IKE targets may return a stock `ike-scan`
handshake summary, an explicit NOTIFY rejection, silence, or malformed output.

Malformed or conflicting responses become typed target or parse failures.
Target-controlled text is treated as untrusted data and is not evaluated as
code.

[![The scanner receives untrusted data through the network. A parser converts it into observations or typed failures. Both outcomes can appear in the report.](../diagrams/explanation/protocol-boundary.svg)](../diagrams/explanation/protocol-boundary.svg)

<details>
<summary>Trust boundary for endpoint responses</summary>

```mermaid
flowchart TD
    accTitle: Trust boundary for endpoint responses
    accDescr: The scanner receives untrusted data through the network. A parser converts it into observations or typed failures. Both outcomes can appear in the report.
    target["Remote endpoint"] -->|Untrusted response| parser["Protocol parser"]:::focus
    parser -->|Recognized data| observation["Typed observation"]
    parser -->|Malformed data| failure["Typed failure"]
    observation --> report["Scan report"]:::result
    failure --> report
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 5. Target selection and SSRF boundary

The CLI allows internal TLS, SSH and IKE targets by default. A service
accepting untrusted targets risks server-side request forgery (SSRF).
`QUREDDY_BLOCK_INTERNAL_TARGETS=1` enables different checks by command.

- The [TLS, SSH and IKE parsers](../../src/qureddy/core/targets.py) reject
  internal IP literals, known metadata hostnames and `.internal` names. Library
  callers select this check with `block_internal=True`. The parsers perform
  no DNS lookup, so they cannot check the eventual connection address.
- For `scan image`, the [Theia adapter](../../src/qureddy/scanners/artifact/adapter.py)
  checks the registry host and resolves its addresses before invoking Theia.
  It rejects failed or empty resolution and any blocked address. Theia makes
  its own connection, so the preflight cannot guarantee the final address.

This setting does not govern every network call. In particular, a live
SMTP check uses its own [input parser](../../src/qureddy/scanners/email/detect.py).
Public [MTA-STS and BIMI fetches](../../src/qureddy/scanners/email/policy_https.py)
check every resolved address, connect to a vetted address and preserve the
original hostname for TLS verification. Restrict outbound network access
and check destinations at connection time when embedding the scanner.

## 6. In-scope protections

The endpoint scanners parse targets before connecting, limit probe duration
and report typed failures. SSH stops at the server offer without logging in.
External collectors use argument vectors and bounded output.

[Live SMTP](../../src/qureddy/scanners/email/submission.py) verifies the
certificate and server identity on a single connection. A failed STARTTLS
upgrade ends the check. The client sends no mail and never retries in plaintext.

The [native CBOM checks](../../src/qureddy/output/cbom_semantics.py) reject
duplicate or dangling references and recognized secret patterns in QuReddy
inventories. For `dir` and `image` the adapter checks that Theia produced a
CycloneDX JSON document and passes its bytes through.

## 7. Out-of-scope threats

TLS inventory probes and offline certificate parsing describe algorithms
and public certificates. They do not establish certificate path trust,
hostname validity, revocation status or transparency compliance.
Verification by a live SMTP client applies only to the peer it contacted.
An imported receipt records the supplied verifier's claim.

The scanner cannot rule out a compromised host, deceptive target responses,
network interference, denial of service or side-channel attacks. It does
not exploit vulnerabilities, recover keys, guarantee a complete inventory
or automatically block traffic.

## 8. Privacy and data handling

QuReddy has no telemetry, analytics or update check. The selected input
determines which external services can see the request.

- DNS and email checks may query resolvers. Live email policy collection
  can also fetch MTA-STS and BIMI resources over HTTPS. An inbox check
  contacts the configured MailHog or IMAPS service. An SMTP check contacts
  the specified server.
- Wallet lookups send the public address to an indexer or Ethereum RPC provider.
- `scan image` can resolve the registry and pull the requested image through
  Theia. The registry can see the image reference.

For a local file, mount it read-only. For a saved email, use `--offline`.
With Docker, [pull the image before disconnecting](../../README.md#22-offline-certificate)
and use `--network none` to isolate the scan.

Reports and logs can contain target names, IP addresses, ports, SNI, public
certificate PEM, local paths, algorithm names, bounded subprocess excerpts
and digests. Protect these files according to the sensitivity of the target.
Include `certificate.pem` and `evidence.csv` when reviewing a bundle for sharing.

## 9. Report a vulnerability

Do not report a vulnerability in a public issue. Follow the private process in
[`SECURITY.md`](../../SECURITY.md).

Questions about expected scope or classification may use the public issue
tracker when they contain no sensitive target data.

## 10. Related documentation

- [Why hybrid post-quantum](why-hybrid-pq.md)
- [Harvest now, decrypt later](hndl.md)
- [Failure categories](../reference/failure-categories.md)
- [Security policy](../../SECURITY.md)
