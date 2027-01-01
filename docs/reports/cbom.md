# How to generate a CBOM

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reports](README.md)

Use `--format cbom` to write a CycloneDX cryptography bill of materials
(CBOM). Use `--output-dir` when you also need the native evidence behind
the inventory. Each invocation starts a new scan.

## Contents

1. [Export a saved delivery](#1-export-a-saved-delivery)
2. [Compare DNS and certificate inventories](#2-compare-dns-and-certificate-inventories)
3. [Export a network scan](#3-export-a-network-scan)
4. [Validate the final bytes](#4-validate-the-final-bytes)
5. [Evidence limits](#5-evidence-limits)

## 1. Export a saved delivery

Use the [installed CLI](../getting-started/install.md) from the repository root with fresh
output paths. The [example receipt](../../tests/fixtures/email/delivery.json)
contains one SMTP exchange and a saved DKIM signature result.

```sh
qureddy scan email tests/fixtures/email/delivery.json --offline --output-dir reports/delivery
```

On exit `0`, use `jq` to follow each finding annotation’s `subjects`
to the matching component’s `bom-ref`. You can also inspect the
[recorded inventory](../../tests/artifacts/reports/delivery.cdx.json).

```sh
jq -r 'INDEX(.components[]; ."bom-ref") as $assets |
  .annotations[] | .subjects[] as $ref |
  [(.text | split("\n")[0]), $assets[$ref].name] | @tsv' reports/delivery/scan.cdx.json
```

| Finding | Component | What it describes |
| --- | --- | --- |
| DKIM (saved pass) | `rsa-sha256` | The signature on the message |
| SMTP session | `X25519MLKEM768` | The key exchange on one mail connection |

A hybrid connection can carry an RSA-signed message. Review the signing
key separately when planning a migration. Use `reports/delivery/scan.json`
to [trace each finding to its evidence](trace-a-finding.md#resolve-a-delivery-observation).
For Docker, [add HTML and PDF to the bundle](../getting-started/docker.md#save-html-and-pdf-together).

## 2. Compare DNS and certificate inventories

Run these offline examples from the same checkout. The certificate
example uses `jq` to select the [OpenSSL path](../reference/cli/cert.md#certificate-options)
that passed the local capability check.

```sh
qureddy scan dns tests/fixtures/dns/snapshot.json --offline --format cbom -o reports/dns.cdx.json
openssl_path=$(qureddy capabilities --format json | jq -er '.openssl.path') &&
  qureddy scan cert tests/fixtures/certs/ml_dsa_87.pem --openssl "$openssl_path" \
    --format cbom -o reports/cert.cdx.json
```

| Export | What to inspect |
| --- | --- |
| `dns.cdx.json` | The [snapshot](../../tests/fixtures/dns/snapshot.json) records a TLSA question with `nodata`. Look for the DNS observation in metadata. No association was returned. |
| `cert.cdx.json` | Look for the certificate component and follow its public key and signature references. A local certificate file supplies no live TLS session. |

A published policy can produce a finding on the root subject without a
cryptographic component. A TLSA record with a digest can identify a hash
algorithm. Establishing DNSSEC trust and matching a server certificate
require [separate evidence](../reference/cbom.md#dns-and-email-evidence).

## 3. Export a network scan

Replace each example host with a service you are authorized to test.
Choose the command for the evidence you need. TLS requires a supported
OpenSSL installation. IKE requires stock `ike-scan`.

```sh
qureddy scan tls www.example.org --format cbom -o reports/tls.cdx.json
qureddy scan ssh ssh.example.org --format cbom -o reports/ssh.cdx.json
qureddy scan ike vpn.example.org --nat-t --format cbom -o reports/ike.cdx.json
qureddy scan email smtp.example.org:587 --output-dir reports/smtp
```

- [TLS](../scans/tls.md) records negotiated groups and suites across separate probes.
- [SSH](../scans/ssh.md) records the server's algorithm offers before login.
- [IKE](../scans/ike.md#5-interpret-the-result) records responder evidence. Silence or rejection can accompany exit `0`. A Phase 1 selection cannot establish tunnel protection.
- [SMTP](../masterclasses/email-security.md#check-a-live-smtp-connection) checks one connection. Compare session and certificate coverage in `reports/smtp/scan.json` before interpreting `reports/smtp/scan.cdx.json`.

## 4. Validate the final bytes

Keep the [process exit code](../reference/cli/diagnostics.md#process-status) with each file.
Without an output option, a single `--format cbom` writes the document
to stdout. Keep stderr separate for diagnostics. A failed scan can still
produce a report.

Check a saved file with `jq`. The following command exits `0` and prints
`true` when the document declares the expected format and version.

```sh
jq -e '.bomFormat == "CycloneDX" and .specVersion == "1.7"' reports/delivery/scan.cdx.json
```

For schema validation, reference checks and the independent CycloneDX CLI,
follow the [CBOM conformance procedure](../engineering/cbom-conformance.md).
The declaration alone cannot establish conformance.

[![Check the document structure first. If it is valid, read scan status and coverage before interpreting the components. A valid document can describe a failed scan.](../diagrams/guides/review-cbom.svg)](../diagrams/guides/review-cbom.svg)

## 5. Evidence limits

For native scans, read `qureddy:scan.status` and every
`qureddy:scan.coverage` entry in `metadata.properties[]`. Several
entries share the same name. Decode each value separately.

```sh
jq -r '.metadata.properties[] | select(.name == "qureddy:scan.coverage") |
  .value | fromjson | select(.scope | startswith("SMTP")) |
  [.scope, .state, .reason] | @tsv' reports/delivery/scan.cdx.json
```

The saved SMTP session is `complete`. Its certificate check is `not_run`
because the receipt omits that check. Obtain the peer validation result
for this connection before drawing a conclusion about server identity.

[Directory and image scans](../reference/scan-contract.md#4-commands-outside-the-registry)
return Theia's inventory with its own declared version and no native
QuReddy posture assessment.
