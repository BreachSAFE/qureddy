# Use cases and live examples

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

Use this guide to turn a specific cryptography or quantum-readiness question
into a QuReddy scan. The examples use public endpoints and read-only probes;
run them only when you are authorized to test the target.

## Contents

1. [Establish a public-edge baseline](#1-establish-a-public-edge-baseline)
2. [Find weak TLS exposure](#2-find-weak-tls-exposure)
3. [Check a STARTTLS upgrade](#3-check-a-starttls-upgrade)
4. [Review SSH and VPN negotiation](#4-review-ssh-and-vpn-negotiation)
5. [Review public wallet exposure](#5-review-public-wallet-exposure)
6. [Inventory directories and images](#6-inventory-directories-and-images)
7. [Save the evidence bundle](#7-save-the-evidence-bundle)
8. [Read the result](#8-read-the-result)

## 1. Establish a public-edge baseline

```mermaid
flowchart TD
    accTitle: Compare endpoint evidence before and after a TLS change
    accDescr: Keep a baseline and rescan the same endpoint after a change. Compare probe coverage before attributing differences in key exchange, protocols or ciphers to the change.
    Baseline["Save the TLS baseline"]:::focus
    Baseline --> Change["Change the service configuration"]
    Change --> Repeat["Repeat the same scan"]
    Repeat --> Coverage{"Comparable probe coverage?"}
    Coverage -->|No| Gap["Investigate missing checks"]
    Coverage -->|Yes| Kex["Compare key exchanges"]:::result
    Coverage -->|Yes| Protocol["Compare protocols and ciphers"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

Start with a service you operate, then compare the result over time after
changing TLS configuration. These public endpoints are useful smoke targets:

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls www.google.com --format rich4
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls www.cloudflare.com --format rich4
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls pq.cloudflareresearch.com --format rich4
```

The Rich report shows the negotiated protocol, key exchange, certificate
signatures, readiness assessment, and probe limits. Use JSON when a pipeline
needs the complete canonical scan document:

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls www.google.com --format json > google-tls.json
```

## 2. Find weak TLS exposure

BadSSL publishes deliberately weak services for controlled verification of
TLS scanners. These targets demonstrate protocol and cipher findings without
requiring credentials:

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls tls-v1-2.badssl.com:1012 --format rich4
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls tls-v1-1.badssl.com:1011 --format rich4
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls tls-v1-0.badssl.com:1010 --format rich4
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls rc4.badssl.com:443 --format rich4
```

The result identifies the protocol and suite accepted by the endpoint and
attaches severity and CWE data to findings when the rule defines them. A weak
posture is still a completed scan; inspect the report and exit code together.

## 3. Check a STARTTLS upgrade

STARTTLS can leave a service looking healthy when only the direct TLS listener
has been checked. Probe the cleartext service port so QuReddy can record the
upgrade and the TLS session that follows it:

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls smtp.gmail.com:587 --starttls smtp --format rich4
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls imap.gmail.com:143 --starttls imap --format rich4
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls pop.gmail.com:110 --starttls pop3 --format rich4
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan tls jabber.org:5222 --starttls xmpp --format rich4
```

Supported modes are SMTP, POP3, IMAP, FTP, XMPP, XMPP server, Telnet, IRC,
MySQL, PostgreSQL, LMTP, NNTP, Sieve, and LDAP. Use the cleartext service port
for the selected mode; see the [STARTTLS profile reference](../reference/starttls-profiles.md)
for the complete profile catalog and port guidance.

## 4. Review SSH and VPN negotiation

For SSH, review the server’s algorithm offer before changing an SSH policy or
retiring a classical fallback:

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan ssh github.com --format rich4
```

For IKE, inspect the responder's transforms and explicit responses:

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
    scan ike strongswan.org --format rich4
```

SSH evidence comes from the server identification and KEXINIT offer. IKE
evidence comes from responder discovery and the stock `ike-scan` tool report;
the output keeps that evidence boundary visible.

## 5. Review public wallet exposure

Use a published Bitcoin test vector to check the address format. The
[Taproot example](../../README.md#21-ssh-starttls-and-public-wallets)
comes from [BIP 350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki#test-vectors).
The older example is the [Bitcoin genesis address](https://blockstream.info/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa).

| Bitcoin example | `network` | `address.encoding` | `script.type` |
| --- | --- | --- | --- |
| BIP 350 Taproot | `mainnet` | `bech32m` | `v1_p2tr` |
| Genesis address | `mainnet` | `base58check` | `p2pkh` |

These fields describe the address itself. Online lookups send the public
identifier to an indexer or RPC service. Keep private keys and recovery
phrases out of scan inputs.

## 6. Inventory directories and images

Use a directory scan before release to inventory artifact bytes such as
certificates, keystores, configuration, and binaries:

```bash
docker run --rm --pull=always -v "$PWD:/scan:ro" \
    docker.io/breachsafe/qureddy:latest scan dir /scan > artifacts.cdx.json
```

Use an image scan before deployment. The container needs read-only access to
the Docker socket so Theia can inspect the image layers:

```bash
docker run --rm --pull=always --group-add 0 \
    -v /var/run/docker.sock:/var/run/docker.sock:ro \
    docker.io/breachsafe/qureddy:latest \
    scan image nginx:latest > nginx.cdx.json
```

These lanes forward the CycloneDX document produced by CBOMkit Theia. The
output preserves Theia’s declared specification version and component model.

## 7. Save the evidence bundle

Save the reports in a writable directory on your host. The input certificate
comes from the image. Use a fresh output path for each run.

```bash
mkdir -p reports
docker run --rm --pull=always --network none -v ./reports:/reports docker.io/breachsafe/qureddy:latest \
  scan cert /etc/ssl/certs/ISRG_Root_X1.pem --output-dir /reports/cert
```

The bundle contains `scan.json`, `scan.jsonl`, `scan.csv`, `scan.cdx.json`,
`scan.rich.txt`, `scan.md`, `cbom.md` and `manifest.json`. Captured certificates
also appear in `certificate.pem` and `evidence.csv`. Add `--format nuclei` to
the same command to [save findings for DefectDojo](sample-output.md#3-create-files-for-import).

## 8. Read the result

Use these fields to triage a scan:

| Question | Result to inspect |
| --- | --- |
| Did QuReddy finish its work? | `scan.status` and the process exit code |
| What did the target accept or offer? | Evidence records and their runtime/source |
| Is quantum protection observed? | `summary.readiness`, HNDL interpretation, and key-exchange evidence |
| What needs remediation first? | Finding severity, rule, protocol, crypto value, and CWE when present |
| Can another system consume it? | `scan.json`, `scan.jsonl`, or `scan.cdx.json` |

An `UNKNOWN` or incomplete result is useful operational information: it tells
you which probe or dependency needs attention before treating the target as
assessed. See the [exit-code reference](../reference/exit-codes.md) and
[CBOM reference](../reference/cbom.md) for the complete contracts.
