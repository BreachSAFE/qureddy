# BreachSAFE QuReddy

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="docs/images/qureddy-header-light.png">
  </picture>
</a>

[![Latest release](https://img.shields.io/badge/release-latest-217a72?style=flat-square)](https://github.com/BreachSAFE/qureddy/releases/latest)
[![Docker Hub](https://img.shields.io/docker/pulls/breachsafe/qureddy?style=flat-square&logo=docker)](https://hub.docker.com/r/breachsafe/qureddy)
[![CycloneDX CBOM](https://img.shields.io/badge/CycloneDX-CBOM-2f6690?style=flat-square)](https://cyclonedx.org/capabilities/cbom/)
[![OpenSSL](https://img.shields.io/badge/OpenSSL-modern-087f8c?style=flat-square)](#31-tls-and-legacy-cryptography)
[![Legacy OpenSSL](https://img.shields.io/badge/OpenSSL-legacy-52647a?style=flat-square)](#31-tls-and-legacy-cryptography)
[![SARIF](https://img.shields.io/badge/SARIF-findings-6246a6?style=flat-square)](#61-output-formats)
[![Nuclei JSONL for DefectDojo](https://img.shields.io/badge/DefectDojo-Nuclei%20JSONL-086873?style=flat-square)](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
[![Signed releases](https://img.shields.io/badge/Sigstore-verify%20release-146b45?style=flat-square)](#83-signed-releases)
[![Use and Sharing License](https://img.shields.io/badge/license-use%20and%20sharing-495561?style=flat-square)](LICENSE)

## Understand your exposure to evolving quantum threats within minutes

Sophisticated adversaries can collect encrypted traffic today and retain it for years.
A sufficiently powerful quantum computer could compromise widely deployed public-key
cryptography, including RSA and elliptic-curve cryptography. Recent advances in
artificial intelligence are also [accelerating research into cryptographic problems](https://www.cyber.gc.ca/en/guidance/advances-artificial-intelligence-reinforce-need-prepare-future-cryptographic-threats).

**Upgrading your encryption tomorrow cannot protect traffic an adversary records today.**

[Why NIST is accelerating the transition to post-quantum cryptography](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)

**QuReddy gives security, infrastructure and compliance teams a comprehensive view
of an endpoint’s cryptographic exposure in minutes.** Discover legacy encryption,
identify exposure to harvest-now-decrypt-later attacks, measure post-quantum
readiness and verify the impact of configuration changes.

**QuScore™ grades TLS paths, SSH offers, IKE exposure,
certificates, DNS and email.** Each report links the points to the
observations that earned them.

| 🔍 Discovery | 🔐 Cryptography | 📊 Assessment | 📦 Reporting |
| :---: | :---: | :---: | :---: |
| **9** | **179** | **300–850** | **11** |
| Scan commands | TLS cipher suite candidates | QuScore range | Output formats |
| Network and offline | Modern and legacy | F through A+ | Human and machine readable |

[**Run with Docker**](#2-quick-start) · [**Explore scan coverage**](#3-supported-scan-types) · [**Understand QuScore**](#4-understanding-quscore) · [**View sample reports**](#66-executive-reporting-and-audit-evidence) · [**Documentation**](docs/README.md)

## Contents

1. [**See QuReddy in action**](#1-see-qureddy-in-action)
   - [1.1 Compare cryptographic exposure](#11-compare-cryptographic-exposure)
   - [1.2 Measure a configuration change](#12-measure-a-configuration-change)
2. [**Quick start**](#2-quick-start)
   - [2.1 Run a self-contained TLS assessment](#21-run-a-self-contained-tls-assessment)
   - [2.2 Scan your infrastructure](#22-scan-your-infrastructure)
3. [**Supported scan types**](#3-supported-scan-types)
   - [3.1 TLS and legacy cryptography](#31-tls-and-legacy-cryptography)
   - [3.2 All 14 STARTTLS modes](#32-all-14-starttls-modes)
   - [3.3 SSH, IKE and public wallets](#33-ssh-ike-and-public-wallets)
     - [3.3.1 SSH and SFTP](#331-ssh-and-sftp)
     - [3.3.2 IKE and VPN gateways](#332-ike-and-vpn-gateways)
     - [3.3.3 Public wallets](#333-public-wallets)
   - [3.4 DNS and email security](#34-dns-and-email-security)
   - [3.5 Directories and container images](#35-directories-and-container-images)
   - [3.6 Post-quantum certificates](#36-post-quantum-certificates)
4. [**Understanding QuScore**](#4-understanding-quscore)
   - [4.1 What contributes to a TLS QuScore?](#41-what-contributes-to-a-tls-quscore)
   - [4.2 NIST security categories](#42-nist-security-categories)
   - [4.3 Assessment coverage](#43-assessment-coverage)
5. [**Harvest now, decrypt later**](#5-harvest-now-decrypt-later)
   - [5.1 Prioritize your migration](#51-prioritize-your-migration)
6. [**Reports and integrations**](#6-reports-and-integrations)
   - [6.1 Output formats](#61-output-formats)
   - [6.2 Run a BadSSL assessment](#62-run-a-badssl-assessment)
   - [6.3 DefectDojo vulnerability management](#63-defectdojo-vulnerability-management)
   - [6.4 CycloneDX CBOM visualization](#64-cyclonedx-cbom-visualization)
   - [6.5 CWE mappings and remediation](#65-cwe-mappings-and-remediation)
   - [6.6 Executive reporting and audit evidence](#66-executive-reporting-and-audit-evidence)
7. [**Audit evidence and regulatory requirements**](#7-audit-evidence-and-regulatory-requirements)
   - [7.1 Generate a complete evidence package](#71-generate-a-complete-evidence-package)
   - [7.2 Verify the evidence](#72-verify-the-evidence)
   - [7.3 Financial sector requirements](#73-financial-sector-requirements)
   - [7.4 CI/CD integration](#74-cicd-integration)
8. [**Installation and release verification**](#8-installation-and-release-verification)
   - [8.1 Docker Hub](#81-docker-hub)
   - [8.2 Native CLI](#82-native-cli)
   - [8.3 Signed releases](#83-signed-releases)
9. [**License and permitted use**](#9-license-and-permitted-use)
10. [**Documentation and support**](#10-documentation-and-support)

## 1. See QuReddy in action

**Why did a hybrid TLS 1.3 connection score 600 (C)?** In our
[Cloudflare PQ test report](docs/samples/tls/pq.cloudflareresearch.com.pdf),
the hybrid connection and certificate earned 710 points. The same server
accepted X25519 alone on a separate connection (−30). Deprecated TLS,
3DES and static RSA cost another 80 points.

### 1.1 Compare cryptographic exposure

These reports record what each listener accepted on December 29 and 30, 2026.
[Compare three policies on one listener](#12-measure-a-configuration-change) to isolate the effect of key exchange.

[![TLS QuScore ranges and three results. BadSSL scored 398 F, Cloudflare’s PQ test endpoint 600 C and the local PQC lab 820 A+.](docs/diagrams/reporting/read-quscore.svg)](docs/reports/quscore.md#4-what-do-the-reports-show)

| Open the PDF | What QuReddy measured | Inspect the evidence |
| --- | --- | --- |
| [BadSSL · **398 (F)**](docs/samples/tls/badssl.com.pdf) | **TLS offer.** Accepted 3DES, older TLS protocols and static RSA key exchange. | [CBOM](docs/samples/tls/badssl.com.cdx.json) |
| [Cloudflare PQ test · **600 (C)**](docs/samples/tls/pq.cloudflareresearch.com.pdf) | **TLS session.** Negotiated X25519MLKEM768. Other connections confirmed X25519 fallback, deprecated TLS, 3DES and static RSA. | [CBOM](docs/samples/tls/pq.cloudflareresearch.com.cdx.json) |
| [PQC lab · **820 (A+)**](docs/samples/tls/pqc-lab.pdf) | **Alternate TLS probe.** Negotiated ML-KEM-1024 with ML-DSA-87 authentication. The lab rejected X25519 and TLS 1.0–1.2. | [CBOM](docs/samples/tls/pqc-lab.cdx.json) |

[See how the three scores were calculated](docs/reports/quscore.md#4-what-do-the-reports-show).

### 1.2 Measure a configuration change

<!-- begin tls-policy:overview -->

**Would a client offering only X25519 still connect?** The first two scans
both negotiated `X25519MLKEM768`. Refusing the X25519-only client
changed the score from **689 B** to **765 A**.

[![TLS key exchange and the X25519 control for each policy.](docs/samples/tls/policy/comparison.svg)](docs/samples/tls/policy/comparison.svg)

| Listener policy | X25519 alone | QuScore and PDF | Inspect this scan |
| --- | --- | ---: | --- |
| Hybrid preferred | Accepted | [**689 B**](docs/samples/tls/policy/optional.pdf) | [CLI](docs/samples/tls/policy/optional.svg) · [Page 1](docs/samples/tls/policy/optional.png) · [CBOM](docs/samples/tls/policy/optional.cdx.json) · [Nuclei](docs/samples/tls/policy/optional.nuclei.jsonl) · [HTML](docs/samples/tls/policy/optional.html) |
| Hybrid required | Rejected | [**765 A**](docs/samples/tls/policy/required.pdf) | [CLI](docs/samples/tls/policy/required.svg) · [Page 1](docs/samples/tls/policy/required.png) · [CBOM](docs/samples/tls/policy/required.cdx.json) · [Nuclei](docs/samples/tls/policy/required.nuclei.jsonl) · [HTML](docs/samples/tls/policy/required.html) |
| Pure ML-KEM | Rejected | [**820 A+**](docs/samples/tls/policy/pure.pdf) | [CLI](docs/samples/tls/policy/pure.svg) · [Page 1](docs/samples/tls/policy/pure.png) · [CBOM](docs/samples/tls/policy/pure.cdx.json) · [Nuclei](docs/samples/tls/policy/pure.nuclei.jsonl) · [HTML](docs/samples/tls/policy/pure.html) |

[Recorded 2027-01-02 UTC](docs/samples/tls/policy/captures.json) with QuReddy 0.15.23.
All three scans used the same listener, ML-DSA-87 certificate and AES-256-GCM cipher.
The hybrid scores use the primary session. The pure ML-KEM score uses an alternate probe.

<!-- end tls-policy:overview -->

[Follow the score calculation](docs/reports/quscore.md#apply-deductions-and-grade-limits) · [Reproduce the lab](docs/engineering/examples.md#9-refresh-the-tls-examples)

<details>
<summary>Archived PostgreSQL comparison with the earlier scoring method</summary>

**Hybrid key exchange earned 85 additional points.** In this archived
PostgreSQL comparison, we scanned the same listener before and after adding
`X25519MLKEM768` to PostgreSQL’s allowed groups.
Both connections used TLS 1.3, AES-256-GCM and the same ML-DSA-87 server
certificate.

[![PostgreSQL before and after enabling hybrid key exchange. X25519 scored 710 (B) and X25519MLKEM768 scored 795 (A).](docs/diagrams/architecture/postgres-quscore.svg)](docs/images/postgres-comparison.png)

| Archived scoring factor | [Before · X25519](docs/images/postgres-before.png) | [After · X25519MLKEM768](docs/images/postgres-after.png) |
| --- | ---: | ---: |
| Base | 300 | 300 |
| TLS 1.3 | +140 | +140 |
| AES-256-GCM | +110 | +110 |
| ML-DSA-87 certificate signature | +90 | +90 |
| [Clean legacy bonus](docs/reports/quscore-methods.md#clean-legacy-bonus-max-30) | +30 | +30 |
| **Key exchange** | **+40** | **+125** |
| **QuScore** | **710 (B)** | **795 (A)** |

The archived scores include a 30-point [coverage bonus](docs/reports/quscore-methods.md#clean-legacy-bonus-max-30). A separate connection
still succeeded with X25519 alone. Check which clients need that fallback
before requiring hybrid key exchange.

With [ML-KEM-1024 as the only group](docs/reports/sample-output.md#postgresql-over-starttls),
the same listener earned **850 (A+)**.

[Compare the two CLI reports and their CBOMs](docs/reference/starttls-profiles.md#32-postgresql-comparison) · [How QuScore works](docs/reports/quscore.md)

</details>

## 2. Quick start

QuReddy runs from Docker with the tools needed for modern and legacy
assessments already installed.

- **Primary OpenSSL** for modern TLS and post-quantum cryptography.
- **Legacy OpenSSL** for historical protocol and cipher coverage.
- **ike-scan** for VPN gateway assessment.
- **CBOMkit Theia** for directory and container image inventories.

### 2.1 Run a self-contained TLS assessment

Start Docker and connect to Docker Hub. Choose Bash or PowerShell below.
The example starts a temporary HTTPS server, scans it and removes it.
Each PowerShell `docker run` command fits on one line.

```bash
(
  set -e
  demo=$(docker run -d --rm --pull=always --network none \
    docker.io/library/caddy:latest caddy file-server --domain localhost)

  trap 'docker stop "$demo" >/dev/null' EXIT

  docker run --rm --pull=always --network "container:$demo" \
    docker.io/breachsafe/qureddy:latest \
    scan tls localhost:443 --format rich
)
```

PowerShell on Windows:

```powershell
$demo = docker run -d --rm --pull=always --network none docker.io/library/caddy:latest caddy file-server --domain localhost
try {
    docker run --rm --pull=always --network "container:$demo" docker.io/breachsafe/qureddy:latest scan tls localhost:443 --format rich
}
finally {
    docker stop $demo | Out-Null
}
```

The demonstration uses an isolated Docker network and publishes no host ports.

![The Caddy scan reports a provisional TLS subtotal of 610, a hybrid handshake and a separate X25519 fallback.](docs/images/docker-tls-rich.png)

In the [recorded run](docs/samples/tls/caddy-local.cdx.json), Caddy negotiated
**X25519MLKEM768** and accepted **X25519** in a separate handshake. QuReddy
could not identify a unique endpoint leaf certificate, so the **610** points
cover transport only. For a graded example, [open the BreachSAFE report](docs/samples/tls/breachsafe.io.pdf).

### 2.2 Scan your infrastructure

Replace each example hostname with a system you own or have permission to assess.

#### HTTPS

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan tls www.example.org:443 --format rich
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest scan tls www.example.org:443 --format rich
```

#### SSH and SFTP

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan ssh ssh.example.org:22 --format rich
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest scan ssh ssh.example.org:22 --format rich
```

#### PostgreSQL

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan tls db.example.org:5432 --starttls postgres --format rich
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest scan tls db.example.org:5432 --starttls postgres --format rich
```

#### SMTP STARTTLS

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan tls smtp.example.org:587 --starttls smtp --format rich
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest scan tls smtp.example.org:587 --starttls smtp --format rich
```

#### Public Bitcoin wallet

This example uses a public Taproot address from the
[BIP 350 test vectors](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki#test-vectors).
Online wallet lookups send the public address to an external indexer.

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan wallet bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest scan wallet bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
```

[Docker guide](docs/getting-started/docker.md) · [CLI reference](docs/reference/cli.md) · [Offline examples](tests/artifacts/README.md)

## 3. Supported scan types

QuReddy provides nine scan commands covering network services, cryptographic
assets, identity infrastructure and software distribution.

- **TLS** — Discover supported protocols, cipher suites, key exchanges,
  certificate chains and legacy fallback.
- **STARTTLS** — Use `scan tls --starttls` to assess encryption upgrades
  across 14 database, messaging and directory-service modes.
- **SSH and SFTP** — Evaluate advertised key exchanges, host keys, encryption
  algorithms and message authentication codes.
- **[IKE and VPN gateways](#332-ike-and-vpn-gateways)** show how each reply
  affects the exposure score and which algorithms the gateway reported.
- **DNS** — Assess seven publication controls, including DNSSEC, DANE and CAA.
  Docker includes a [DNSSEC validator](docs/reference/email-profiles.md#use-a-trusted-dns-validator).
  Set `QUREDDY_DNS_MODE=forward` for private DNS in Docker.
- **Email** — Inspect domain security policies, DKIM signatures, SMTP
  transport, recorded deliveries and supported provider reports.
- **Certificates** — Examine X.509 certificates, PEM chains, DER files,
  public keys, issuer signatures, usage and expiration.
- **Public wallets** — Review Bitcoin, Litecoin and Ethereum account and signing evidence.
- **Directories** — Discover certificates, keys and OpenSSL configuration
  files in repositories and build directories.
- **Container images** — Inventory cryptographic assets packaged in container layers.

[![Nine scan commands, the QuScore assessment paths and the available reports](docs/diagrams/architecture/scanner-service-map.svg)](docs/diagrams/architecture/scanner-service-map.svg)

[Explore the system architecture](docs/architecture/README.md) · [Dispatch and collection](docs/architecture/application-deep-dive.md)

### 3.1 TLS and legacy cryptography

QuReddy’s Docker image combines two OpenSSL runtimes to assess modern
cryptography alongside historical TLS configurations.

| Coverage | Capability |
| --- | --- |
| TLS versions | TLS 1.0, 1.1, 1.2 and 1.3 |
| TLS 1.0–1.2 | 176 candidate cipher suites |
| TLS 1.3 | 3 candidate cipher suites |
| Total | **179 candidate cipher suites** |
| Hybrid key exchange | Three hybrid groups |
| Post-quantum key exchange | ML-KEM-512, ML-KEM-768, ML-KEM-1024 |
| Classical comparison | X25519 |
| Authentication | Certificate chain, public keys and signatures |

The scanner records which suites the endpoint accepts and how much of the
configured assessment completed.

[![Direct TLS and STARTTLS measurements feed JSON, Nuclei and CycloneDX reports](docs/images/tls-scan-reports.svg)](docs/images/tls-scan-reports.svg)

#### Inspect the detailed assessment

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan tls www.example.org:443 --format rich --vvv
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest scan tls www.example.org:443 --format rich --vvv
```

Verbose output exposes collector activity, runtime selection, individual
measurements and scoring contributions.

[Read the TLS assessment guide](docs/scans/tls.md)

### 3.2 All 14 STARTTLS modes

Many enterprise services begin with an application-specific exchange before
establishing TLS. QuReddy supports the following modes through `scan tls --starttls`.

| Service | Typical port | Mode |
| --- | ---: | --- |
| PostgreSQL | 5432 | `postgres` |
| MySQL | 3306 | `mysql` |
| SMTP | 587 | `smtp` |
| LMTP | 2524 | `lmtp` |
| IMAP | 143 | `imap` |
| POP3 | 110 | `pop3` |
| ManageSieve | 4190 | `sieve` |
| NNTP | 119 | `nntp` |
| XMPP client | 5222 | `xmpp` |
| XMPP federation | 5269 | `xmpp-server` |
| IRC | 6667 | `irc` |
| FTP | 21 | `ftp` |
| LDAP | 389 | `ldap` |
| Telnet | 23 | `telnet` |

Use your service’s configured listener port. The
[STARTTLS reference](docs/reference/starttls-profiles.md#31-recorded-starttls-results)
links to all 14 lab CBOMs, including the PostgreSQL, MySQL and GreenMail results.

### 3.3 SSH, IKE and public wallets

#### 3.3.1 SSH and SFTP

QuReddy grades the server’s offers before login. The client selects no
algorithm during this check, so negotiated readiness stays unknown.

- Best available key exchange
- Weakest supported key exchange
- Host key algorithms
- Encryption algorithms
- Message authentication codes

The [recorded GitHub SSH inventory](tests/conformance/fixtures/positive/p3-ssh-hybrid.cbom.json)
includes classical and hybrid key exchange offers.

[SSH assessment guide](docs/scans/ssh.md)

#### 3.3.2 IKE and VPN gateways

**The VPN gateway rejected all three proposals. It still supported IKEv1.**
Internet Key Exchange (IKE) negotiates how VPN peers protect a connection.
When our lab client changed only its Main Mode proposal, the gateway
accepted it. That handshake confirmed support for deprecated IKEv1.
The exposure score fell from **600 C** to **300 F**.

Run `qureddy scan ike vpn.example.org` with your gateway’s hostname.
QuReddy uses `ike-scan` to check IKEv1 Main Mode, IKEv1 Aggressive Mode
and IKEv2. Add `--nat-t` for NAT traversal on UDP 4500.

| [Default proposals · 600 C](docs/samples/ike/strongswan-default-replay.pdf) | [Matching Main Mode proposal · 300 F](docs/samples/ike/strongswan-main-replay.pdf) |
| :---: | :---: |
| [![All three proposals returned notification 14. The score cites one reply.](docs/images/strongswan-rejected.png)](docs/samples/ike/strongswan-default-replay.pdf) | [![The IKEv1 Main Mode response at evidence/0000 confirms deprecated IKEv1 support.](docs/images/strongswan-confirmed.png)](docs/samples/ike/strongswan-main-replay.pdf) |

**What did the gateway reveal?** These reports replay recorded lab replies.
The [IKE exposure score](docs/reports/quscore-methods.md#7-ike-exposure)
counts the lowest applicable result once. Silence alone leaves the score empty.

| Gateway | Decisive evidence | QuScore | Inventory | DefectDojo |
| --- | --- | ---: | --- | --- |
| Libreswan | [IKEv2 rejected the proposal](docs/samples/ike/libreswan-reply.pdf) | **600 C** | [0 components](docs/samples/ike/libreswan-reply.cdx.json) | [1 finding](docs/samples/ike/libreswan-reply.nuclei.jsonl) |
| OpenIKED | [IKEv2 reported 1024-bit MODP, group 2](docs/samples/ike/openiked-weak.pdf) | **450 D** | [5 components](docs/samples/ike/openiked-weak.cdx.json) | [3 findings](docs/samples/ike/openiked-weak.nuclei.jsonl) |
| strongSwan | [IKEv1 Main Mode answered](docs/samples/ike/strongswan-main-replay.pdf) | **300 F** | [4 components](docs/samples/ike/strongswan-main-replay.cdx.json) | [3 findings](docs/samples/ike/strongswan-main-replay.nuclei.jsonl) |

**Did traffic cross the VPN?** A reply alone leaves that question open.
[Read an installed session](docs/scans/ike.md#21-read-an-installed-session)
to check packet counters, or [review saved strongSwan logs](docs/scans/ike.md#81-review-strongswan-sessions-offline)
to compare the IKE setup with the ESP policy that protects traffic.
The [earlier lab report](docs/samples/ike/strongswan-matrix.pdf) records six tunnel tests.

[Run a scan](docs/scans/ike.md) · [Trace the rejection](docs/masterclasses/ike.md#2-reconstruct-a-rejection) · [Import findings](docs/scans/ike.md#9-import-findings-into-defectdojo)

#### 3.3.3 Public wallets

Inspect publicly observable account and cryptographic evidence across
supported blockchains.

| Blockchain | Supported evidence |
| --- | --- |
| Bitcoin | Public addresses, script types and available signing evidence |
| Litecoin | Public addresses and available transaction evidence |
| Ethereum | Account and available signing evidence |

[Wallet evidence guide](docs/concepts/wallet-evidence.md)

### 3.4 DNS and email security

Assess published security policies, message authentication and transport
encryption independently.

| Assessment | Evidence |
| --- | --- |
| DNS | DNSSEC, CAA, DANE and published controls |
| Domain policy | SPF, DMARC, MTA-STS and related records |
| Message authentication | DKIM signatures, signing keys and verification results |
| SMTP transport | Encrypted or plaintext delivery, failed or unavailable STARTTLS, and peer verification |
| Recorded delivery | Signature and transport evidence |
| Provider reports | Supported Google Postmaster and Microsoft Exchange exports |

#### Verify a signed email using the bundled public key

```bash
docker run --rm --pull=always --network none \
  docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.eml \
  --offline --dkim-key /tests/artifacts/email/delivery-key.txt \
  --format rich
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest scan email /tests/artifacts/email/delivery.eml --offline --dkim-key /tests/artifacts/email/delivery-key.txt --format rich
```

#### Assess the recorded delivery

```bash
docker run --rm --pull=always --network none \
  docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json \
  --offline --format rich
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest scan email /tests/artifacts/email/delivery.json --offline --format rich
```

| Recorded example | QuScore | Evidence |
| --- | ---: | --- |
| Signed message | **606 (C)** | Verified RSA-2048 DKIM signature |
| Recorded delivery | **725 (B)** | DKIM signature and SMTP TLS session |

The [delivery assessment](docs/reports/quscore-methods.md#4-email) covers one SMTP hop
using `X25519MLKEM768`. The saved receipt lacks a peer certificate check,
so QuReddy marks the result `limited`.

[DNS security masterclass](docs/masterclasses/dns-security.md) · [Email security masterclass](docs/masterclasses/email-security.md) · [DNS evidence](docs/concepts/dns-evidence.md)

### 3.5 Directories and container images

Discover cryptographic material throughout the software delivery process,
from build directories to packaged container images.

QuReddy uses CBOMkit Theia to generate CycloneDX inventories of cryptographic files.

#### Inventory the Mozilla CA certificates inside the Docker image

```bash
docker run --rm --pull=always --network none \
  docker.io/breachsafe/qureddy:latest \
  scan dir /usr/share/ca-certificates/mozilla > mozilla.cdx.json
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest scan dir /usr/share/ca-certificates/mozilla | Set-Content -Encoding utf8 mozilla.cdx.json
```

[![Certificate records in the Mozilla CA directory, Nginx and QuReddy images, and the paths for ISRG Root X1](docs/images/artifact-inventories.svg)](docs/images/artifact-inventories.svg)

| Recorded inventory | Components | Certificate records |
| --- | ---: | ---: |
| Mozilla CA directory | 888 | 148 |
| Nginx container image | 10,663 | 1,776 |
| QuReddy container image | 10,713 | 1,782 |

In the Nginx image, **ISRG Root X1 appeared at 12 paths**, including its
individual PEM file and the system CA bundle.

Use the recorded file locations to identify where a certificate ships.
Compare certificate fingerprints to count distinct certificates.

[Reproduce these inventories](docs/reports/sample-output.md#6-trace-certificates-in-container-images) · [Scan a container image](docs/getting-started/docker.md#scan-a-container-image)

### 3.6 Post-quantum certificates

Compare a classical RSA root with the public ML-DSA-87 certificate
included in the QuReddy image.

#### RSA-4096

```bash
docker run --rm --pull=always --network none \
  docker.io/breachsafe/qureddy:latest \
  scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich
```

#### ML-DSA-87

```bash
docker run --rm --pull=always --network none \
  docker.io/breachsafe/qureddy:latest \
  scan cert /tests/artifacts/certs/ml_dsa_87.pem --format rich
```

PowerShell on Windows:

```powershell
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest scan cert /tests/artifacts/certs/ml_dsa_87.pem --format rich
```

| Scoring factor | RSA-4096 | ML-DSA-87 |
| --- | ---: | ---: |
| Base | 300 | 300 |
| Subject key | 110 | 200 |
| Issuer signature | 80 | 150 |
| Key usage | 100 | 100 |
| Validity at scan time | 100 | 100 |
| **Recorded QuScore** | **690 (C)** | **850 (A+)** |

The public key and issuer signature account for the 160-point difference.
These grades assess the certificate files. Assess the deployed service
separately to inspect its negotiated key exchange and fallback behavior.

[Public ML-DSA-87 certificate](tests/fixtures/certs/ml_dsa_87.pem) · [Certificate scoring methodology](docs/reports/quscore-methods.md#5-offline-certificates)

## 4. Understanding QuScore

The [Quantum Threat Exposure Score](docs/reports/quscore.md) borrows the 300–850
scale from credit scoring. Higher scores indicate better preparedness for
future quantum threats. The report shows which observations changed the grade.

**Compare results for the same kind of evidence.** A TLS path can earn up
to 820 points and an offline certificate can earn 850. A provisional result
shows the points supported by the evidence so far.

| Grade | TLS path | Other methods |
| :---: | ---: | ---: |
| 🟢 **A+** | 800–820 | 800–850 |
| 🟢 **A** | 750–799 | 750–799 |
| 🟡 **B+** | 690–749 | — |
| 🟡 **B** | 650–689 | 700–749 |
| 🟠 **C** | 600–649 | 600–699 |
| 🔴 **D** | 450–599 | 450–599 |
| 🔴 **F** | 300–449 | 300–449 |

### 4.1 What contributes to a TLS QuScore?

Start at **300 points**. QuReddy selects one transport observation and
adds the issuer signature on the endpoint leaf separately.

| TLS factor | Maximum | Evidence |
| --- | ---: | --- |
| **Key exchange** | +180 | Group selected in the handshake |
| **Protocol** | +140 | Version on the selected path |
| **Cipher** | +110 | Suite on that same path |
| **Certificate** | +90 | Issuer signature on an identifiable server leaf |

In the [Cloudflare test capture](docs/reports/quscore.md#cloudflare-pq-test-600-c), the hybrid
exchange (+125), TLS 1.3 (+140), AES-256-GCM (+110) and ECDSA issuer
(+35) brought the subtotal to **710**. Standalone X25519 would bring that
to **680 (B)** on its own. All four deductions applied, giving **600 (C)**.

| Confirmed exposure | Deduction |
| --- | ---: |
| Standalone X25519 alongside hybrid or post-quantum exchange | −30 and a B ceiling |
| TLS 1.0 or TLS 1.1 accepted | −20 |
| 3DES accepted | −35 |
| Static RSA key exchange accepted under TLS 1.2 | −25 |

QuReddy applies each [deduction](docs/reports/quscore-methods.md#what-costs-points)
once per category. [A+](docs/reports/quscore-methods.md#what-qualifies-a-tls-path-for-a-higher-grade)
requires positive evidence that the server rejected TLS 1.0, 1.1 and 1.2.

### 4.2 NIST security categories

QuReddy reports NIST post-quantum security categories alongside its own
scoring methodology.

| Algorithm | Security category | Standard |
| --- | ---: | --- |
| ML-KEM-512 | 1 | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) |
| ML-KEM-768 | 3 | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) |
| ML-KEM-1024 | 5 | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) |
| ML-DSA-44 | 2 | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) |
| ML-DSA-65 | 3 | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) |
| ML-DSA-87 | 5 | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) |

Three measurements help interpret an endpoint’s key exchange exposure.

- **Negotiated** — The category observed during the primary connection.
- **Best offered** — The highest classified category observed across successful probes.
- **Floor** — The lowest observed category, including classical alternatives.

QuReddy uses category `0` to identify classified classical cryptography in
its reports. For a hybrid group, the category applies to its post-quantum component.

NIST defines security categories for algorithm parameter sets. BreachSAFE
defines the QuScore calculation and grade thresholds.

### 4.3 Assessment coverage

| Scan | Assessment scope |
| --- | --- |
| TLS and STARTTLS | Primary session, alternate probe or accepted suite |
| SSH and SFTP | Server algorithm offers |
| Certificate | Individual certificate |
| DNS | Domain publication controls |
| Email | Policy, message, transport, delivery or provider |
| IKE | [IKE exposure](docs/reports/quscore-methods.md#7-ike-exposure) · Reply **600 C** · Weak IKEv2 transform **450 D** · Confirmed IKEv1 **300 F** |
| Wallet | Public account and signing evidence |
| Directory and image | CycloneDX inventory |

Wallet, directory and image scans return evidence without a grade.
A TLS grade requires a successful offer or negotiation with a
protocol version and cipher suite, plus one identifiable non-CA endpoint
leaf. If the grade is missing, inspect `summary.quscore_reason`,
`scan.status`, `coverage[]` and `evidence[]`.

[QuScore methodology and point tables](docs/reports/quscore-methods.md)

## 5. Harvest now, decrypt later

A bank transfers payment instructions to a clearing partner in seconds.
The account information in that transfer may need to remain confidential
for the next ten years.

An adversary intercepting and storing the encrypted traffic today has that
entire period to pursue future decryption.

This is known as **harvest now, decrypt later (HNDL)**.

<p align="center">
  <a href="https://breachsafe.io/hndl">
    <picture>
      <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/harvest-now-decrypt-later.png">
      <img src="docs/images/harvest-now-decrypt-later.svg" width="840" alt="An optical tap copies encrypted traffic between two servers into an archive for possible future decryption by a quantum computer.">
    </picture>
  </a>
</p>

A sufficiently capable quantum computer could compromise the classical
public-key mechanisms protecting recorded communications. Organizations
handling long-lived sensitive information have a reason to begin migration
well before that capability becomes available.

[NIST explains the harvest-now-decrypt-later risk](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography).

### 5.1 Prioritize your migration

Start with systems that carry sensitive, long-lived information or require
significant coordination to upgrade.

| Step | Action | QuReddy evidence |
| --- | --- | --- |
| **1. Discover** | Identify critical services and cryptographic assets | Endpoint assessments and CBOMs |
| **2. Assess** | Identify classical key exchange and legacy protocols | QuScore, negotiated algorithms and fallback |
| **3. Prioritize** | Combine exposure with data sensitivity and retention requirements | Findings, grades and asset inventories |
| **4. Remediate** | Introduce compatible post-quantum configurations | Configuration-specific assessment |
| **5. Verify** | Repeat the assessment and compare results | Before-and-after reports |
| **6. Document** | Retain migration progress and approved exceptions | Evidence bundles and manifests |

For the payment gateway, the security team can establish which key exchange
protects the transfer, test partner clients for compatibility and verify
the configuration after each migration milestone.

[Explore BreachSAFE’s HNDL resources](https://breachsafe.io/hndl) · [NIST migration guidance](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)

## 6. Reports and integrations

**One assessment. Eleven output formats.** Read the QuScore in your
terminal, share a PDF with leadership, import findings into DefectDojo
and trace them back to the CycloneDX inventory.

[![QuReddy generates native reports, finding exports and a CycloneDX inventory. The document converter creates HTML and PDF.](docs/images/report-outputs.svg)](docs/images/report-outputs.svg)

### 6.1 Output formats

| Format | CLI option | Use |
| --- | --- | --- |
| 🖥️ **Rich** | `rich` | Review the QuScore breakdown, findings and coverage in a terminal |
| 📝 **Markdown** | `markdown` | Share evidence in GitHub issues and engineering reviews |
| 📋 **JSON** | `json` | Trace each finding to its original observations |
| 📡 **JSONL** | `jsonl` | Process individual events and the scan summary |
| 🔍 **Nuclei** | `nuclei` | Import findings into DefectDojo |
| 🔎 **SARIF** | `sarif` | Review rules and findings in security analysis tools |
| 🛡️ **OCSF** | `ocsf` | Export security events for analytics pipelines |
| 📦 **CycloneDX** | `cbom` | Inventory cryptographic assets and their relationships |
| 📊 **CSV** | `csv` | Analyze findings in Excel or import them into ArcherySec |
| 🌐 **HTML** | `html` | Open a standalone assessment in a browser |
| 📄 **PDF** | `pdf` | Share the executive assessment with risk and audit teams |

These formats apply to **TLS**, **SSH**, **IKE**, **certificate**, **wallet**,
**DNS** and **email** scans. **Directory** and **container image** scans
produce a CycloneDX inventory through Theia.

[Compare output formats and filenames](docs/reference/cli/output.md)

### 6.2 Run a BadSSL assessment

Use Docker to collect the evidence once and save all eleven reports.
Start in a writable directory with a fresh `reports/badssl` path.

```bash
mkdir -p reports

docker run --rm --pull=always \
  -v "$PWD/reports:/reports" \
  docker.io/breachsafe/qureddy:latest \
  scan tls badssl.com:443 --timeout 90 \
  --format nuclei --format sarif --format ocsf \
  --format html --format pdf \
  --output-dir /reports/badssl
```

PowerShell on Windows:

```powershell
$reports = New-Item -ItemType Directory -Force -Path reports -ErrorAction Stop

docker run --rm --pull=always -v "$($reports.FullName):/reports" docker.io/breachsafe/qureddy:latest scan tls badssl.com:443 --timeout 90 --format nuclei --format sarif --format ocsf --format html --format pdf --output-dir /reports/badssl
```

The seven native scanners share the Quantum Threat Exposure Report layout.
A TLS session and an SSH offer each show their own score breakdown and
evidence IDs. Ungraded reports still show findings and available actions.

HTML and PDF use warm white by default. Add `--theme black` to generate
both reports with a dark background. The theme leaves the scan data and
terminal output unchanged.

Open the HTML file in `reports/badssl/` for the assessment or
`reports/badssl/scan.rich.txt` for the point breakdown. The HTML and PDF
filenames include the endpoint and the scan's UTC completion time, for
example `qureddy-badssl.com-443-2026-12-29T171717Z.pdf`. QuReddy also writes
a [SHA-256 manifest](#72-verify-the-evidence) for the files in the directory.

#### Read the QuScore

The [BadSSL PDF](docs/samples/tls/badssl.com.pdf) reports **398 (F)** for the
TLS offer and lists **22 findings**. The TLS 1.2 offer earned 70 points, AES-256-GCM earned 88
and the RSA issuer added 20. QuReddy deducted 20 for deprecated TLS,
35 for 3DES and 25 for static RSA key exchange.

`300 + 70 + 88 + 20 − 20 − 35 − 25 = 398`

<p align="center">
  <a href="docs/samples/tls/badssl.com.pdf">
    <img src="docs/images/badssl-pdf.png" width="600" alt="BadSSL TLS offer scored 398 F. The PDF ties the three deductions to separate evidence records.">
  </a>
</p>

[Open the BadSSL PDF](docs/samples/tls/badssl.com.pdf) · [Inspect the matching CBOM](docs/samples/tls/badssl.com.cdx.json)

### 6.3 DefectDojo vulnerability management

Use the [Nuclei Scan parser](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
to bring QuReddy findings into an existing engagement. You can try the
import with the [BadSSL Nuclei export](docs/samples/tls/badssl.com.nuclei.jsonl)
without running a scan. On GitHub, choose **Download raw file**.

1. Open the engagement in DefectDojo and select **Import Scan Results**.
2. Choose **Nuclei Scan** and set **Minimum Severity** to **Info**.
3. Upload `badssl.com.nuclei.jsonl` or your own `reports/badssl/scan.nuclei.jsonl`.
4. Select **Import** and open the resulting test.

#### Review the findings

DefectDojo imported **22 findings** from the [earlier BadSSL capture](docs/samples/badssl/scan.nuclei.jsonl)
shown below. All 22 finding hashes match the new export. [Compare the two
files](docs/reports/sample-output.md#1-read-quscore-and-findings).

| 🔴 Critical | 🟠 High | 🟡 Medium | 🔵 Low | ⚪ Info |
| ---: | ---: | ---: | ---: | ---: |
| **8** | **4** | **4** | **0** | **6** |

[![DefectDojo shows 22 imported findings and the first four critical 3DES findings with their rule tags and CWE identifiers.](docs/images/badssl-defectdojo-findings.png)](docs/images/badssl-defectdojo-engagement.png)

[View all 22 findings in the engagement](docs/images/badssl-defectdojo-engagement.png)

#### Investigate a critical finding

Open **TLSv1 Accepts Known-Weak Cipher DES-CBC3-SHA**. The
**Results** field identifies the accepted cipher and TLS version.
**Mitigation** explains which configuration to change and how to verify it.

[![DefectDojo shows badssl.com:443 accepting DES-CBC3-SHA under TLS 1.0, with evidence and remediation guidance.](docs/images/badssl-defectdojo-finding.png)](docs/images/badssl-defectdojo-finding.png)

[Trace this finding back to the TLS handshake](docs/masterclasses/architecture.md#from-nuclei-to-defectdojo) · [View its six references](docs/images/badssl-defectdojo-references.png)

### 6.4 CycloneDX CBOM visualization

Open [`scan.cdx.json`](docs/samples/badssl/scan.cdx.json) in a viewer that
supports CycloneDX cryptographic assets. The BadSSL inventory contains
**17 algorithms**, **3 certificates** and **3 protocol versions**.

In the graph, follow **badssl.com:443** to the TLS versions on the right.
All three connect to **3DES-EDE-CBC**. The certificate chain appears at
the top, alongside the two CWE identifiers.

[![The BadSSL graph connects the endpoint to its certificate chain, TLS versions, algorithms, finding annotations and weaknesses.](docs/images/badssl-kryptonite-graph.png)](docs/images/badssl-kryptonite-graph.png)

*Preview of the proprietary BreachSAFE CBOM Visualizer. It stores the
CycloneDX evidence in a database and displays relationships between assets.*

[Explore the CBOM fields](docs/reference/cbom.md) · [Follow the CWE paths](docs/images/badssl-kryptonite-cwe.png)

### 6.5 CWE mappings and remediation

**Sixteen findings map to two weakness categories.** QuReddy recorded
the protocol, cipher suite and OpenSSL runtime for each weak-cipher
observation. This explains why the same title can appear more than once.

| Weakness | Findings | Evidence from the assessment |
| --- | ---: | --- |
| [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Risky cryptographic algorithm | **12** | Two 3DES suites × three TLS versions × two OpenSSL runtimes |
| [CWE-757](https://cwe.mitre.org/data/definitions/757.html) · Less secure negotiation | **4** | TLS 1.0 and TLS 1.1 × two OpenSSL runtimes |

The remaining **six informational findings** describe the roles and
issuer signatures of the three certificates.

On a service you manage, remove both 3DES suites at each TLS termination
point and [retire TLS 1.0 and 1.1](https://www.rfc-editor.org/rfc/rfc9325.html#section-3.1.1).
Repeat the assessment and check that TLS 1.2 rejects both suites.

To trace a finding across reports, match its identifier in these files.

| Report | Field |
| --- | --- |
| [Native JSON](docs/samples/badssl/scan.json) | `findings[].finding_hash` |
| [Nuclei JSONL](docs/samples/badssl/scan.nuclei.jsonl) | `matcher-name` |
| [SARIF](docs/samples/badssl/scan.sarif) | `runs[].results[].fingerprints.finding_hash` |

### 6.6 Executive reporting and audit evidence

**Which connections still put long-lived data at risk?** The BreachSAFE
report separates the hybrid session from the classical fallback. Both
connections used TLS 1.3. Only the hybrid handshake included ML-KEM.

<p align="center">
  <a href="docs/samples/tls/breachsafe.io.pdf">
    <img src="docs/images/breachsafe-tls-pdf.png" width="640" alt="BreachSAFE Quantum Threat Exposure Report. A separate X25519 handshake reduced the hybrid TLS session score from 710 to 680 B.">
  </a>
</p>

[Light PDF](docs/samples/tls/breachsafe.io.pdf) · [Dark PDF](docs/samples/tls/breachsafe.io-black.pdf) · [HTML](docs/samples/tls/breachsafe.io.html) · [Native JSON](docs/samples/tls/breachsafe.io.json) · [CycloneDX CBOM](docs/samples/tls/breachsafe.io.cdx.json)

Use the evidence IDs in the PDF to locate the hybrid handshake
(`evidence/0000`), standalone X25519 (`evidence/0006`) and certificate
chain (`evidence/0013`) in the CBOM. On GitHub, choose **Download raw file**
to save the HTML and open it in a browser.

#### Excel and ArcherySec

Open the [140-column BadSSL CSV](docs/samples/badssl/findings.csv) in Excel
and filter by `rule_id` to group findings by check. For ArcherySec, choose
the **Prisma CSPM** import format. The importer selects the columns it supports.

[Compare nine email reports](tests/artifacts/README.md#2-compare-the-reports) · [Email findings in Excel](docs/images/delivery-csv.png) · [Email findings in SARIF](docs/images/delivery-sarif.png)

## 7. Audit evidence and regulatory requirements

Security and compliance teams need to demonstrate which systems they
assessed, what cryptography they observed, which changes they made and
whether those changes reduced exposure.

QuReddy can produce a collection of reports from a single assessment,
together with a manifest containing the SHA-256 hash of each published file.

### 7.1 Generate a complete evidence package

For an offline example, use the saved email delivery in the Docker image.
Run this from a writable directory with a fresh `reports/delivery` path.

```bash
mkdir -p reports

docker run --rm --pull=always --network none \
  -v "$PWD/reports:/reports" \
  docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline \
  --format nuclei --format sarif --format ocsf \
  --format html --format pdf \
  --output-dir /reports/delivery
```

PowerShell on Windows:

```powershell
$reports = New-Item -ItemType Directory -Force -Path reports -ErrorAction Stop

docker run --rm --pull=always --network none -v "$($reports.FullName):/reports" docker.io/breachsafe/qureddy:latest scan email /tests/artifacts/email/delivery.json --offline --format nuclei --format sarif --format ocsf --format html --format pdf --output-dir /reports/delivery
```

The recorded delivery produces the following files.

```text
reports/delivery/
├── report.html
├── report.pdf
├── scan.rich.txt
├── scan.md
├── scan.json
├── scan.jsonl
├── findings.csv
├── scan.cdx.json
├── scan.nuclei.jsonl
├── scan.sarif
├── scan.ocsf.jsonl
├── cbom.md
└── manifest.json
```

`findings.csv` contains one row per finding. When QuReddy captures public
certificates, `certificates.pem` contains the PEM blocks and `certificates.csv`
links each block to its evidence ID. See `scan.json` for all observations.

### 7.2 Verify the evidence

Keep a protected copy of the original manifest. Verify the listed files
with `jq` and `shasum`. For the [BadSSL example](#62-run-a-badssl-assessment),
change `reports/delivery` to `reports/badssl`.

```bash
(
  cd reports/delivery || exit 1
  jq -r '.artifacts[] | "\(.sha256)  \(.name)"' manifest.json |
    shasum -a 256 -c -
)
```

PowerShell on Windows:

```powershell
Push-Location reports/delivery -ErrorAction Stop
try {
    $manifest = Get-Content -Raw manifest.json -ErrorAction Stop | ConvertFrom-Json
    foreach ($artifact in $manifest.artifacts) {
        $actual = Get-FileHash -LiteralPath $artifact.name -Algorithm SHA256 -ErrorAction Stop
        if ($actual.Hash -ne $artifact.sha256) { throw "FAILED $($artifact.name)" }
        "OK $($artifact.name)"
    }
}
finally {
    Pop-Location
}
```

Expect `OK` for each listed file. PowerShell stops at the first missing or changed file.

### 7.3 Financial sector requirements

QuReddy reports can support cryptographic inventories, technology risk
assessments, migration programs and evidence collection.

| Framework | Relevant requirement or expectation | Supporting evidence |
| --- | --- | --- |
| [New York DFS · 23 NYCRR § 500.15](https://www.dfs.ny.gov/industry_guidance/cybersecurity/23_nycrr_part_500#page=13) | Encryption of nonpublic information | External TLS assessments alongside separate storage encryption evidence |
| [EU DORA technical standards · Article 7](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A32024R1774) | Certificate inventories and timely renewal for applicable systems | Certificate fingerprints, expiration dates and asset inventories |
| [Canada OSFI · PQC migration](https://www.osfi-bsif.gc.ca/en/guidance/guidance-library/osfi-expects-institutions-accelerate-post-quantum-cryptography-pqc-migration) | Accelerated post-quantum migration and demonstrated progress | Dated CBOMs, exposure assessments and remediation comparisons |
| [NIST · Post-quantum migration](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) | Cryptographic discovery and migration planning | Algorithm inventories, key exchange assessments and transition evidence |

For each critical service, retain the assessment alongside the asset owner,
applicable controls, migration milestones, approved exceptions and remediation records.

### 7.4 CI/CD integration

Use JSON output to enforce your organization’s cryptographic policies.
A pipeline can evaluate the following conditions.

- Required TLS versions and key exchanges
- Minimum acceptable QuScore
- High and critical findings
- Certificate expiration
- Assessment coverage and collection failures

Check both the command exit status and the assessment results before accepting a build.

[Automate assessments with JSON and jq](docs/reports/ci.md) · [Exit code reference](docs/reference/cli/diagnostics.md#process-status)

## 8. Installation and release verification

### 8.1 Docker Hub

```bash
docker pull docker.io/breachsafe/qureddy:latest
docker run --rm docker.io/breachsafe/qureddy:latest --version
```

PowerShell on Windows:

```powershell
docker pull docker.io/breachsafe/qureddy:latest
docker run --rm docker.io/breachsafe/qureddy:latest --version
```

For a disconnected lab, pull the image while online. Replace `--pull=always`
with `--pull=never` for the offline examples and keep `--network none`.

### 8.2 Native CLI

Download the latest release or clone the repository.

```bash
git clone https://github.com/BreachSAFE/qureddy.git
cd qureddy
```

PowerShell on Windows:

```powershell
git clone https://github.com/BreachSAFE/qureddy.git
cd qureddy
```

Follow the installation guide for your operating system and required scanner dependencies.

[Installation guide](docs/getting-started/install.md) · [Latest release](https://github.com/BreachSAFE/qureddy/releases/latest)

### 8.3 Signed releases

QuReddy publishes release artifacts with checksums and Sigstore verification material.

The release verification guide covers the following checks.

- Trusted signing key fingerprints
- Signed SHA-256 manifests
- Python wheel and source archive verification
- Docker image digest verification

The [release assets](https://github.com/BreachSAFE/qureddy/releases/latest)
also include software bills of materials and build provenance. Record the
resolved version and image digest when retaining assessment evidence.

[Verify a signed release](docs/getting-started/install.md#verify-a-signed-source-archive)

## 9. License and permitted use

QuReddy is available under the **BreachSAFE QuReddy Use and Sharing License**.

The license permits you to do the following.

- Use QuReddy for personal and internal business purposes.
- Run unmodified builds in development, testing and production.
- Use and share the reports you generate.
- Share exact copies of official releases with friends and coworkers
  at no charge, preserving the license, branding and notices.

Modification, repackaging, rebranding and resale require separate permission.

[Full license](LICENSE) · [Third-party notices](NOTICE) · [Included licenses](LICENSES/) · [ike-scan copyright](third_party/ike-scan/copyright) · [Debian ike-scan source](https://packages.debian.org/trixie/ike-scan)

## 10. Documentation and support

| Resource | Description |
| --- | --- |
| [Documentation](docs/README.md) | [Getting started](docs/getting-started/README.md) · [Scan guides](docs/scans/README.md) · [Reports](docs/reports/README.md) |
| [Architecture](docs/architecture/README.md) | Scanner architecture, evidence collection and reporting |
| [Diagram library](docs/diagrams/README.md) | Illustrated technical workflows |
| [CLI reference](docs/reference/cli.md) | Commands, arguments and output options |
| [QuScore](docs/reports/quscore.md) | Grades, deductions and example reports |
| [Sample reports](tests/artifacts/README.md#2-compare-the-reports) | Downloadable assessment results |
| [Masterclasses](docs/masterclasses/README.md) | Technical walkthroughs |
| [Troubleshooting](docs/reference/failure-categories.md) | Collection failures and diagnostics |
| [Report an issue](https://github.com/BreachSAFE/qureddy/issues) | Bugs and feature requests |
| [Security policy](SECURITY.md) | Private vulnerability reporting |

---

[**BreachSAFE**](https://breachsafe.io) · [QuReddy](https://breachsafe.io/qureddy) · [Docker Hub](https://hub.docker.com/r/breachsafe/qureddy) · [GitHub](https://github.com/BreachSAFE/qureddy)
