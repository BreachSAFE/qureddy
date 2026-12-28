# BreachSAFE QuReddy

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="docs/images/branding/qureddy-header-light.png">
  </picture>
</a>

[![Latest release](https://img.shields.io/github/v/release/BreachSAFE/qureddy?display_name=tag&style=flat-square)](https://github.com/BreachSAFE/qureddy/releases/latest)
[![Docker Hub](https://img.shields.io/docker/pulls/breachsafe/qureddy?style=flat-square&logo=docker)](https://hub.docker.com/r/breachsafe/qureddy)
[![CycloneDX 1.7 CBOM](https://img.shields.io/badge/CycloneDX-1.7%20CBOM-2f6690?style=flat-square)](https://cyclonedx.org/capabilities/cbom/)
[![Nuclei JSONL for DefectDojo](https://img.shields.io/badge/DefectDojo-Nuclei%20JSONL-086873?style=flat-square)](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
[![Signed releases](https://img.shields.io/badge/Sigstore-verify%20release-146b45?style=flat-square)](#71-verify-a-signed-release)
[![Use and Sharing License](https://img.shields.io/badge/license-QuReddy%201.0-495561?style=flat-square)](LICENSE)

QuReddy helps security and platform teams assess post-quantum readiness from the command line. Find weak protocols, key exchanges and signatures. Trace a finding to the handshake or file that produced it, or inventory the cryptographic material in a directory or container image.

**Try it with Docker.** Inspect a public certificate included in the image.
Docker checks for the latest image. The scan runs without network access.

```bash
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich4
```

Our run showed **690 (C)** for ISRG Root X1. Find **Subject key** in the
report to see RSA-4096. [Compare its score with ML-DSA-87](#42-read-a-certificate-score)
or [inspect your own certificate](#22-offline-certificate).

**Why act now?** An adversary can [store encrypted traffic today](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography)
for future decryption. Upgrading a service tomorrow cannot protect those
recordings. [Signature forgery](docs/reporting/quscore.md#how-to-read-signature-risk)
poses a separate risk to certificates, software and signed mail.

[Quick start](#2-docker-quick-start) · [Report gallery](#55-report-gallery) · [Latest release](https://github.com/BreachSAFE/qureddy/releases/latest) · [Documentation](docs/README.md)

## Supported protocols, assets and scan types

- **TLS** — Check **179 candidate cipher suites** across TLS 1.0–1.3 in Docker.
  Compare the negotiated key exchange with the alternatives the server accepts.
- **STARTTLS** — Assess TLS upgrades in [**14 modes**](#32-all-14-starttls-modes),
  including SMTP, IMAP, PostgreSQL, MySQL and LDAP.
- **DNS** — Assess [seven DNS controls](docs/scanners/dns/evidence.md#standalone-dns-scoring-budget),
  including DNSSEC, DANE and CAA. Review the answers behind each result.
- **Email** — Review [domain policy](docs/reporting/quscore.md#12-email), verify a signed
  message, check one SMTP connection or inspect a recorded delivery.
  Each grade identifies its scope.
- **SSH** — Get a [QuScore for the server’s advertised algorithms](docs/reporting/quscore.md#11-ssh-offers).
  Review key exchange, host keys, ciphers and message authentication codes (MACs).
- **IKE** — Record the versions and transforms observed in VPN gateway replies.
- **Certificates** — Inspect PEM and DER files for certificate chains, public keys,
  issuer signatures and expiry dates.
- **Public wallets** — Review public keys and signatures on Bitcoin, Litecoin and Ethereum.
- **Directories** — Inventory certificates, keys and OpenSSL configurations in
  source repositories and build outputs. [See what a directory scan can detect](#scanning-source-trees-and-container-images).
- **Container images** — Find cryptographic files packaged in image layers.

Each measured TLS or STARTTLS endpoint receives a **[QuScore™](#4-quscore-and-tls-assessments)**
from **300 to 850 (F to A+)**. [Compare four assessments](#41-breachsafe-cbom-visualizer)
from a post-quantum lab to BadSSL.

Read the report in **Rich** or **Markdown**, automate reviews with **JSON**
or **JSONL**, inventory assets in a **CycloneDX cryptography bill of materials
(CBOM)** and import **Nuclei JSONL** findings into **DefectDojo**.

## Contents

1. [**Harvest now, decrypt later**](#1-harvest-now-decrypt-later)
   - [1.1 Plan the migration](#11-plan-the-migration)
2. [**Docker quick start**](#2-docker-quick-start)
   - [2.1 SSH, STARTTLS and public wallets](#21-ssh-starttls-and-public-wallets)
   - [2.2 Offline certificate](#22-offline-certificate)
3. [**Scan coverage and STARTTLS modes**](#3-scan-coverage-and-starttls-modes)
   - [Choose a scanner](#choose-a-scanner) · [From TLS handshake to report](#from-tls-handshake-to-report)
   - [Scanning source trees and container images](#scanning-source-trees-and-container-images)
   - [Choose DNS, email or SMTP](#choose-dns-email-or-smtp)
   - [3.1 TLS coverage](#31-tls-coverage)
   - [3.2 All 14 STARTTLS modes](#32-all-14-starttls-modes)
   - [3.3 PostgreSQL before and after](#33-postgresql-before-and-after)
   - [3.4 Offline ML-DSA-87 example](#34-offline-ml-dsa-87-example)
4. [**QuScore and TLS assessments**](#4-quscore-and-tls-assessments)
   - [4.1 BreachSAFE CBOM Visualizer](#41-breachsafe-cbom-visualizer)
   - [4.2 Read a certificate score](#42-read-a-certificate-score)
5. [**Output formats, DefectDojo and CBOMs**](#5-output-formats-defectdojo-and-cboms)
   - [5.1 DefectDojo integration](#51-defectdojo-integration)
   - [5.2 ArcherySec integration](#52-archerysec-integration)
   - [5.3 CBOM visualization](#53-cbom-visualization)
   - [5.4 Finding registry and CWE mappings](#54-finding-registry-and-cwe-mappings)
   - [5.5 Report gallery](#55-report-gallery)
6. [**Audit evidence**](#6-audit-evidence)
   - [6.1 Financial sector requirements](#61-financial-sector-requirements)
   - [6.2 Troubleshoot a scan or CI job](#62-troubleshoot-a-scan-or-ci-job)
7. [**Release verification and licensing**](#7-release-verification-and-licensing)
   - [7.1 Verify a signed release](#71-verify-a-signed-release)
   - [7.2 License](#72-license)
8. [**Documentation and support**](#8-documentation-and-support)

## 1. Harvest now, decrypt later

A payment file takes seconds to reach a clearing partner. Suppose the bank
needs to keep the account details confidential for **ten years**. An adversary
who intercepts the encrypted transfer has that entire window to find a way
to read it.

In a **harvest now, decrypt later (HNDL)** attack, the payment arrives as
expected. An optical tap sends a second copy to an archive, where it can
remain until a sufficiently powerful quantum computer becomes available.

<p align="center">
  <a href="https://breachsafe.io/hndl">
    <picture>
      <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/screenshots/harvest-now-decrypt-later.png">
      <img src="docs/diagrams/scanners/harvest-now-decrypt-later.svg" width="840" alt="An optical tap copies encrypted traffic between two servers into an archive for possible future decryption by a quantum computer.">
    </picture>
  </a>
</p>

Before the next transfer, the payments team can use QuReddy to check which
key exchange protects the gateway and whether an older client can still
negotiate a classical connection.

### 1.1 Plan the migration

[AI is accelerating research into attacks on encryption](https://www.cyber.gc.ca/en/guidance/advances-artificial-intelligence-reinforce-need-prepare-future-cryptographic-threats).
[NIST recommends accelerating the transition](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
to post-quantum cryptography (PQC), starting with critical systems.
Prioritize services that carry long-lived data and take the longest to upgrade.

1. **Document the transfer.** The payments team records the gateway owner,
   clearing partner and ten-year confidentiality period, then saves a **CBOM**.
2. **Check key exchange.** Identify whether the gateway negotiated
   [**ML-KEM**](https://csrc.nist.gov/pubs/fips/203/final) alone or in a hybrid
   exchange. Look for classical fallback in the [715 (B) example](#41-breachsafe-cbom-visualizer).
3. **Check authentication.** A gateway can negotiate a hybrid exchange and
   still use an **RSA certificate**. The signature carries a separate risk of
   future forgery. Track the signing algorithm as you plan for [**ML-DSA**](https://csrc.nist.gov/pubs/fips/204/final)
   or [**SLH-DSA**](https://csrc.nist.gov/pubs/fips/205/final).
4. **Verify the change with the partner.** If policy requires hybrid exchange,
   [test each client](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
   before retiring classical fallback. Attach before-and-after reports to the change
   ticket and document any exceptions.

## 2. Docker quick start

Run the examples from any directory with Docker and registry access.
`--pull=always` checks for the latest image. `--network none` keeps the
scan itself offline. The inputs are inside the published image.

**Verify an original email against a saved DKIM key.**

```bash
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.eml --offline \
  --dkim-key /tests/artifacts/email/delivery-key.txt --format rich4
```

**Compare the message with the recorded delivery.**

```bash
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline --format rich4 --vvv
```

| Recorded assessment | QuScore | Evidence |
| --- | --- | --- |
| ISRG Root X1 | 690 (C) | RSA-4096 key and issuer signature |
| [ML-DSA-87 certificate](#34-offline-ml-dsa-87-example) | 850 (A+) | Post-quantum key and issuer signature |
| Signed message | 606 (C) | Verified RSA-2048 DKIM signature |
| Recorded delivery | 725 (B) | DKIM result and recorded SMTP TLS session |

The [delivery grade](docs/reporting/quscore.md#12-email) adds SMTP transport evidence to the reported signature result. Scores can change as certificates expire and criteria evolve.
[Explore the examples](tests/artifacts/README.md) or
[download the latest collection](#71-verify-a-signed-release).

**Get a QuScore with Docker.** These commands start a temporary
[Caddy HTTPS server](https://caddyserver.com/docs/command-line#caddy-file-server),
run QuReddy and stop the server. Docker downloads both images. The demo
uses an [isolated loopback network](https://docs.docker.com/engine/network/drivers/none/)
and publishes no ports. QuReddy includes OpenSSL.

```bash
(
  set -e
  demo=$(docker run -d --rm --pull=always --network none \
    docker.io/library/caddy:latest caddy file-server --domain localhost)
  trap 'docker stop "$demo" >/dev/null' EXIT
  docker run --rm --pull=always --network "container:$demo" \
    docker.io/breachsafe/qureddy:latest scan tls localhost:443 --format rich4
)
```

Our run scored **710 (B)**. The server negotiated **X25519MLKEM768**
and also accepted **X25519**. One legacy TLS 1.1 check timed out.
[See what the coverage fields mean](#31-tls-coverage).

![QuReddy on Caddy, 710 B, negotiated category 3 with a classical fallback and category 0 floor](docs/images/screenshots/docker-tls-rich.png)

### 2.1 SSH, STARTTLS and public wallets

**SSH · GitHub.** The [saved SSH inventory](tests/conformance/fixtures/positive/p3-ssh-hybrid.cbom.json)
for `github.com` lists `ssh-ed25519` among the host key algorithms and
`sntrup761x25519-sha512` among the key exchanges. The CBOM records the
server’s offer before a client chooses an algorithm.

**STARTTLS · Gmail.** The [recorded SMTP handshake](docs/reference/starttls-profiles.md#33-smtp-handshake)
upgraded the mail connection to **TLS 1.3** and negotiated **X25519MLKEM768**.
Compare the [PostgreSQL results](#33-postgresql-before-and-after)
to see how a change in key exchange affects QuScore.

**Bitcoin · Taproot.** QuReddy App uses this public
[BIP 350 test address](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki#test-vectors).
The table compares its decoded fields with a saved QuReddy report for the
[Bitcoin genesis address](https://blockstream.info/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa).

```text
bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
```

| Bitcoin example | Network | Address encoding | Script type |
| --- | --- | --- | --- |
| BIP 350 Taproot | Mainnet | Bech32m | `v1_p2tr` |
| Genesis address | Mainnet | Base58Check | `p2pkh` |

QuReddy decodes these fields locally. Online wallet lookups also send the
public address to an indexer.

### 2.2 Offline certificate

For a disconnected scan, run `docker pull docker.io/breachsafe/qureddy:latest`
while connected. Once offline, replace `--pull=always` with `--pull=never`
and keep `--network none`. The local copy reflects the last successful pull.

To inspect your own public certificate, open a Bash or Zsh terminal in
the folder containing `server.pem`. This command shares only that file
with the container and mounts it read-only.

```bash
docker run --rm --pull=always --network none \
  --mount "type=bind,src=$PWD/server.pem,dst=/input/server.pem,readonly" \
  docker.io/breachsafe/qureddy:latest scan cert /input/server.pem --format rich4
```

Check the [subject key, issuer signature, permitted use and validity](docs/reporting/quscore.md#13-offline-certificates).
A file alone cannot show which key exchange a server negotiates or whether
a client trusts the certificate.

## 3. Scan coverage and STARTTLS modes

The `qureddy` examples use the [installed CLI](docs/how-to/install.md).
For Docker, [pass the same arguments after the image name](docs/how-to/docker.md)
and mount any local inputs. Replace example hosts, paths and the public
wallet address with your own. STARTTLS uses `scan tls` with `--starttls`.

### Choose a scanner

[See all nine commands and 14 STARTTLS modes on the architecture map](docs/architecture/README.md#scanner-and-service-map).
Follow a target across to its collector, then down to its reports.

| Command | What to check |
| --- | --- |
| `qureddy scan tls www.example.org:443` | Protocols, ciphers, key exchange and certificate chain |
| `qureddy scan tls smtp.example.org:587 --starttls smtp` | TLS capabilities after the service upgrades the connection |
| `qureddy scan tls db.example.org:5432 --starttls postgres` | TLS capabilities after PostgreSQL accepts an SSLRequest |
| `qureddy scan email smtp.example.org:587` | One SMTP connection with mandatory STARTTLS and peer verification |
| `qureddy scan ssh ssh.example.org:22` | [Advertised algorithms](docs/scanners/ssh/README.md) before login |
| `qureddy scan ike vpn.example.org` | [VPN gateway replies](docs/scanners/ike/README.md) and observed transforms |
| `qureddy scan cert ./server.pem` | Public keys, usage, expiry and issuer signatures in PEM or DER |
| `qureddy scan dns example.org` | [DNS publications](docs/reference/cli.md#mail-domain-dns), DNSSEC, CAA and SMTP TLSA observations |
| `qureddy scan email example.org` | [Mail policy](docs/scanners/email/profiles.md), with separate inputs for SMTP, messages and saved receipts |
| `qureddy scan wallet "$PUBLIC_ADDRESS"` | [Public keys and signatures](docs/reference/cli.md#6-qureddy-scan-wallet). Online lookups send the address to an indexer |
| `qureddy scan dir ./artifacts --output files.cdx.json` | [Certificates, keys and OpenSSL configurations](docs/reference/cli.md#7-qureddy-scan-dir) in a directory |
| `qureddy scan image registry.example.org/team/app:latest --output image.cdx.json` | [Cryptographic files](docs/reference/cli.md#8-qureddy-scan-image) in container layers |

Assess only authorized systems. SSH records offers before negotiation.
IKE replies describe only the proposals tested. Directory and image scans require CBOMkit
Theia, which the [Docker image](docs/how-to/docker.md#5-run-an-artifact-scan)
includes. Save their inventories with `--output`.

#### From TLS handshake to report

In a [saved BadSSL scan](docs/architecture/README.md#2-trace-a-finding-to-its-evidence),
the server accepted 3DES over TLS 1.0 before the probe timed out. The
successful handshake established weak-cipher support. The timeout left
the rest of that sweep incomplete. The same report preserved both facts.

[![Direct TLS, PostgreSQL and SMTP feed the TLS collector. A single ScanResult supplies native JSON, a Nuclei finding export and a CycloneDX inventory.](docs/diagrams/reporting/tls-scan-reports.svg)](docs/diagrams/reporting/tls-scan-reports.svg)

A [QuScore](docs/reporting/quscore.md#1-overview) applies when the scanner has a
scoring method and enough evidence. IKE and wallet reports retain their
observations without a grade. Directory and image scans return a separate
Theia inventory.

[Explore all scan routes](docs/architecture/README.md#scanner-and-service-map) ·
[Trace the BadSSL finding](docs/masterclasses/architecture.md#4-follow-a-badssl-finding) ·
[Compare all report formats](#5-output-formats-defectdojo-and-cboms)

#### Scanning source trees and container images

What cryptographic files ship with your application? Point `scan dir`
at the source tree or build output, then use `scan image` on the packaged
image. With QuReddy and CBOMkit Theia installed, run these examples
from the QuReddy checkout with the Nginx image available to Docker.

<!-- markdownlint-disable-next-line MD048 -->
~~~sh
qureddy scan dir ./src --output source.cdx.json
qureddy scan image nginx:latest --timeout 300 --output nginx.cdx.json
~~~

The source scan found **zero components** even though
[`core/ids.py`](src/qureddy/core/ids.py) calls `hashlib.sha256`.
Theia inventories files such as certificates and OpenSSL configurations.
It does not trace cryptographic API calls in source code.

[![QuReddy source returned zero components. The CA directory returned 888, the Nginx image 10,663 and the QuReddy image 10,713.](docs/diagrams/scanners/artifact-inventories.svg)](docs/diagrams/scanners/artifact-inventories.svg)

The Nginx CBOM contained **1,776 certificate records**. ISRG Root X1
appeared at 12 paths. Counting records alone overstates how many
different certificates shipped.

[Reproduce the four inventories](docs/how-to/sample-output.md#6-compare-a-source-tree-and-container-images) ·
[Run with Docker](docs/how-to/docker.md#5-run-an-artifact-scan)

### Choose DNS, email or SMTP

**Check your mail domain.** Replace `example.org` with the domain after `@`.

```sh
qureddy scan dns example.org -vvv
qureddy scan email example.org -vvv
```

`qureddy scan example.org` selects email. Choose `scan dns` explicitly for
DNSSEC. Both accept a domain or a host-only URL such as `https://example.org/`.
The exact hostname matters.
`scan dns` grades [seven publication controls](docs/scanners/dns/evidence.md#standalone-dns-scoring-budget)
when all are measurable. Use `-vvv` to trace each contribution to its DNS answer.
`scan email` evaluates mail policy separately and can retrieve MTA-STS and
BIMI over HTTPS. Neither domain command contacts SMTP.
System DNS alone leaves DNSSEC indeterminate. To validate ordinary domains and
hosted mail routes, [configure a trusted resolver](docs/scanners/email/profiles.md#use-a-trusted-dns-validator).

To inspect a [saved DNS snapshot](tests/fixtures/dns/snapshot.json)
without network access, run

```bash
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan dns /tests/artifacts/dns/snapshot.json --format rich4 -vvv
```

With [local DNS and MailHog](docs/scanners/email/profiles.md#collect-an-original-from-a-test-inbox),
compare `qureddy scan dns qureddy.test -vvv` with
`qureddy scan email qureddy.test --inbox http://127.0.0.1:8025 -vvv`.
The [recorded local check](docs/reference/cli.md#local-mail-dns) measured
five of seven DNS controls. DNSSEC and DANE remained unresolved, so DNS
stayed ungraded. A hybrid TLS connection cannot resolve either DNS question.

For message verification, use an original message and key or a dedicated
inbox. The [email security masterclass](docs/masterclasses/email-security.md)
traces a signature through a message edit and into a CBOM.
Run `qureddy scan email --help` for more examples.

**Check one SMTP connection.** Replace
`smtp.example.org` with the name on your server certificate and choose a
fresh output directory.

```sh
qureddy scan email smtp.example.org:587 --output-dir ./smtp-run
qureddy scan email smtps://smtp.example.org
```

The first command requires STARTTLS. The second starts TLS immediately on
port 465. Both verify the server certificate and hostname. QuReddy never
falls back to plaintext, logs in or sends mail. The transport QuScore
covers only that connection. A bare hostname selects the domain check.

For the first command, open `smtp-run/scan.rich.txt` to read the verdict.
Follow the [live SMTP walkthrough](docs/masterclasses/email-security.md#check-a-live-smtp-connection)
to trace the peer certificate into `scan.cdx.json`. If required STARTTLS is
missing, the report records an adverse result and the command exits `2`.
See [SMTP server targets](docs/reference/cli.md#smtp-server-targets) for
other outcomes. To check TLS versions, groups and ciphers separately, use
`qureddy scan tls smtp.example.org:587 --starttls smtp`.

**Inspect a certificate chain** with two public certificates in the image.

```bash
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan cert /tests/artifacts/certs/two_cert_chain.pem --format rich4
```

[Compare the saved reports](tests/artifacts/README.md#2-compare-the-reports)
or [generate a fresh bundle](#6-audit-evidence).

### 3.1 TLS coverage

The [two OpenSSL runtimes](docs/how-to/docker.md#whats-in-the-image)
in Docker provide **179 candidate suites** across TLS 1.0–1.2 (176)
and TLS 1.3 (3). QuReddy also checks three hybrid groups, three pure
ML-KEM parameter sets and classical X25519.

In the [Docker demo](#2-docker-quick-start), the server accepted **six
distinct suites** across TLS 1.2 and 1.3. The [JSON report](docs/reference/json-schema.md)
recorded **six complete coverage checks** and one timeout. One coverage entry can
represent many suites tested with the same protocol and runtime.

A [separate TLS lab](docs/images/screenshots/local-tls-rich.png) completed all seven
checks and scored **705 (B)**. Coverage tells you how much QuReddy measured.
QuScore reflects the cryptography the service offered.

### 3.2 All 14 STARTTLS modes

Use the port of your listener. The examples below use `HOST` as a placeholder.
[Each service has a different exchange before TLS](docs/reference/starttls-profiles.md#3-profile-catalog).
The [architecture map](docs/diagrams/architecture/qureddy-architecture.svg) shows how they
reach the same collector. Omitting the port keeps the TLS default of 443.

| Service | Example command |
| --- | --- |
| PostgreSQL | `qureddy scan tls HOST:5432 --starttls postgres` |
| MySQL | `qureddy scan tls HOST:3306 --starttls mysql` |
| SMTP | `qureddy scan tls HOST:587 --starttls smtp` |
| LMTP | `qureddy scan tls HOST:2524 --starttls lmtp` |
| IMAP | `qureddy scan tls HOST:143 --starttls imap` |
| POP3 | `qureddy scan tls HOST:110 --starttls pop3` |
| ManageSieve | `qureddy scan tls HOST:4190 --starttls sieve` |
| NNTP | `qureddy scan tls HOST:119 --starttls nntp` |
| XMPP client | `qureddy scan tls HOST:5222 --starttls xmpp` |
| XMPP federation | `qureddy scan tls HOST:5269 --starttls xmpp-server` |
| IRC | `qureddy scan tls HOST:6667 --starttls irc` |
| FTP | `qureddy scan tls HOST:21 --starttls ftp` |
| LDAP | `qureddy scan tls HOST:389 --starttls ldap` |
| Telnet | `qureddy scan tls HOST:23 --starttls telnet` |

[Compare TLS versions and grades for all 14 modes](docs/reference/starttls-profiles.md#31-recorded-starttls-results).
Six results come from service reports and eight from loopback tests.

### 3.3 PostgreSQL before and after

We changed [`ssl_groups`](https://www.postgresql.org/docs/current/runtime-config-connection.html#GUC-SSL-GROUPS)
on a local database. Adding **X25519MLKEM768** raised its QuScore by
**85 points**, all from key exchange. Both connections used TLS 1.3,
`TLS_AES_256_GCM_SHA384`
and the same ML-DSA-87 certificate.

| Before · X25519 · 590 (D) | After · X25519MLKEM768 · 675 (C) |
| --- | --- |
| [![Local PostgreSQL assessment before enabling hybrid key exchange](docs/images/screenshots/postgres-before.png)](docs/images/screenshots/postgres-before.png) | [![Local PostgreSQL assessment with hybrid key exchange](docs/images/screenshots/postgres-after.png)](docs/images/screenshots/postgres-after.png) |

The server still accepted classical X25519. The second report shows
**NIST negotiated 3** for the hybrid connection and **NIST floor 0**
for the classical alternative. [See the scoring breakdown](docs/reference/starttls-profiles.md#32-postgresql-comparison).

### 3.4 Offline ML-DSA-87 example

The repository includes a
[public ML-DSA-87 certificate](tests/fixtures/certs/ml_dsa_87.pem).
Compare it with the [RSA root](#22-offline-certificate). Here both the
public key and the certificate signature use **ML-DSA-87**.

A currently valid, compatible ML-DSA-87 leaf with an ML-DSA-87 issuer can
earn **850 (A+)** under [certificate-v2](docs/reporting/quscore.md#13-offline-certificates).
The 300 base gains 200 for the subject key, 150 for the issuer signature,
100 for compatible usage and 100 for validity.

```bash
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan cert /tests/artifacts/certs/ml_dsa_87.pem --format rich4 --vvv
```

## 4. QuScore and TLS assessments

Check the [scoring matrix](docs/reporting/quscore.md#1-overview) before comparing
reports. TLS, SSH, certificate, DNS and email assessments each have their own
scope. [IKE](docs/scanners/ike/README.md#5-interpret-the-result) reports
responder evidence and findings. Public wallets, directories and images
also provide inventory without a numeric grade.

The TLS QuScore combines key exchange, protocol versions, cipher suites, certificate
signatures and legacy support. A dash (`—`) means the assessment lacked
a measured TLS version or an accepted cipher suite. For a TLS endpoint,
check the handshake status and coverage before repeating the assessment.

| Grade | A+ | A | B | C | D | F |
| --- | --- | --- | --- | --- | --- | --- |
| QuScore | 800–850 | 750–799 | 700–749 | 600–699 | 450–599 | 300–449 |

BreachSAFE sets the [scoring rules](docs/reporting/quscore.md). If a TLS endpoint misses any
[A+ requirement](docs/reporting/quscore.md#3-score-range-and-qurating), its score is capped at **799**.

**NIST security categories** describe individual algorithm parameter sets.
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) is category 3 and
[ML-DSA-87](https://csrc.nist.gov/pubs/fips/204/final) is category 5.

### 4.1 BreachSAFE CBOM Visualizer

These four diagrams come from **BreachSAFE CBOM Visualizer**, a proprietary
application that reads QuReddy’s CycloneDX exports. The **799 (A)** result
comes from a separate PostgreSQL deployment. Select any diagram to enlarge it.

<table>
  <tbody>
    <tr>
      <th width="50%" align="center">Local PQC lab · 850 (A+)</th>
      <th width="50%" align="center">PostgreSQL STARTTLS · 799 (A)</th>
    </tr>
    <tr>
      <td><a href="docs/images/screenshots/lab-quscore.png"><img src="docs/images/screenshots/lab-quscore.png" alt="Local lab, 850 A+, ML-KEM-1024 and ML-DSA-87"></a></td>
      <td><a href="docs/images/screenshots/postgres-quscore.png"><img src="docs/images/screenshots/postgres-quscore.png" alt="PostgreSQL, 799 A, X25519MLKEM768 and ML-DSA-87"></a></td>
    </tr>
    <tr>
      <th align="center">example.com · 715 (B)</th>
      <th align="center">badssl.com · 453 (D)</th>
    </tr>
    <tr>
      <td><a href="docs/images/screenshots/example-quscore.png"><img src="docs/images/screenshots/example-quscore.png" alt="example.com, 715 B, X25519MLKEM768 and ECDSA"></a></td>
      <td><a href="docs/images/screenshots/badssl-quscore.png"><img src="docs/images/screenshots/badssl-quscore.png" alt="BadSSL, 453 D, RSA-2048 and seven CWE citations"></a></td>
    </tr>
  </tbody>
</table>

- **Classical fallback** — The primary connection to `example.com` negotiated
  `X25519MLKEM768`. Separate connections also succeeded with classical
  `X25519`, TLS 1.0 and TLS 1.1. The assessment took **2.2 seconds**.
- **Certificate signatures** — PostgreSQL and `example.com` negotiated the
  same hybrid group. The database used **ML-DSA-87** for its certificate
  signature and the website used **ECDSA**.
- **NIST transition references** — The [CBOM properties](docs/reference/cbom.md#nist-ir-8547-transition-properties)
  for `example.com` map two algorithms to [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
  - **Table 2** covers the ECDSA signature.
  - **Table 4** covers classical X25519 key establishment.

### 4.2 Read a certificate score

The two [certificate scans](#2-docker-quick-start) earned the same usage
and validity points. Their public keys and signatures explain the entire
160-point difference.

| [Certificate factor](docs/reporting/quscore.md#13-offline-certificates) | ISRG Root X1 | [ML-DSA-87 example](#34-offline-ml-dsa-87-example) |
| --- | ---: | ---: |
| Base | 300 | 300 |
| Subject key | 110 | 200 |
| Issuer signature | 80 | 150 |
| Key usage | 100 | 100 |
| Validity at scan time | 100 | 100 |
| **Total** | **690 (C)** | **850 (A+)** |

The certificates serve different roles. The scores describe the files.
To check protection against future decryption, inspect the key exchange
on the [live connection](#31-tls-coverage).

## 5. Output formats, DefectDojo and CBOMs

Choose a report for the decision you need to make. Keep `scan.json` to
review the complete evidence behind a finding. Generate the other views
from [one scan](#6-audit-evidence) to compare the same observations.

| `--format` | Bundle file | What to use it for |
| --- | --- | --- |
| `rich4` (alias `rich`) | `scan.rich.txt` | Inspect grades, coverage and findings. Use `rich4` to avoid the terminal alias warning. |
| `markdown` | `scan.md` | Share a readable summary in a ticket or pull request |
| `json` | `scan.json` | Trace findings to evidence in the [canonical scan](docs/reference/json-schema.md) |
| `jsonl` | `scan.jsonl` | Stream findings, explicit TLS 1.3 suite probes and a final summary |
| `nuclei` | `scan.nuclei.jsonl` | Import finding events into [DefectDojo](#51-defectdojo-integration) |
| `sarif` | `scan.sarif` | Review rules and results in a SARIF-compatible platform |
| `ocsf` | `scan.ocsf.jsonl` | Send individual findings to a security event pipeline |
| `cbom` | `scan.cdx.json` | Explore the [CycloneDX inventory](docs/reference/cbom.md) and relationships |
| `csv` | `scan.csv` | Filter one row per finding across 140 columns |
| `html` | `report.html` | Review a standalone report in the browser |
| `pdf` | `report.pdf` | Share a printable assessment |

**[Save several formats in Docker](docs/how-to/docker.md#save-html-and-pdf-together).**
Choose a fresh directory for each run. The published image includes the
HTML and PDF tools.

| Options | Files written |
| --- | --- |
| `--format html --format pdf --format json -o reports` | Just the three requested files |
| `--output-dir reports` | JSON, JSONL, CBOM, CSV, Rich and Markdown, plus `cbom.md` and `manifest.json` |
| [All eleven formats](#6-audit-evidence) | The standard bundle plus Nuclei, SARIF, OCSF, HTML and PDF |

Scans with certificate evidence can add `certificate.pem` and `evidence.csv`.
See [file names and requirements](docs/reference/cli.md#10-output-formats).

- **TLS, SSH, IKE, certificate, wallet and email scans** support the formats above.
  Email HTML and PDF preview up to three findings and label any separate
  DNS policy grade alongside the primary assessment. Use JSON for all
  findings, score factors and evidence.
- **DNS scans** support the same formats. Use `--output-dir dns-reports` for
  a bundle. JSON, JSONL, CBOM and SARIF retain observations even when
  the scan has no findings. CSV, Nuclei and OCSF contain only real findings.
- **Directory and image scans** use [CBOMkit Theia](https://github.com/cbomkit/cbomkit-theia)
  to inventory files and produce a **CycloneDX CBOM**. Source code analysis
  of cryptographic API calls requires a separate tool.

[Compare the two JSONL formats](docs/how-to/sample-output.md#2-compare-jsonl-formats) or [export the Docker demo](docs/how-to/sample-output.md#3-create-files-for-import).

<details>
<summary>How evidence reaches each report</summary>

QuReddy links findings to evidence in one `ScanResult`. HTML and PDF use the
CycloneDX inventory. Directory and image scans take the separate Theia path.

![The scanner collects evidence once. Reports and exports share one result. Theia produces a separate file inventory.](docs/diagrams/reporting/qureddy-report-flow.svg)

</details>

The [architecture masterclass](docs/masterclasses/architecture.md) follows a BadSSL
finding into DefectDojo and shows how to compare JSON, Nuclei and a CycloneDX
inventory from one offline scan.

### 5.1 DefectDojo integration

Import `scan.nuclei.jsonl` using DefectDojo’s [Nuclei Scan](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
parser. The native `scan.jsonl` includes a summary and uses a different schema.

In this saved BadSSL import, the endpoint accepted `DES-CBC3-SHA` under
TLS 1.0. **Description** names the observed cipher and protocol. **Mitigation**
explains where to retire the suite and how to verify the change.

![DefectDojo shows badssl.com on port 443, the accepted DES-CBC3-SHA cipher under TLSv1 and its mitigation](docs/images/screenshots/badssl-defectdojo-finding.png)

The **References** panel shows six distinct links. The scanner supplied
SWEET32 and NIST SP 800-131A. The [registry](#54-finding-registry-and-cwe-mappings)
supplied five links, including the same NIST document. QuReddy kept that
link once and included both BreachSAFE migration resources.

![Six references in DefectDojo, including breachsafe.io/crypto101 and breachsafe.io/pqc-migration](docs/images/screenshots/badssl-defectdojo-references.png)

### 5.2 ArcherySec integration

Use `scan.csv` with the Prisma CSPM import format. Filter by severity,
protocol, algorithm and CWE. Keep `scan.json` alongside the spreadsheet
to inspect all supporting evidence, especially when several observations
support one finding.

### 5.3 CBOM visualization

Open a saved `scan.cdx.json` in **BreachSAFE CRYSP** and select
**Explore in KRYPTONITE**. These views require separate access to CRYSP.
The CBOM and DefectDojo examples come from separate runs.

**Compare** shows why the scores differ. BadSSL scored **453 (D)** with
3DES and legacy TLS. The PostgreSQL lab scored **799 (A)** with hybrid
X25519MLKEM768, an ML-DSA-87 signature and a classical fallback.

![KRYPTONITE compares BadSSL with the hybrid PostgreSQL lab, including key exchange, certificate signatures and fallback](docs/images/screenshots/badssl-kryptonite-comparison.png)

Under **Explore → CWE paths**, seven of the 14 saved BadSSL findings
cite a weakness. Three link 3DES to CWE-327. Four link TLS 1.0 or 1.1 to
CWE-757. [Explore the full graph](docs/how-to/sample-output.md#4-save-a-cbom-in-crypt)
to see the other algorithms and certificates.

![KRYPTONITE connects three 3DES findings to CWE-327 and four legacy TLS findings to CWE-757](docs/images/screenshots/badssl-kryptonite-cwe.png)

### 5.4 Finding registry and CWE mappings

In the [BadSSL import](#51-defectdojo-integration), the server accepted
`DES-CBC3-SHA` under TLS 1.0. The scanner identified the cipher and protocol.
The [registry](src/qureddy/data/registry.json) added the rationale,
remediation and citations for `tls.transport.weak`. The DefectDojo finding
shows the evidence and six combined references.

[![The TLS scanner contributed two URLs and the registry contributed five. One shared NIST URL left six distinct references on the finding before export.](docs/diagrams/reporting/badssl-registry.svg)](docs/diagrams/reporting/badssl-registry.svg)

Match `finding_hash` to `matcher-name` to check that you imported the same
finding. **CWE** identifies the kind of weakness. **CVSS** describes its
severity when a score is available. **QuScore** applies to the assessed
subject, such as a TLS endpoint.

<details>
<summary>Which weaknesses does QuReddy map?</summary>

The [registry audit](docs/reference/json-schema.md#finding-registry) found
23 of 106 rules mapped to nine CWE categories. A missing mapping leaves
the observation available for review.

| Review area | CWE categories |
| --- | --- |
| Identity and certificates | [200 · Information exposure](https://cwe.mitre.org/data/definitions/200.html), [298 · Expiration checks](https://cwe.mitre.org/data/definitions/298.html), [345 · Data authenticity](https://cwe.mitre.org/data/definitions/345.html) |
| Algorithms and negotiation | [326 · Encryption strength](https://cwe.mitre.org/data/definitions/326.html), [327 · Risky algorithm](https://cwe.mitre.org/data/definitions/327.html), [328 · Weak hash](https://cwe.mitre.org/data/definitions/328.html), [757 · Downgrade](https://cwe.mitre.org/data/definitions/757.html) |
| Implementation | [330 · Insufficient randomness](https://cwe.mitre.org/data/definitions/330.html), [1240 · Risky implementation of a cryptographic primitive](https://cwe.mitre.org/data/definitions/1240.html) |

</details>

### 5.5 Report gallery

One [saved delivery](tests/fixtures/email/delivery.json) produced the four
views below. The **725 (B)** delivery grade combines 300 base points, 375
SMTP TLS points, 20 signature points and 30 DKIM coverage points. The
BadSSL screenshots above come from separate TLS scans.

| [Download HTML](tests/artifacts/reports/delivery.html) | [Open PDF](tests/artifacts/reports/delivery.pdf) |
| --- | --- |
| [![The HTML report shows the delivery grade and the scope of the SMTP and DKIM assessment.](docs/images/screenshots/delivery-html.png)](tests/artifacts/reports/delivery.html) | [![The PDF records the same delivery assessment and both findings.](docs/images/screenshots/delivery-pdf.png)](tests/artifacts/reports/delivery.pdf) |

On GitHub, use **Download raw file** to save the HTML and open it locally.

**[CSV in Excel](tests/artifacts/reports/delivery.csv).** Import as UTF-8
with a comma delimiter. The preview shows selected columns out of 140.
Compare the RSA-2048 signature in the first row with the hybrid SMTP
exchange in the second. They protect different parts of the delivery.

![Excel shows the DKIM signature at category 0 and the X25519MLKEM768 exchange at category 3.](docs/images/screenshots/delivery-csv.png)

**[SARIF](tests/artifacts/reports/delivery.sarif).** Select the SMTP result
in a [SARIF viewer](https://github.com/glogai/glog-sarif-viewer) to inspect the
session. Use the [native JSON](tests/artifacts/reports/delivery.json) to
trace its evidence or [compare all nine downloads](tests/artifacts/README.md#2-compare-the-reports).

![A SARIF viewer lists both email results and displays the selected SMTP session.](docs/images/screenshots/delivery-sarif.png)

## 6. Audit evidence

Save all eleven report formats from the recorded email delivery. Run in a
writable directory with a fresh `reports/delivery` path. Docker writes the
files to the host through the mounted directory.

```bash
mkdir -p reports
docker run --rm --pull=always --network none \
  -v "$PWD/reports:/reports" docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline \
  --format nuclei --format sarif --format ocsf --format html --format pdf \
  --output-dir /reports/delivery
```

Open `reports/delivery/report.html` for the assessment. Use `scan.json`
to trace findings to evidence and `scan.nuclei.jsonl` for DefectDojo.
[Match results across formats](docs/how-to/sample-output.md#trace-a-finding-across-formats).
Certificate files appear when the scan captures public certificates.

| File | Evidence |
| --- | --- |
| `scan.json` | Scan ID, scanner version, target, UTC timestamps, findings and coverage |
| `cbom.md` | Readable summary of the inventory in `scan.cdx.json` |
| `certificate.pem` | Validated public certificates in file or wire order, including repeated occurrences |
| `evidence.csv` | One row per captured certificate with its evidence ID, hashes and quoted public PEM |
| `manifest.json` | File names and SHA-256 hashes |

Keep a protected copy of `manifest.json`. To verify the files listed in
the local manifest, run this from the directory containing `reports`.
The command requires `jq` and `shasum`.

```bash
(
  cd reports/delivery || exit 1
  jq -r '.artifacts[] | "\(.sha256)  \(.name)"' manifest.json | shasum -a 256 -c -
)
```

Expect `OK` for each file listed in the demo manifest.

- **Review findings** even when the [exit code is zero](docs/reference/exit-codes.md).
  Check for critical findings, skipped checks and timeouts.
- **Record exceptions** with the scan ID, control, owner and next review date.
- **Before sharing**, check for internal hostnames, file paths and certificate details.

### 6.1 Financial sector requirements

- **[New York, 23 NYCRR § 500.15](https://www.dfs.ny.gov/industry_guidance/cybersecurity/23_nycrr_part_500#page=13)**<br>
  Firms subject to this section must implement a written policy requiring
  industry-standard encryption of nonpublic information in transit over external networks
  and at rest. The rule specifies an exception process for data at rest.
  - Keep TLS reports for external services alongside separate evidence for storage
    encryption.
- **[EU, DORA technical standards, Article 7](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=OJ%3AL_202401774#page=11)**<br>
  Financial entities subject to the full framework must maintain a register of
  certificates and certificate-storing devices for systems supporting critical or
  important functions and renew certificates before expiry.
  - Match each fingerprint and expiry date to the device register. For the
    payment gateway, include the device owner, renewal ticket and the new
    certificate’s fingerprint.
- **[Canada, OSFI supervisory expectations](https://www.osfi-bsif.gc.ca/en/guidance/guidance-library/osfi-expects-institutions-accelerate-post-quantum-cryptography-pqc-migration)**<br>
  OSFI expects federally regulated financial institutions to accelerate
  post-quantum migration and demonstrate progress.
  - Compare dated CBOMs and record owners, milestones and outstanding dependencies.

### 6.2 Troubleshoot a scan or CI job

| Symptom | Check first |
| --- | --- |
| Docker cannot read the input | Check the host file exists, the mount is readable and the command uses the path inside the container. |
| A report exists but the command failed | Keep stderr. Check the [exit code](docs/reference/exit-codes.md#2-the-codes) and `summary.failure_category` before consuming the report. |
| The grade is missing | Read `summary.quscore_reason` and check [coverage and scope](docs/reporting/quscore.md#1-overview). A certificate chain produces an inventory. |
| DefectDojo shows no results | Select **Nuclei Scan**, supply `scan.nuclei.jsonl` and compare its row count with `summary.finding_count` in `scan.json`. |

For CI, separate collection success from the decision to accept a build.
The [worked policy](docs/how-to/json-output-for-ci.md#4-read-fields-with-jq)
requires a complete single-certificate assessment and rejects high or
critical findings. It also rejects an empty report even when a job
produced a file.

## 7. Release verification and licensing

Record the exact build that produced the evidence. The Docker tag
`latest` can change between assessments.

### 7.1 Verify a signed release

Open the [latest signed release](https://github.com/BreachSAFE/qureddy/releases/latest).
Download just the example collection with GitHub CLI from an empty directory.

```bash
gh release download --repo BreachSAFE/qureddy --pattern 'qureddy-examples-*.tar.gz'
```

Follow the [signature verification guide](docs/how-to/install.md#verify-a-signed-source-archive)
before installing. Keep the resolved release, trusted signing key fingerprint,
image digest and verification results with your change ticket.

### 7.2 License

You can run unmodified QuReddy for personal use and internal business
operations and share the reports. You may give friends and coworkers
exact copies of official releases at no charge. Keep the license,
branding and notices with those copies. Read the
[QuReddy Use and Sharing License](LICENSE) for the full terms.

The Docker image includes [CBOMkit Theia](LICENSES/Apache-2.0.txt) and
[`ike-scan`](third_party/ike-scan/copyright).
[Third-party notices](NOTICE) list license terms and exceptions.
[Debian publishes the corresponding `ike-scan` source](https://packages.debian.org/trixie/ike-scan).

## 8. Documentation and support

- **Get started** · [Documentation](docs/README.md) · [Installation](docs/how-to/install.md) · [CLI options](docs/reference/cli.md)
- **Read a report** · [QuScore calculation](docs/reporting/quscore.md) · [CBOM fields](docs/reference/cbom.md) · [Sample reports](docs/how-to/sample-output.md)
- **Automate** · [JSON in CI](docs/how-to/json-output-for-ci.md) · [Exit codes](docs/reference/exit-codes.md)
- **Get help** · [Report a bug](CONTRIBUTING.md) · [Report a security issue privately](SECURITY.md)
