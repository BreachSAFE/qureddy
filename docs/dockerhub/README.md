# QuReddy on Docker Hub

**Assess your cryptographic security posture and post-quantum readiness in minutes.**

QuReddy provides a comprehensive assessment of cryptographic algorithms,
protocols, cipher suites, certificates and key exchanges across your
infrastructure, identifying exposure to conventional and emerging quantum threats.

The image covers 179 candidate TLS cipher suites across OpenSSL 3.5.x and
an isolated OpenSSL 1.0.2u helper. Assess direct TLS and 14 STARTTLS modes,
then review the [QuScore](https://github.com/BreachSAFE/qureddy/blob/main/docs/quscore.md)
and the evidence behind each grade. The CLI also inventories SSH, IKE,
certificates, public wallets, directories and container images.

QuReddy runs on Linux AMD64 and ARM64. The image includes
`ike-scan` for IKE and CBOMkit Theia for directory and image inventories.
See the [v0.10.3 PolyForm Noncommercial license](https://github.com/BreachSAFE/qureddy/blob/v0.10.3/LICENSE),
[third-party notices](https://github.com/BreachSAFE/qureddy/blob/main/NOTICE),
[Theia license](https://github.com/BreachSAFE/qureddy/blob/main/LICENSES/Apache-2.0.txt),
[`ike-scan` terms](https://github.com/BreachSAFE/qureddy/blob/main/third_party/ike-scan/copyright)
and [Debian source package](https://packages.debian.org/trixie/ike-scan).

**Get a QuScore for a TLS service you run.** This example assumes an
existing HTTPS test service on your computer at port 8443.
[Docker Desktop](https://docs.docker.com/desktop/features/networking/networking-how-tos/#i-want-to-connect-from-a-container-to-a-service-on-the-host)
uses `host.docker.internal` to reach it. The image includes OpenSSL.

```bash
docker run --rm docker.io/breachsafe/qureddy:latest scan tls host.docker.internal:8443 --format rich
```

**No local service?** [Try the offline example](#offline-certificate)
from any directory.

Our local TLS demo scored **705 (B)**. It negotiated **X25519MLKEM768**
and also accepted classical **X25519**.

![Local QuReddy TLS assessment with QuScore 705 B, NIST negotiated category 3 and floor 0](https://raw.githubusercontent.com/BreachSAFE/qureddy/main/docs/images/local-tls-rich.png)

[Compare the saved examples](https://github.com/BreachSAFE/qureddy#4-quscore-and-tls-assessments)
from the local PQC lab (850), PostgreSQL (799), `example.com` (715) and BadSSL (453)
in the BreachSAFE CBOM Visualizer.
[See the BadSSL graph](https://github.com/BreachSAFE/qureddy#52-cbom-visualization)
for a preview of BreachSAFE CRYPT, a proprietary platform in development.

## Contents

1. [Supported Protocols, Assets and Scan Types](#supported-protocols-assets-and-scan-types)
   - [All 14 STARTTLS modes](#all-14-starttls-modes)
2. [Examples](#examples)
   - [Offline certificate](#offline-certificate)
3. [Output formats](#output-formats)
4. [Exit codes](#exit-codes)
5. [Run the complete Docker smoke suite](#run-the-complete-docker-smoke-suite)

## Supported Protocols, Assets and Scan Types

| Target | Command | What it reports |
| --- | --- | --- |
| TLS / STARTTLS | `scan tls HOST:PORT [--starttls MODE]` | Protocols, cipher suites, key exchange, certificate chain, signatures, and PQC signals |
| SSH / SFTP | `scan ssh HOST[:PORT]` | Server identification, KEX, host keys, authentication methods, and PQC signals |
| IKE / VPN | `scan ike HOST [--nat-t]` | Responder discovery, transforms, modes, and explicit `ike-scan` evidence |
| Certificate | `scan cert /etc/ssl/certs/ISRG_Root_X1.pem` | Local PEM or DER certificate evidence |
| Wallet | `scan wallet ADDRESS [--type bitcoin\|litecoin\|ethereum]` | Public-key exposure, signatures, nonce reuse, and public indexer evidence |
| Directory | `scan dir /scan` | Cryptographic artifacts in mounted source or build output |
| Container image | `scan image IMAGE` | Cryptographic artifacts in image layers |

### All 14 STARTTLS modes

Choose the value that matches the service. For PostgreSQL, use
`--starttls postgres`. For XMPP, select the client or server connection.

| Service | Values for `--starttls` |
| --- | --- |
| Mail delivery and retrieval | `smtp`, `lmtp`, `imap`, `pop3` |
| Mail filtering and news | `sieve` (ManageSieve), `nntp` |
| Databases | `postgres` (PostgreSQL), `mysql` |
| Messaging | `xmpp` (client to server), `xmpp-server` (server to server), `irc` |
| File transfer, directories and remote terminals | `ftp`, `ldap`, `telnet` |

The upgrade depends on the service and the OpenSSL build.
See the [mode and interoperability table](https://github.com/BreachSAFE/qureddy/blob/main/docs/reference/starttls-profiles.md#31-recorded-starttls-results).

## Examples

**SSH** · Review the algorithms offered by a local SSH test service on port 2222.

```bash
docker run --rm docker.io/breachsafe/qureddy:latest scan ssh host.docker.internal:2222 --format rich
```

**STARTTLS** · Assess a local PostgreSQL test database configured for TLS on port 5432.

```bash
docker run --rm docker.io/breachsafe/qureddy:latest scan tls host.docker.internal:5432 --starttls postgres --format rich
```

**Public wallets** · QuReddy supports Bitcoin, Litecoin and Ethereum.
Online lookups send the public address to an indexer.
[View the Bitcoin genesis address](https://blockstream.info/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa)
or explore the wallet options offline.

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:latest scan wallet --help
```

### Offline certificate

**ISRG Root X1** is already in the image. Read its public key and issuer
directly from the container’s trust store.

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:latest scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich
```

The report shows a **4096-bit RSA key**. QuScore requires a TLS handshake,
so a file scan shows `—`.

[Compare two PostgreSQL STARTTLS assessments](https://github.com/BreachSAFE/qureddy#33-postgresql-before-and-after)
on the same database before and after enabling hybrid key exchange.

## Output formats

Network, wallet and certificate scans support these output formats.

| Format | Contract | Typical use |
| --- | --- | --- |
| `rich` | Terminal report with assessment and findings | Operator review |
| `json` | Complete `qureddy.scan.v1` document | CI, APIs, and evidence storage |
| `cbom` | CycloneDX 1.7 cryptographic inventory | CBOM tooling and governance |
| `jsonl` | One QuReddy finding per line plus a final scan summary | Streaming and log shippers |
| `nuclei` | Strict Nuclei `ResultEvent` JSONL | DefectDojo and Nuclei-compatible ingestion |
| `markdown` | Markdown report | Tickets and human reports |

Directory and image scans produce CycloneDX CBOM output through CBOMkit Theia.
Use `--compact` for single-line `json`/`cbom` streaming, and
`--min-severity` to filter the terminal findings table.

Run these commands in a writable directory. Import `findings.jsonl` into
DefectDojo as **Nuclei Scan** with the minimum severity set to **Info**.
Open `inventory.cdx.json` in the [BreachSAFE CBOM Visualizer](https://github.com/BreachSAFE/qureddy#41-breachsafe-cbom-visualizer),
our proprietary tool for reviewing cryptographic assets and policy results.

```sh
docker run --rm --network none docker.io/breachsafe/qureddy:latest scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format nuclei > findings.jsonl
docker run --rm --network none docker.io/breachsafe/qureddy:latest scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format cbom > inventory.cdx.json
```

Save the reports in a writable directory on your host. The input certificate
comes from the image. Use a fresh output path for each run.

```sh
mkdir -p reports
docker run --rm --network none -v ./reports:/reports docker.io/breachsafe/qureddy:latest scan cert /etc/ssl/certs/ISRG_Root_X1.pem --output-dir /reports/cert
```

The `reports/cert` directory contains `scan.json`, `scan.jsonl`, `scan.cdx.json`,
`scan.rich.txt`, `scan.md`, `cbom.md`, `certificate.pem` and `manifest.json`.

## Exit codes

`0` means the scan completed. Check the findings and coverage in the report.
`2` indicates a connection, handshake, timeout or parse failure. `3` means a
required tool is missing, `4` means invalid input and `70` indicates an
internal QuReddy error.

## Run the complete Docker smoke suite

The [maintainer smoke suite](https://github.com/BreachSAFE/qureddy/blob/main/scripts/docker_all_scans.sh)
requires a source checkout, network access and a local Docker daemon.
It exercises the CLI, network collectors, wallet lookup and artifact scans.
