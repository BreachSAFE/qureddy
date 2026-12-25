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
For internal business use, [build the current source](https://github.com/BreachSAFE/qureddy/blob/main/docs/how-to/docker.md#8-build-locally).
See the [v0.10.3 PolyForm Noncommercial license](https://github.com/BreachSAFE/qureddy/blob/v0.10.3/LICENSE),
[third-party notices](https://github.com/BreachSAFE/qureddy/blob/main/NOTICE),
[Theia license](https://github.com/BreachSAFE/qureddy/blob/main/LICENSES/Apache-2.0.txt),
[`ike-scan` terms](https://github.com/BreachSAFE/qureddy/blob/main/third_party/ike-scan/copyright)
and [Debian source package](https://packages.debian.org/trixie/ike-scan).

**Inspect a certificate offline.** Run this command from any directory.
The image includes ISRG Root X1.

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:latest scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich
```

**Get a QuScore with Docker.** These commands start a temporary
[Caddy HTTPS server](https://caddyserver.com/docs/command-line#caddy-file-server),
run QuReddy and stop the server. Docker downloads both images. The demo
uses an [isolated loopback network](https://docs.docker.com/engine/network/drivers/none/)
and publishes no ports. QuReddy includes OpenSSL.

```bash
docker run -d --rm --name qureddy-demo --network none \
  docker.io/library/caddy:latest caddy file-server --domain localhost &&
docker run --rm -t --network container:qureddy-demo \
  docker.io/breachsafe/qureddy:latest scan tls localhost:443 --format rich &&
docker stop qureddy-demo
```

Our run scored **710 (B)**. The server negotiated **X25519MLKEM768**
and also accepted **X25519**. One legacy TLS 1.1 check timed out.
[See what the coverage fields mean](https://github.com/BreachSAFE/qureddy#31-tls-coverage).

![QuReddy on Caddy, 710 B, negotiated category 3 with a classical fallback and category 0 floor](https://raw.githubusercontent.com/BreachSAFE/qureddy/main/docs/images/docker-tls-rich.png)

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
| SSH / SFTP | `scan ssh HOST[:PORT]` | Server identification, key exchange, host key algorithms and ciphers |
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

Compare six service reports and eight loopback examples in the
[STARTTLS results table](https://github.com/BreachSAFE/qureddy/blob/main/docs/reference/starttls-profiles.md#31-recorded-starttls-results).

## Examples

**SSH · GitHub.** The [saved SSH inventory](https://github.com/BreachSAFE/qureddy/blob/main/tests/conformance/fixtures/positive/p3-ssh-hybrid.cbom.json)
for `github.com` lists `ssh-ed25519` among the host key algorithms and
`sntrup761x25519-sha512` among the key exchanges. The CBOM records the
server’s offer before a client chooses an algorithm.

**STARTTLS · Gmail.** The [recorded SMTP handshake](https://github.com/BreachSAFE/qureddy/blob/main/docs/reference/starttls-profiles.md#33-smtp-handshake)
upgraded the mail connection to **TLS 1.3** and negotiated **X25519MLKEM768**.
Compare the [PostgreSQL results](https://github.com/BreachSAFE/qureddy#33-postgresql-before-and-after)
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

### Offline certificate

The first command inspects the issuer and **4096-bit RSA public key**
of ISRG Root X1 in the image’s trust store.
A certificate file describes a key and its issuer. QuScore requires a
measured connection, so the certificate report shows `—`.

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
| `csv` | Prisma CSPM CSV | ArcherySec cloud scanner import |
| `markdown` | Markdown report | Tickets and human reports |
| `pdf` | Executive PDF report | Requires `breachsafe-pdf` binary |
| `html` | Standalone HTML report | Requires `breachsafe-pdf` binary |

Directory and image scans produce CycloneDX CBOM output through CBOMkit Theia.
Use `--compact` for single-line `json`/`cbom` streaming, and
`--min-severity` to filter the terminal findings table.

To create import files, use the
[isolated Docker demo](https://github.com/BreachSAFE/qureddy#2-docker-quick-start). Run these commands in a writable directory.

```bash
docker run -d --rm --name qureddy-demo --network none \
  docker.io/library/caddy:latest caddy file-server --domain localhost &&
docker run --rm --network container:qureddy-demo docker.io/breachsafe/qureddy:latest \
  scan tls localhost:443 --format nuclei > findings.jsonl &&
docker run --rm --network container:qureddy-demo docker.io/breachsafe/qureddy:latest \
  scan tls localhost:443 --format cbom > inventory.cdx.json &&
docker stop qureddy-demo
```

1. **Findings** — In DefectDojo, select **Import Scan** and **Nuclei Scan**.
   Choose the **Info** threshold and upload `findings.jsonl`.
2. **Inventory** — Open `inventory.cdx.json` in a CycloneDX viewer that
   supports cryptographic assets. The [BreachSAFE CBOM Visualizer](https://github.com/BreachSAFE/qureddy#41-breachsafe-cbom-visualizer)
   displays the key exchange, certificate and QuScore for a measured TLS endpoint.

The two exports come from separate runs. To keep a CBOM and the native
reports from one run, [save an evidence bundle](https://github.com/BreachSAFE/qureddy#6-audit-evidence).
Use the separate Nuclei export for DefectDojo.

## Exit codes

`0` means the scan completed. Check the findings and coverage in the report.
`2` indicates a connection, handshake, timeout or parse failure. `3` means a
required tool is missing, `4` means invalid input and `70` indicates an
internal QuReddy error.

## Run the complete Docker smoke suite

The [maintainer smoke suite](https://github.com/BreachSAFE/qureddy/blob/main/scripts/docker_all_scans.sh)
requires a source checkout, network access and a local Docker daemon.
It exercises the CLI, network collectors, wallet lookup and artifact scans.
