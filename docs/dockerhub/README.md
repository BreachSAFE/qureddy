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

**Get a QuScore with one Docker command.** Start a temporary TLS 1.3
service and assess it inside the same container. Docker supplies QuReddy
and OpenSSL. The service listens only on the container’s loopback interface.

```bash
docker run --pull=always --rm --network none --entrypoint sh docker.io/breachsafe/qureddy:latest -ec '
  openssl req -x509 -newkey ML-DSA-87 -noenc -subj /CN=localhost \
    -keyout /tmp/key.pem -out /tmp/cert.pem -days 1
  openssl s_server -quiet -www -accept 127.0.0.1:8443 -tls1_3 \
    -key /tmp/key.pem -cert /tmp/cert.pem > /tmp/server.log 2>&1 &
  sleep 1
  qureddy scan tls 127.0.0.1:8443 --format rich
'
```

The demo scored **705 (B)**. It negotiated **X25519MLKEM768** and also
accepted classical **X25519**. The local CLI produced this Rich report.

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

Select an example. Each uses the tools in the Docker image and makes
one public request or connection.

<details>
<summary><strong>SSH</strong> · Read the saved GitHub SSH inventory</summary>

This [QuReddy CBOM](https://github.com/BreachSAFE/qureddy/blob/main/tests/conformance/fixtures/positive/p3-ssh-hybrid.cbom.json)
lists the algorithms GitHub offered in the recorded session. Look for
`ssh-ed25519` and `sntrup761x25519-sha512`.

```bash
docker run --rm -e SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
  --entrypoint python docker.io/breachsafe/qureddy:latest -c '
import json, urllib.request
url = "https://raw.githubusercontent.com/BreachSAFE/qureddy/main/tests/conformance/fixtures/positive/p3-ssh-hybrid.cbom.json"
report = json.load(urllib.request.urlopen(url, timeout=15))
print(report["metadata"]["component"]["name"])
print(*(item["name"] for item in report["components"]), sep="\n")
'
```

</details>

<details>
<summary><strong>STARTTLS</strong> · Upgrade an SMTP connection on port 587</summary>

OpenSSL negotiated **TLS 1.3** with **X25519MLKEM768** and verified
`smtp.gmail.com`. This example stops before sign-in.

```bash
docker run --rm --entrypoint openssl docker.io/breachsafe/qureddy:latest s_client \
  -brief -starttls smtp -connect smtp.gmail.com:587 \
  -verify_return_error -verify_hostname smtp.gmail.com \
  -CAfile /etc/ssl/certs/ca-certificates.crt
```

</details>

<details>
<summary><strong>Public wallet</strong> · Read the Bitcoin genesis address’s transaction count</summary>

This lookup sends the [public Bitcoin address](https://blockstream.info/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa)
to Blockstream’s indexer and prints its confirmed transaction count.

```bash
docker run --rm -e SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
  --entrypoint python docker.io/breachsafe/qureddy:latest -c '
import json, urllib.request
address = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
data = json.load(urllib.request.urlopen("https://blockstream.info/api/address/" + address, timeout=15))
print(data["address"], "confirmed transactions", data["chain_stats"]["tx_count"])
'
```

</details>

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
