# QuReddy on Docker Hub

Get a comprehensive view of an endpoint’s cryptographic exposure in minutes.
QuReddy shows what protected the connection, which alternatives the service
still accepts and where sensitive data remains exposed to
[harvest now, decrypt later](https://breachsafe.io/hndl).

The image covers 179 candidate TLS cipher suites across OpenSSL 3.5.x and
an isolated OpenSSL 1.0.2u helper. Assess direct TLS and 14 STARTTLS modes,
then review the [QuScore](https://github.com/BreachSAFE/qureddy/blob/main/docs/quscore.md)
and the evidence behind each grade. The CLI also inventories SSH, IKE,
certificates, public wallets, directories and container images.

QuReddy 0.10.3 runs on Linux AMD64 and ARM64. The image includes
`ike-scan` for IKE and CBOMkit Theia for directory and image inventories.
See the [PolyForm Noncommercial release license](https://github.com/BreachSAFE/qureddy/blob/v0.10.3/LICENSE),
[third-party notices](https://github.com/BreachSAFE/qureddy/blob/main/NOTICE),
[Theia license](https://github.com/BreachSAFE/qureddy/blob/main/LICENSES/Apache-2.0.txt),
[`ike-scan` terms](https://github.com/BreachSAFE/qureddy/blob/main/third_party/ike-scan/copyright)
and [Debian source package](https://packages.debian.org/trixie/ike-scan).

Try an offline scan from any directory. The image includes the ISRG Root X1
certificate and all the tools needed to read it.

```sh
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich4
```

A certificate report shows the public key and issuer signature. A TLS
assessment also measures the protocol and cipher suite to compute QuScore.
[Compare the saved examples](https://github.com/BreachSAFE/qureddy#2-compare-four-tls-results)
from the local PQC lab (850), PostgreSQL (799), `example.com` (715) and BadSSL (453)
in the BreachSAFE CBOM Visualizer.
[See the BadSSL graph](https://github.com/BreachSAFE/qureddy#visualize-cbom-evidence)
for a preview of BreachSAFE CRYPT, a proprietary platform in development.

## Contents

1. [Scan surface](#scan-surface)
2. [Examples](#examples)
3. [Output formats](#output-formats)
4. [Exit codes](#exit-codes)
5. [Run the complete Docker smoke suite](#run-the-complete-docker-smoke-suite)

## Scan surface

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
See the [mode and interoperability table](https://github.com/BreachSAFE/qureddy/blob/main/docs/reference/starttls-profiles.md#cli-mode-and-live-evidence-matrix).

### Public examples with Docker

These examples use the tools inside the QuReddy image. Each opens one
connection without signing in. They require outbound network access.

**Direct TLS on port 443.** Retrieve the public leaf certificate from
[Cloudflare's post-quantum demo](https://pq.cloudflareresearch.com/)
and inspect it with QuReddy. Look for `subject`, `issuer`, `signature`
and `public_key`. The certificate describes the signing key. The TLS
handshake determines the key exchange.

```bash
docker run --rm --entrypoint sh docker.io/breachsafe/qureddy:0.10.3 -ec '
  openssl s_client -connect pq.cloudflareresearch.com:443 -showcerts \
    -verify_return_error -verify_hostname pq.cloudflareresearch.com \
    -CAfile /etc/ssl/certs/ca-certificates.crt </dev/null >/tmp/session.txt
  openssl x509 -in /tmp/session.txt -out /tmp/leaf.pem
  qureddy scan cert /tmp/leaf.pem --format rich4
'
```

**IMAP on port 143.** The [Rebex test server](https://test.rebex.net/)
offers an explicit TLS upgrade. This example uses the image's OpenSSL client.
Look for the negotiated protocol, cipher suite and verification result.

```bash
docker run --rm --entrypoint openssl docker.io/breachsafe/qureddy:0.10.3 s_client \
  -brief -starttls imap -connect test.rebex.net:143 \
  -verify_return_error -verify_hostname test.rebex.net \
  -CAfile /etc/ssl/certs/ca-certificates.crt
```

For a QuScore, run a full TLS assessment on a service you own or have
permission to assess. The [recorded BadSSL report](https://github.com/BreachSAFE/qureddy#4-review-badssl-findings-and-cwe-mappings) shows the
score, the accepted protocols and the findings.

## Examples

Check the installed version and OpenSSL capabilities from any directory.

```sh
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 --version
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 capabilities
```

The [Docker guide](https://github.com/BreachSAFE/qureddy/blob/main/docs/how-to/docker.md)
covers your own files, container images and services. Only assess systems
you have permission to inspect.

## Output formats

Network, wallet and certificate scans support these output formats.

| Format | Contract | Typical use |
| --- | --- | --- |
| `rich4` / `rich` | Terminal report with assessment and findings | Operator review |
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
Open `inventory.cdx.json` in the [BreachSAFE CBOM Visualizer](https://github.com/BreachSAFE/qureddy#breachsafe-cbom-visualizer),
our proprietary tool for reviewing cryptographic assets and policy results.

```sh
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format nuclei > findings.jsonl
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format cbom > inventory.cdx.json
```

Save the reports in a writable directory on your host. The input certificate
comes from the image. Use a fresh output path for each run.

```sh
mkdir -p reports
docker run --rm --network none -v ./reports:/reports docker.io/breachsafe/qureddy:0.10.3 scan cert /etc/ssl/certs/ISRG_Root_X1.pem --output-dir /reports/cert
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
