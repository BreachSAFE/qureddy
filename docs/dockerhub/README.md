# QuReddy on Docker Hub

Assess cryptographic exposure across TLS, SSH, IKE, certificate files,
public wallets, directories and container images. The image includes
OpenSSL 3.5.x and an isolated OpenSSL 1.0.2u helper for coverage of 100+
modern and legacy TLS cipher suites. Measured TLS endpoints get a
[QuScore](https://github.com/BreachSAFE/qureddy/blob/main/docs/quscore.md)
for post-quantum readiness.

QuReddy 0.10.3 runs on Linux AMD64 and ARM64. The image includes
`ike-scan` for IKE and CBOMkit Theia for directory and image inventories.
See the [release license](https://github.com/BreachSAFE/qureddy/blob/v0.10.3/LICENSE).

Try an offline scan from any directory. The image includes the ISRG Root X1
certificate and all the tools needed to read it.

```sh
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich4
```

## Contents

1. [Scan surface](#scan-surface)
2. [Examples](#examples)
3. [Output formats](#output-formats)
4. [Exit codes](#exit-codes)
5. [Run the complete Docker smoke suite](#run-the-complete-docker-smoke-suite)

## Scan surface

| Target | Command | What it reports |
| --- | --- | --- |
| TLS / STARTTLS | `scan tls HOST:PORT [--starttls smtp\|imap\|...]` | Protocols, cipher suites, key exchange, certificate chain, signatures, and PQC signals |
| SSH / SFTP | `scan ssh HOST[:PORT]` | Server identification, KEX, host keys, authentication methods, and PQC signals |
| IKE / VPN | `scan ike HOST [--nat-t]` | Responder discovery, transforms, modes, and explicit `ike-scan` evidence |
| Certificate | `scan cert /certs` | Local PEM or DER certificate evidence |
| Wallet | `scan wallet ADDRESS [--type bitcoin\|litecoin\|ethereum]` | Public-key exposure, signatures, nonce reuse, and public indexer evidence |
| Directory | `scan dir /scan` | Cryptographic artifacts in mounted source or build output |
| Container image | `scan image IMAGE` | Cryptographic artifacts in image layers |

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
Open `inventory.cdx.json` in a CycloneDX CBOM viewer.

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
