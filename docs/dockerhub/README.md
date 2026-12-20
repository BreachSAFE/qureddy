# QuReddy on Docker Hub

Scan cryptography where it actually lives: public services, VPNs, wallets,
source trees, and container images. QuReddy turns observed algorithms,
certificates, key exchange, and crypto artifacts into reproducible evidence
and CycloneDX CBOMs—with JSON, Nuclei, Markdown, and terminal projections from
one run.

The image covers TLS/STARTTLS, SSH, IKE, wallets, directories, and container
images. It is an evidence-first crypto-readiness scanner, not just a port
checker.

```sh
docker pull --quiet docker.io/breachsafe/qureddy:latest
docker run --pull=always --rm docker.io/breachsafe/qureddy:latest --version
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
| Wallet | `scan wallet ADDRESS [--type bitcoin\|litecoin\|ethereum]` | Public-key exposure, signatures, nonce reuse, and public indexer evidence |
| Directory | `scan dir /scan` | Cryptographic artifacts in mounted source or build output |
| Container image | `scan image IMAGE` | Cryptographic artifacts in image layers |

## Examples

```sh
IMAGE=docker.io/breachsafe/qureddy:latest

docker run --pull=always --rm "$IMAGE" scan tls badssl.com:443 --vvv
docker run --pull=always --rm "$IMAGE" scan tls smtp.gmail.com:587 --starttls smtp --vvv
docker run --pull=always --rm "$IMAGE" scan ssh github.com --vvv
docker run --pull=always --rm "$IMAGE" scan ike public-vpn-114.opengw.net --nat-t --vvv
docker run --pull=always --rm "$IMAGE" scan wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa --vvv
docker run --pull=always --rm -v "$PWD:/scan:ro" "$IMAGE" scan dir /scan
docker run --pull=always --rm --group-add 0 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  "$IMAGE" scan image nginx:latest
```

## Output formats

Network and wallet scans derive every projection from one canonical scan result:

| Format | Contract | Typical use |
| --- | --- | --- |
| `rich` / `rich4` | Human-readable terminal report (`rich4` is an alias) | Operator review |
| `json` | Complete `qureddy.scan.v1` document | CI, APIs, and evidence storage |
| `cbom` | CycloneDX 1.7 cryptographic inventory | CBOM tooling and governance |
| `jsonl` | One QuReddy finding per line plus a final scan summary | Streaming and log shippers |
| `nuclei` | Strict Nuclei `ResultEvent` JSONL | DefectDojo and Nuclei-compatible ingestion |
| `markdown` | Complete native Markdown projection | Tickets and human reports |

Directory and image scans produce CycloneDX CBOM output through CBOMkit Theia.
Use `--compact` for single-line `json`/`cbom` streaming, and
`--min-severity` to filter the terminal findings table.

```sh
docker run --pull=always --rm "$IMAGE" \
  scan tls badssl.com:443 --format json --vvv > tls.json

docker run --pull=always --rm "$IMAGE" \
  scan ssh github.com --format cbom --vvv > ssh.cdx.json

docker run --pull=always --rm "$IMAGE" \
  scan ssh github.com --format nuclei --vvv > findings.jsonl

docker run --pull=always --rm "$IMAGE" \
  scan ike public-vpn-114.opengw.net --format markdown --vvv > ike.md
```

To write every supported projection from one scan, use `--output-dir`:

```sh
docker run --pull=always --rm "$IMAGE" \
  scan tls badssl.com:443 --output-dir evidence/badssl --vvv
```

The bundle contains `scan.json`, `scan.jsonl`, `scan.cdx.json`, `scan.rich.txt`,
`scan.md`, `cbom.md`, and `manifest.json`. JSON and CBOM go to standard output;
diagnostics go to standard error.

## Exit codes

`0` means the scan completed; inspect its findings. `2` indicates a target
connection, handshake, timeout, or parse failure. `3` means a required local
tool is missing, `4` means invalid input, and `70` is an internal QuReddy error.

## Run the complete Docker smoke suite

From a QuReddy checkout:

```sh
scripts/docker_all_scans.sh
```

The suite pulls with `--pull=always` and exercises version, TLS, JSON output,
SSH, IKE, wallet, directory, and container-image scans. It uses
`tls-v1-2.badssl.com:1012` by default as a stable TLS fixture; set
`QUREDDY_SMOKE_TLS_TARGET` to test another endpoint.

Docker Hub is a distribution mirror; GHCR remains the canonical release
registry.
