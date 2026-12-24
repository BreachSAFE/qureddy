# Run QuReddy with Docker

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

The [Docker Hub image](https://hub.docker.com/r/breachsafe/qureddy)
includes QuReddy, OpenSSL, `ike-scan` and CBOMkit Theia. It runs as
the unprivileged `qureddy` user on Linux AMD64 and ARM64.

## Contents

1. [Pull the release image](#1-pull-the-release-image)
2. [Run a TLS scan](#2-run-a-tls-scan)
3. [Run an SSH scan](#3-run-an-ssh-scan)
4. [Run an IKE scan](#4-run-an-ike-scan)
5. [Run an artifact scan](#5-run-an-artifact-scan)
6. [Write JSON or CBOM output](#6-write-json-or-cbom-output)
7. [Pin the image digest](#7-pin-the-image-digest)
8. [Build locally](#8-build-locally)
9. [Publish a release image](#9-publish-a-release-image)

## 1. Pull the release image

Try an offline scan from any directory. Docker pulls the image on first use.
QuReddy reads a public root certificate from the container's own trust store.

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich4
```

Look for `ISRG Root X1` and `rsaEncryption (4096 bits)` in the certificate table.
To refresh a cached `latest` tag and check the installed version, run

```bash
docker run --pull=always --rm --network none docker.io/breachsafe/qureddy:latest --version
```

### What's in the image

| Component | How the 0.10.3 image gets it | Purpose |
| --- | --- | --- |
| QuReddy | Builds and installs the Python wheel from the release source | CLI, scan processing and reports |
| OpenSSL 3.5.8 and 1.0.2u | Copies the pinned OpenSSL runtime and isolated legacy helper | TLS and certificate processing, including legacy TLS coverage |
| `ike-scan` | Installs the Debian package in the final image at `/usr/bin/ike-scan` | IKE evidence |
| CBOMkit Theia 1.1.2 | Builds the helper from a checksum-verified archive and copies it into the image | Directory and container image inventories |

See the [third-party notices](../../NOTICE), [Theia license](../../LICENSES/Apache-2.0.txt),
[`ike-scan` copyright and exceptions](../../third_party/ike-scan/copyright)
and the [Debian source package](https://packages.debian.org/trixie/ike-scan).

Docker Hub includes a software bill of materials (SBOM) for each architecture.
In 0.10.3 the Debian package version for `ike-scan` is `1.9.5-2` on AMD64
and `1.9.5-2+b2` on ARM64. To check your image's package record, run

```bash
docker run --rm --network none --entrypoint dpkg-query docker.io/breachsafe/qureddy:0.10.3 -W ike-scan
```

To [check both OpenSSL binaries](../../README.md#check-both-openssl-versions-in-docker),
run their `version` commands inside the container. The `capabilities` command
lists the primary runtime. A TLS scan with `--vvv` logs
`legacy_openssl.resolved` on standard error with the helper path and version.

The [Dockerfile](../../Dockerfile) shows the build stages. The
[release workflow](../../.github/workflows/container.yml) attaches the SBOM
and build provenance to the multi-platform image. For reports about your
own files, see [artifact scans](#5-run-an-artifact-scan).

## 2. Run a TLS scan

```bash
docker run --rm docker.io/breachsafe/qureddy:latest \
  scan tls pq.cloudflareresearch.com
```

For an IP target that requires SNI:

```bash
docker run --rm docker.io/breachsafe/qureddy:latest \
  scan tls 1.1.1.1:443 --sni one.one.one.one
```

## 3. Run an SSH scan

```bash
docker run --rm docker.io/breachsafe/qureddy:latest \
  scan ssh github.com
```

SSH scans need outbound TCP 22 access and do not invoke OpenSSL.

## 4. Run an IKE scan

```bash
docker run --rm docker.io/breachsafe/qureddy:latest \
  scan ike free-nl.hide.me --nat-t
```

IKE discovery needs outbound UDP 500, or UDP 4500 with `--nat-t`. The bundled
stock `ike-scan` runs as the same unprivileged user as QuReddy. It does not
require added Linux capabilities or privileged container mode.

## 5. Run an artifact scan

The bundled helper can scan directories directly. Image scans additionally need
the Docker daemon socket because Theia reads image layers through the daemon.

```bash
docker run --rm \
  -v "$PWD:/scan:ro" \
  --entrypoint cbomkit-theia \
  docker.io/breachsafe/qureddy:latest \
  --log-level trace dir /scan > scan.cdx.json 2> theia.trace.log

docker run --rm \
  --group-add "$(stat -c '%g' /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  --entrypoint cbomkit-theia \
  docker.io/breachsafe/qureddy:latest \
  --log-level trace image nginx > scan.cdx.json 2> theia.trace.log
```

The Docker socket grants access to the host daemon; use it only for trusted
inputs. On Linux, `--group-add` supplies the mounted socket's group to the
unprivileged container user; Docker Desktop commonly reports group `0` (use
`--group-add 0` there if the host `stat` command cannot read the socket group).
Theia's trace diagnostics belong on stderr and the CBOM remains on
stdout. QuReddy forwards Theia's CycloneDX document unchanged. The shipped
`qureddy scan image|dir` commands use this same executable boundary.
Theia's `dir` mode inspects artifact files and emits a CycloneDX CBOM.

The QuReddy command aliases the same boundary and writes the untouched CBOM to
stdout:

```bash
docker run --rm -v "$PWD:/scan:ro" docker.io/breachsafe/qureddy:latest \
  scan dir /scan > scan.cdx.json

docker run --rm \
  --group-add "$(stat -c '%g' /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  docker.io/breachsafe/qureddy:latest \
  scan image nginx --timeout 120 > scan.cdx.json
```

## 6. Write JSON or CBOM output

```bash
docker run --rm docker.io/breachsafe/qureddy:latest \
  scan tls pq.cloudflareresearch.com --format json > scan.json

docker run --rm docker.io/breachsafe/qureddy:latest \
  scan ssh github.com --format cbom > github-ssh.cdx.json
```

CBOM output is CycloneDX 1.7. Machine output goes to standard output;
diagnostics remain on standard error unless verbosity is requested. The
documented exit-code contract applies inside the container, including exit
code `2` for a target handshake failure and `3` for a local TLS collector
failure.

## 7. Pin the image digest

```bash
docker buildx imagetools inspect docker.io/breachsafe/qureddy:0.10.3
```

Use the top-level digest to pin the multi-platform image.
[Verify the signature](../../README.md#5-verify-a-signed-release) before use.

## 8. Build locally

From the repository root, build the image and try both public test
certificates. The build installs them under `/certs` outside the system
trust store. These commands use the image built from this checkout.

```bash
docker build --tag qureddy:local .
docker run --rm --network none qureddy:local scan cert /certs/self_signed.pem --format rich4
docker run --rm --network none qureddy:local scan cert /certs/ml_dsa_87.pem --format json
```

The first certificate uses a 2048-bit RSA key. The second is the self-signed
`pqc.example.invalid` demonstration certificate. It uses ML-DSA-87 for the
public key and signature and expires on December 24, 2027. Only the public
certificate ships in the build.

The local image includes both files under `/certs`. A host mount at that
path hides them. The published Docker Hub 0.10.3 image predates these
examples. Use [ISRG Root X1](#1-pull-the-release-image) with that image.

### Run the native CLI on Apple Silicon

With QuReddy and Homebrew's `openssl@3.5` installed, run this from the
repository root on your Mac. The Docker commands above use the OpenSSL
binaries inside the image.

```bash
qureddy scan cert certs/ml_dsa_87.pem --openssl /opt/homebrew/opt/openssl@3.5/bin/openssl --format rich4
```

The checkout's `certs` symlink points to `tests/fixtures/certs`. If your
checkout disables symlinks, use `tests/fixtures/certs/ml_dsa_87.pem`
as the certificate path.

## 9. Publish a release image

The repository workflow at `.github/workflows/container.yml` publishes when a
GitHub Release is published, and on demand through a manual dispatch with
`publish=true`. It authenticates to GHCR with the repository token, builds
`linux/amd64` and `linux/arm64` on native runners, signs and verifies the GHCR
manifest, and emits the version tag, `latest`, and a commit (`sha-`) tag.
Pull requests run the smoke gate but never publish. If Docker Hub authentication
or promotion fails, GHCR may be current while Docker Hub still serves an older
tag.

Publishing requires the GHCR package to grant this repository write access under
the package's "Manage Actions access" settings. GHCR authentication and every
digest verification fail closed, so a GHCR tag moves only after its signature
verifies.

The Docker Hub mirror is opt-in. It runs when the `MIRROR_TO_DOCKERHUB`
repository variable is `true` and the `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`
secrets are set. With the variable unset the two mirror steps are skipped and
the run completes on the GHCR publish, so `docker.io/breachsafe/qureddy` holds
whatever it last received. Every run ends with a parity step that reads both
registries and annotates the run when the two `latest` digests differ, so the
mirror's state is on the run page whether the mirror executed or was skipped.

See [installation and troubleshooting](install.md), [CBOM reference](../reference/cbom.md),
and [exit codes](../reference/exit-codes.md) for the surrounding contracts.
