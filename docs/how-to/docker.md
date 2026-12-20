# Run QuReddy with Docker

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

The QuReddy container packages the release wheel with checksum-verified
OpenSSL runtimes, stock `ike-scan`, and `cbomkit-theia` for artifact scans. It runs as an unprivileged user and
is published to the BreachSAFE GitHub Container Registry (GHCR), which is the
canonical registry. `docker.io/breachsafe/qureddy` is an opt-in mirror and can
lag GHCR; the `0.9.38` release is currently mirrored manually. See section 9.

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

If Docker is installed, no Python or OpenSSL setup is required. Run a scan
directly; Docker downloads the image automatically:

```bash
docker run --pull=always --rm docker.io/breachsafe/qureddy:latest \
  scan tls badssl.com:443
```

For SSH:

```bash
docker run --pull=always --rm docker.io/breachsafe/qureddy:latest \
  scan ssh github.com
```

For IKE:

```bash
docker run --pull=always --rm docker.io/breachsafe/qureddy:latest \
  scan ike free-nl.hide.me
```

The container needs outbound TCP port 443 for TLS, TCP port 22 for SSH, or UDP
port 500/4500 for IKE.

GHCR carries the canonical image. Prefer these:

```bash
docker run --rm ghcr.io/breachsafe/qureddy:latest scan tls badssl.com:443
docker run --rm ghcr.io/breachsafe/qureddy:latest scan ssh github.com
docker run --rm ghcr.io/breachsafe/qureddy:latest scan ike free-nl.hide.me
```

To download the image without running a scan:

```bash
docker pull ghcr.io/breachsafe/qureddy:latest
```

The mirror serves the same image when it is current:

```bash
docker pull docker.io/breachsafe/qureddy:latest
```

GHCR is the canonical image registry. The mirror receives a copy of the same
verified multi-architecture manifest on the runs where it is enabled. Pull with
`--pull=always` when you want the current `:latest`; compare immutable digests
when provenance matters.

Docker Hub applies limits to unauthenticated pulls. Authenticate with
`docker login` for automation, or use the GHCR copy when Docker Hub access is
limited.

The image includes the TLS, IKE, and Theia artifact collectors. Host OpenSSL, `ike-scan`, and a
`QUREDDY_OPENSSL` setting are unnecessary inside the container.

For a complete real-scan smoke run with live verbose output:

```bash
QUREDDY_SMOKE_IMAGE=docker.io/breachsafe/qureddy:latest \
  scripts/smoke_all_scans.sh \
  --container docker.io/breachsafe/qureddy:latest --vvv
```

Container mode always pulls the image first. It uses 100 seconds for endpoint
probes and 300 seconds for directory/image artifact scans by default.
The public IKE target may be silent from a given network location; QuReddy
records that as `target_connect_failed` (exit `2`) while still emitting the
canonical result.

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
docker pull ghcr.io/breachsafe/qureddy:latest
docker image inspect ghcr.io/breachsafe/qureddy:latest \
  --format '{{index .RepoDigests 0}}'
```

Replace the tag with the returned `@sha256:...` reference in production jobs.

## 8. Build locally

A fresh clone builds with no prerequisites; the image builds the wheel from
source in an in-image stage, so no host `python -m build` step is needed:

```bash
docker build --tag qureddy:local .
docker run --rm qureddy:local --version
```

The Dockerfile verifies the OpenSSL source archive SHA-256 before compiling,
installs a version-pinned Debian `ike-scan` package with its license notice,
builds the wheel from source, and copies only the required runtime into the
final image.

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
