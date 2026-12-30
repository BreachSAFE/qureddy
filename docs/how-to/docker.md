# Run QuReddy with Docker

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

The [Docker Hub image](https://hub.docker.com/r/breachsafe/qureddy)
includes QuReddy, OpenSSL, `ike-scan` and CBOMkit Theia. It runs as
the unprivileged `qureddy` user on Linux AMD64 and ARM64.

## Contents

1. [Pull the release image](#1-pull-the-release-image)
   - [What's in the image](#whats-in-the-image)
2. [Run a TLS scan](#2-run-a-tls-scan)
3. [Run an SSH scan](#3-run-an-ssh-scan)
4. [Run an IKE scan](#4-run-an-ike-scan)
5. [Run an artifact scan](#5-run-an-artifact-scan)
   - [Scan a directory](#scan-a-directory)
   - [Scan a container image](#scan-a-container-image)
6. [Write JSON or CBOM output](#6-write-json-or-cbom-output)
   - [Save HTML and PDF together](#save-html-and-pdf-together)
7. [Record the image digest](#7-record-the-image-digest)
8. [Build locally](#8-build-locally)
9. [Publish a release image](#9-publish-a-release-image)
10. [Read a saved email receipt](#10-read-a-saved-email-receipt)

## 1. Pull the release image

**DNS and email scans** use the included Unbound resolver for public
recursion. For private domains, add `-e QUREDDY_DNS_MODE=forward` to
`docker run` or [configure a validator](../reference/email-profiles.md#use-a-trusted-dns-validator).
Use `--tmpfs /tmp` with `--read-only` for live validation.

Pull the [Docker Hub image](https://hub.docker.com/r/breachsafe/qureddy)
and check which version Docker downloaded. With `--pull=always`, Docker
checks the registry for updates before starting the container. The host
needs registry access even when the container uses `--network none`.
For a disconnected run, [pull before going offline](#10-read-a-saved-email-receipt).

[![The Docker host can check the registry at launch or pull the image in advance. Both paths let QuReddy inspect bundled files with container networking disabled.](../diagrams/guides/docker-offline.svg)](../diagrams/guides/docker-offline.svg)

<details>
<summary>Run an offline scan with the Docker image</summary>

```mermaid
flowchart TD
    accTitle: Run an offline scan with the Docker image
    accDescr: The Docker host can check the registry at launch or pull the image in advance. Both paths let QuReddy inspect bundled files with container networking disabled.
    Host{"Registry access at launch?"}:::focus
    Host -->|Yes| Online["Use --pull=always"]
    Host -->|No| Cache["Pull latest in advance"]
    Cache --> Local["Use --pull=never"]
    Online --> Network["Run with --network none"]
    Local --> Network
    Network --> Scan["Inspect bundled files offline"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

```bash
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest --version
```

[Run the quick start](../../README.md#2-quick-start) for a
QuScore, or [review the SSH, STARTTLS and wallet examples](../../README.md#22-scan-your-infrastructure).

### What's in the image

| Component | How the image gets it | Purpose |
| --- | --- | --- |
| QuReddy | Builds and installs the Python wheel from the release source | CLI, scan processing and reports |
| OpenSSL | Copies the primary runtime and isolated legacy helper | TLS and certificate processing, including legacy TLS coverage |
| Trusted CA certificates | Uses Debian’s `ca-certificates` bundle | Certificate verification for HTTPS mail policies and DNS over TLS |
| dkimpy, dnspython and idna | Installs pinned wheels from [third_party/email](../../third_party/email/) | DKIM verification, DNS lookups and internationalized domain names |
| `ike-scan` | Installs the Debian package in the final image at `/usr/bin/ike-scan` | IKE evidence |
| CBOMkit Theia | Builds the helper from a checksum-verified archive and copies it into the image | Directory and container image inventories |

See the [third-party notices](../../NOTICE), [Theia license](../../LICENSES/Apache-2.0.txt),
[`ike-scan` copyright and exceptions](../../third_party/ike-scan/copyright)
and the [Debian source package](https://packages.debian.org/trixie/ike-scan).

Python uses `/etc/ssl/certs/ca-certificates.crt` by default. For a private CA,
mount a PEM bundle read-only and set `SSL_CERT_FILE` to its path inside the
container. That file replaces the default bundle. Include the public roots
you still need.

Check the installed `ike-scan` package version for your architecture.

```bash
docker run --rm --pull=always --network none --entrypoint dpkg-query docker.io/breachsafe/qureddy:latest -W ike-scan
```

Inspect both the primary and legacy OpenSSL versions in the published image.

```bash
docker run --rm --pull=always --network none --entrypoint /opt/openssl/bin/openssl docker.io/breachsafe/qureddy:latest version
docker run --rm --pull=always --network none --entrypoint /opt/openssl-legacy/bin/openssl docker.io/breachsafe/qureddy:latest version
```

`capabilities` lists the primary runtime. During a TLS assessment, `--vvv`
shows the helper path and version under `legacy_openssl.resolved`.

The [Dockerfile](../../Dockerfile) shows the build stages. For reports about
your own files, see [artifact scans](#5-run-an-artifact-scan).

## 2. Run a TLS scan

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan tls pq.cloudflareresearch.com
```

For an IP target that requires SNI:

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan tls 1.1.1.1:443 --sni one.one.one.one
```

## 3. Run an SSH scan

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan ssh github.com
```

SSH scans need outbound TCP 22 access and do not invoke OpenSSL.

## 4. Run an IKE scan

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan ike free-nl.hide.me --nat-t
```

IKE discovery needs outbound UDP 500, or UDP 4500 with `--nat-t`. The bundled
stock `ike-scan` runs as the same unprivileged user as QuReddy. It does not
require added Linux capabilities or privileged container mode.

## 5. Run an artifact scan

### Scan a directory

QuReddy includes CBOMkit Theia. Try it on the Mozilla CA directory inside
the image. Docker writes the CycloneDX inventory to `mozilla.cdx.json`
in your working directory.

```bash
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan dir /usr/share/ca-certificates/mozilla > mozilla.cdx.json
```

To inspect your own certificates, run this from the parent of a `certs`
directory. Mount only that directory and save the CBOM alongside it.

```bash
docker run --rm --pull=always --network none \
  --mount type=bind,src="$PWD/certs",dst=/scan,readonly \
  docker.io/breachsafe/qureddy:latest scan dir /scan > certificates.cdx.json
```

### Scan a container image

The image command reads layers through the Docker daemon. With the
native QuReddy CLI and Theia installed, use
`qureddy scan image nginx:latest --timeout 300 --output nginx.cdx.json`.
To run QuReddy itself in Docker on Linux, use the socket group from the host.

```bash
docker pull nginx:latest
docker run --rm --pull=always \
  --group-add "$(stat -c '%g' /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  docker.io/breachsafe/qureddy:latest \
  scan image nginx:latest --timeout 300 > nginx.cdx.json
```

The socket grants access to the daemon even with a read-only mount.
Use it only with trusted containers. Docker Desktop users should check
the group ID visible to the container, which can differ from the host ID.

[Compare certificate records in the CA directory and both images](sample-output.md#6-trace-certificates-in-container-images).
The guide includes the `jq` commands for counting certificate records
and tracing repeated occurrences to paths.

<details>
<summary>Inspect Theia diagnostics directly</summary>

For a directory scan, run the underlying tool with trace logging. Keep
the JSON on stdout and send diagnostics to a separate file.

```bash
docker run --rm --pull=always --network none \
  --entrypoint cbomkit-theia \
  docker.io/breachsafe/qureddy:latest \
  --log-level trace dir /usr/share/ca-certificates/mozilla \
  > theia.cdx.json 2> theia.trace.log
```

</details>

## 6. Write JSON or CBOM output

```bash
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan tls pq.cloudflareresearch.com --format json > scan.json

docker run --rm --pull=always docker.io/breachsafe/qureddy:latest \
  scan ssh github.com --format cbom > github-ssh.cdx.json
```

CBOM output is CycloneDX 1.7. Machine output goes to standard output;
diagnostics remain on standard error unless verbosity is requested. The
documented exit-code contract applies inside the container, including exit
code `2` for a target handshake failure and `3` for a local TLS collector
failure.

### Save HTML and PDF together

The published image includes `breachsafe-pdf`, WeasyPrint and Poppler's
`pdftotext`. You need only Docker on the host. For a local build, follow
[Build locally](#8-build-locally) and use `qureddy-local:latest` with `--pull=never`.

Replace `example.org` with a mail domain you manage. The domain check needs
network access. Use a fresh directory writable by the container user (UID 1000).

```sh
mkdir -p reports
docker run --rm --pull=always -v "$PWD/reports:/reports" -w /reports docker.io/breachsafe/qureddy:latest \
  scan email example.org --format html --format pdf
```

Open `reports/report.html` and `reports/report.pdf` on the host. The mount
keeps both files after Docker removes the container. Compare the scan IDs
and the policy assessment. Both reports use the same CBOM from one scan.

To save selected files in another folder, use `-o` with a directory and
repeat `--format` for each export. This command writes only `scan.json`, `scan.csv` and
`scan.sarif` in `reports/selected`.

```sh
docker run --rm --pull=always -v "$PWD/reports:/reports" docker.io/breachsafe/qureddy:latest \
  scan email example.org --format json --format csv --format sarif -o /reports/selected
```

Use `--output-dir` to add the two documents to the standard bundle of
JSON, JSONL, CBOM, CSV, Rich and Markdown. The bundle includes `cbom.md`
and a SHA-256 manifest. To include the other three exports too, follow
[Save all eleven formats](../../README.md#71-generate-a-complete-evidence-package).
Each invocation starts a new scan.

```sh
docker run --rm --pull=always -v "$PWD/reports:/reports" docker.io/breachsafe/qureddy:latest \
  scan email example.org --format html --format pdf --output-dir /reports/bundle
```

Check `reports/bundle/manifest.json` for both report names and SHA-256
digests. See the [CLI reference](../reference/cli/output.md)
for native installation requirements.

## 7. Record the image digest

```bash
docker buildx imagetools inspect docker.io/breachsafe/qureddy:latest
```

The top-level digest identifies the multi-platform image currently published
under `latest`. For an audit, keep the digest from the original Docker pull
and the scanner version recorded in `scan.json`. A later lookup can return a
different digest. [Verify the signature](../../README.md#83-signed-releases)
before use.

## 8. Build locally

The [current source license](../../LICENSE) permits internal business use
of unmodified builds. Start with a new checkout or skip these two commands
if you are already at the repository root.

```bash
git clone --depth 1 https://github.com/BreachSAFE/qureddy.git
cd qureddy
```

Build the image and try two public certificates and a PEM chain. The
[offline examples](../../tests/artifacts/README.md) also include DKIM and
ARC messages, public keys, mail profiles and a saved delivery receipt.
Open [nine reports from one scan](../../tests/artifacts/README.md#2-compare-the-reports)
in `/tests/artifacts/reports`, including PDF and HTML. To repeat the scan,
pass `/tests/artifacts/email/delivery.json` as the input. Use
`qureddy-local:latest` to run the image you built.

```bash
docker build --pull --tag qureddy-local:latest .
docker run --rm --pull=never --network none qureddy-local:latest scan cert /tests/artifacts/certs/self_signed.pem --format rich4
docker run --rm --pull=never --network none qureddy-local:latest scan cert /tests/artifacts/certs/ml_dsa_87.pem --format json
docker run --rm --pull=never --network none qureddy-local:latest scan cert /tests/artifacts/certs/two_cert_chain.pem --format cbom
```

The first certificate uses a 2048-bit RSA key. The second is the self-signed
`pqc.example.invalid` demonstration certificate. It uses ML-DSA-87 for the
public key and signature and expires on December 24, 2027. Only the public
certificate ships in the build. The third command reads two certificates
from one file. To save reports and a manifest, follow the
[complete run instructions](../../tests/artifacts/README.md#4-save-a-complete-run).

For certificate scans with a read-only container filesystem, add
`--tmpfs /tmp:rw,noexec,nosuid,nodev` alongside `--read-only` so certificate
processing has a writable temporary directory.

To package the examples and two validated runs together, use the local
image and the locked development environment from the repository root.

```sh
sh scripts/package-examples.sh qureddy-local:latest
tar -tzf dist/qureddy-examples.tar.gz
```

To copy just the examples without running the scanner, use an empty
destination directory.

```sh
container=$(docker create --pull=never qureddy-local:latest) &&
  docker cp "$container:/tests/artifacts/." ./qureddy-examples
docker rm "$container"
```

The image also keeps the published paths under `/certs` and `/examples/email`. To try the same certificate with the published image, follow
the [offline PQC example](../../README.md#36-post-quantum-certificates).
Docker supplies OpenSSL on all supported hosts.

## 9. Publish a release image

Use the [latest release](https://github.com/BreachSAFE/qureddy/releases/latest)
for published assets and release-specific signing information. Follow the
[public key verification steps](install.md#verify-a-signed-source-archive)
to check the image published on Docker Hub.

The [repository README](../../README.md) is the source for the Docker Hub
overview. After a README change, run `just dockerhub-readme` to preview
`dist/dockerhub/README.md`. The renderer resolves relative links and images
for Docker Hub and preserves command examples. To fit Docker Hub’s 25,000-byte
limit, it links longer background sections back to GitHub. If the overview
grows beyond the limit, the command stops before publication.

To publish from the updated main checkout, use Docker Hub write access,
`docker login` and [docker-pushrm](https://github.com/christian-korneck/docker-pushrm).
With Go installed, run the following from the repository root. The final step
compares the published overview with the local rendering. It does not build
an image or move tags.

```sh
go install github.com/christian-korneck/docker-pushrm@latest
PATH="$(go env GOPATH)/bin:$PATH" just publish-dockerhub-readme
```

When enabled, the workflow at `.github/workflows/container.yml` publishes when a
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
the run completes on the GHCR publish, so `docker.io/breachsafe/qureddy:latest` holds
whatever it last received. Every run ends with a parity step that reads both
registries and annotates the run when the two `latest` digests differ, so the
mirror's state is on the run page whether the mirror executed or was skipped.

See [installation and troubleshooting](install.md), [CBOM reference](../reference/cbom.md),
and [exit codes](../reference/exit-codes.md) for the surrounding contracts.

## 10. Read a saved email receipt

The published image includes the original message, its public key and a
delivery receipt. Pull the image while connected. Once the pull finishes,
both checks can run offline using the downloaded copy.

```sh
image=docker.io/breachsafe/qureddy:latest
docker pull "$image"
docker run --rm --pull=never --network none --read-only "$image" scan email /tests/artifacts/email/delivery.eml \
  --offline --dkim-key /tests/artifacts/email/delivery-key.txt --format rich --vvv
docker run --rm --pull=never --network none --read-only "$image" scan email /tests/artifacts/email/delivery.json \
  --offline --format rich --vvv
```

The first command verifies the message signature and scores **606 (C)**.
The receipt scores **725 (B)** for one delivery, including its SMTP session.
The [email security masterclass](scan/masterclass/email-security.md) explains
the points and shows how to export the inventory.

To export a bundle, save your receipt as `mail.json` and mount it read-only.
Use a directory writable by the image user for `--output-dir`.

```sh
mkdir -p mail-run
docker run --rm --pull=never --network none --read-only \
  --mount "type=bind,src=$PWD/mail.json,dst=/mail.json,readonly" \
  --mount "type=bind,src=$PWD/mail-run,dst=/reports" \
  "$image" scan email /mail.json --offline --output-dir /reports
```

**Local MailHog inbox.** With host networking available, use your existing
MailHog API and [local DNS mapping](../reference/email-profiles.md#collect-an-original-from-a-test-inbox).
This example assumes MailHog on port 8025 and a signing key published in
your `qureddy.test` zone. The sender domain selects the original. The
inbox URL identifies where to read it. No SMTP session is opened.
To check the SMTP listener itself, follow the
[live SMTP walkthrough](scan/masterclass/email-security.md#check-a-live-smtp-connection)
using the server's SMTP port, commonly 1025 in a MailHog lab.

```sh
docker run --rm --pull=always --network host -e XDG_CONFIG_HOME=/config \
  -v "$HOME/.config/qureddy/test-dns.json:/config/qureddy/test-dns.json:ro" \
  docker.io/breachsafe/qureddy:latest scan email qureddy.test \
  --inbox http://127.0.0.1:8025 --format rich4 --vvv
```

Run MailHog separately. To generate documents, see [Save HTML and PDF together](#save-html-and-pdf-together).
