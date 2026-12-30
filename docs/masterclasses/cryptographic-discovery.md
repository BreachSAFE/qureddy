<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# We replaced the certificate. Would you ship the image?

You're reviewing a release. The developer sends you [the new certificate report](../samples/cryptographic-discovery/after.pdf).
The Critical finding is gone. So are both High findings. Can you close the ticket?

We put that decision to the test in a lab. We pulled `A-server.pem` out
of the release image and checked its expiry date. **January 14, 2012.**

The report was accurate. It described the file in the working directory.
We had built the image before replacing that file.
If a service presented the expired certificate, a client checking
[certificate validity](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.3)
could reject the connection before the customer reached the sign-in page.

## Contents

1. [Which copy did we fix?](#1-which-copy-did-we-fix)
2. [Who needs to act on a Critical finding?](#2-who-needs-to-act-on-a-critical-finding)
3. [Could the next certificate have the same problem?](#3-could-the-next-certificate-have-the-same-problem)
4. [Why did our Linux image contain three copies of OpenSSL 1.0.2u?](#4-why-did-our-linux-image-contain-three-copies-of-openssl-102u)

## 1. Which copy did we fix?

We rebuilt the image. Both inventories listed six components, the same
path (`/certs/A-server.pem`) and the same subject (`tunala-server`).
Comparing the certificates' SHA-256 fingerprints settled the question.

| Where we looked | Fingerprint prefix | Certificate QuScore | Critical / High |
| --- | --- | --- | --- |
| Working directory after the fix | `e336d623984d` | 650 C | 0 / 0 |
| Original image · `47f5eeb48286` | `0d78a3134df7` | 400 F | 1 / 2 |
| Rebuilt image · `ad1fbe16b02f` | `e336d623984d` | 650 C | 0 / 0 |

**Hold the original build.** Here’s what we could put on the ticket
with the [full fingerprints and image IDs](../samples/cryptographic-discovery/release-check.json)
attached.

> Verified the replacement in build `ad1fbe16b02f` at `/certs/A-server.pem`.
> Build `47f5eeb48286` still contains the expired certificate.

For a running service, also compare the certificate clients see in a
[TLS scan](../how-to/scan-tls.md). A proxy or a mounted secret can supply
a different one.

**Why does the image show “Unknown” when the PDF says 650?**
`scan image` and `scan dir` inventory files. We used `scan cert` to score
each public certificate separately. Neither lab image ran a service.

<details>
<summary>Reproduce the mix-up with the two public certificates in this repository</summary>

Run from the QuReddy repository root with Bash, Docker, `jq`, OpenSSL and
the [native CLI](../how-to/install.md). The images contain one public
certificate each. The containers never start.

```bash
(
set -euo pipefail
samples="$PWD/docs/samples/cryptographic-discovery"
work=$(mktemp -d)
mkdir "$work/context"
cd "$work"
printf 'FROM scratch\nCOPY A-server.pem /certs/A-server.pem\n' > context/Dockerfile
tag="qureddy-lab-$$"

jq -er '.evidence[0].certificate.pem' "$samples/before.json" > context/A-server.pem
docker build --network=none -q -t "$tag:original" context
jq -er '.evidence[0].certificate.pem' "$samples/after.json" > context/A-server.pem
docker build --network=none -q -t "$tag:rebuilt" context

for build in original rebuilt; do
  image=$(docker image inspect --format '{{.Id}}' "$tag:$build")
  echo "$image"
  qureddy scan image "docker:$tag:$build" --output "$build.cdx.json"
  container=$(docker create --pull=never "$image" /unused)
  docker cp "$container:/certs/A-server.pem" "$build.pem"
  docker rm "$container" >/dev/null
done

for cert in context/A-server.pem original.pem rebuilt.pem; do
  echo "$cert"
  openssl x509 -in "$cert" -noout -fingerprint -sha256
  qureddy scan cert "$cert" --format json | jq '.summary.quscore | {score, rating}'
done
docker image rm "$tag:original" "$tag:rebuilt"
echo "Lab files saved in $work"
)
```

Compare the fingerprints. Local image IDs can vary. Scores reflect
validity at scan time. The replacement expires on March 30, 2027.
QuReddy 0.15.13 completed the original scan with a warning about the
issuer serial number of zero in the authority key identifier.

</details>

## 2. Who needs to act on a Critical finding?

Now rewind to the GitHub checkout. A directory scan found 82 certificates
in OpenSSL 1.0.2u. One was named `A-server.pem`. Which server?

We searched the repository for the filename. The [Tunala test script](https://github.com/openssl/openssl/blob/e818b74be2170fbe957a07b0da4401c2b694b3b8/demos/tunala/test.sh#L10-L17)
passes it to a demo server listening on localhost. The original PEM even
includes a test private key. We copied only the public certificate into
our lab image.

That changes who gets the ticket. If an unused demo slipped into your
image, ask the build owner to exclude it and rescan. If your service
actually loads that credential, involve the service owner. **Renewing
with the same key would leave a High finding open.**

| Original report | What the certificate told us | What we changed in the lab |
| --- | --- | --- |
| Critical · CWE-328 | The issuer signed with MD5. | Requested a SHA-256 signature. |
| High · CWE-326 | The certificate contained a 1,024-bit RSA key. | Generated a new RSA-3072 key pair. |
| High · Expired | Validity ended January 14, 2012. | Issued a new leaf and verified the chain and hostname against the lab CA. |

| [Original PDF · 400 F](../samples/cryptographic-discovery/before.pdf) | [Replacement PDF · 650 C](../samples/cryptographic-discovery/after.pdf) |
| --- | --- |
| [![MD5, expired certificate and RSA-1024 findings](../images/tunala-before.png)](../samples/cryptographic-discovery/before.pdf) | [![RSA-3072, SHA-256 and two informational observations](../images/tunala-after.png)](../samples/cryptographic-discovery/after.pdf) |

**Why only a C?** The replacement for `tunala-server.invalid` still uses
classical cryptography. We gave QuReddy only the leaf, so the issuer's
key size remained unknown. The [certificate score](../quscore-methods.md#5-offline-certificates)
includes 300 base points, 110 for the key, 40 for the signature and 100
each for usage and validity.

<details>
<summary>Trace 82 certificates in a GitHub checkout down to one server certificate</summary>

Git retrieves the source. `scan dir` inventories the checkout on disk.
We used QuReddy 0.15.13 and CBOMkit Theia 1.3.0. The query reads
CycloneDX 1.7. Start in an empty directory and keep raw inventories private
until you review their contents.

```bash
git clone --depth 1 --branch OpenSSL_1_0_2u https://github.com/openssl/openssl.git openssl-github
git -C openssl-github rev-parse HEAD
qureddy scan dir ./openssl-github --output github.cdx.json
qureddy scan dir ./openssl-github/demos/tunala --output tunala.cdx.json
git -C openssl-github grep -n -F 'A-server.pem' -- demos/tunala
jq -r '[input_filename, .specVersion, (.components | length)] | @tsv' github.cdx.json tunala.cdx.json

jq -r '
  INDEX(.components[]; .["bom-ref"]) as $refs
  | .components[] | select(.cryptoProperties.assetType == "certificate")
  | .cryptoProperties.certificateProperties as $cert
  | [.evidence.occurrences[0].location, $cert.notValidAfter,
     ($cert.relatedCryptographicAssets[] | $refs[.ref].name)] | @tsv
' tunala.cdx.json
```

The checkout at `e818b74be217` yielded 580 components and 82 certificates.
Under `demos/tunala` we found 22 components and three certificates.
`A-client.pem`, `A-server.pem` and `CA.pem` all had MD5 signatures,
RSA-1024 keys and January 2012 expiry dates.

Extract the public certificate before sharing a report. PDF export uses
the [report converter](../how-to/docker.md#save-html-and-pdf-together).

```bash
openssl x509 -in openssl-github/demos/tunala/A-server.pem -out public-server.pem
qureddy scan cert public-server.pem --format json --format pdf --format nuclei -o server-review
```

| Export | Original | Replacement |
| --- | --- | --- |
| Assessment | [JSON](../samples/cryptographic-discovery/before.json) | [JSON](../samples/cryptographic-discovery/after.json) |
| Inventory | [CycloneDX](../samples/cryptographic-discovery/before.cdx.json) | [CycloneDX](../samples/cryptographic-discovery/after.cdx.json) |
| DefectDojo import | [Nuclei JSONL](../samples/cryptographic-discovery/before.nuclei.jsonl) | [Nuclei JSONL](../samples/cryptographic-discovery/after.nuclei.jsonl) |

</details>

## 3. Could the next certificate have the same problem?

You replace the file by hand. Three months later, the renewal job runs.
If it still selects MD5, the Critical finding comes right back. Where
would you look before the next renewal?

We scanned 1,106 C and header files from the [OpenSSL release archive](https://openssl-library.org/source/old/1.0.2/).
Theia returned three material records and **zero algorithm records**.
A separate Tree-sitter query found [six direct digest selections](../samples/cryptographic-discovery/demo-calls.json)
in the demos. Two calls show why the distinction matters.

- [`X509_sign(x, pk, EVP_md5())`](https://github.com/openssl/openssl/blob/e818b74be2170fbe957a07b0da4401c2b694b3b8/demos/selfsign.c#L168)
  signs a new certificate. Check whether your issuance job builds or invokes this code.
- [`EVP_VerifyInit(&md_ctx, EVP_sha1())`](https://github.com/openssl/openssl/blob/e818b74be2170fbe957a07b0da4401c2b694b3b8/demos/sign/sign.c#L149)
  starts a verification operation. Changing it could affect which existing signatures your application accepts.

We found no evidence linking either demo to the creation of `A-server.pem`.
Trace the actual issuance job before assigning the fix.

## 4. Why did our Linux image contain three copies of OpenSSL 1.0.2u?

We knew exactly where to look. Our [runtime build](../../Dockerfile.openssl-runtime)
puts a legacy OpenSSL helper in `/opt/openssl-legacy/`. Yet among **10,935
components** in a separate QuReddy image, the file inventory showed only
`ssl/openssl.cnf` under that directory.

[Syft's binary inventory](../samples/cryptographic-discovery/syft-openssl.json)
found OpenSSL 1.0.2u at **three paths**. We copied each executable out of
the Linux ARM64 image (`8017a2c7ea65`) and checked it with `file`.

| Location | File format | What to do |
| --- | --- | --- |
| `/opt/openssl-legacy/bin/openssl` | Linux ELF, ARM64 | Review which legacy protocol checks depend on this helper before removing it. |
| `_vendor/openssl-legacy/1.0.2u/arm64/bin/openssl` | macOS Mach-O, ARM64 | Exclude from the Linux package. |
| `_vendor/openssl-legacy/1.0.2u/x86_64/bin/openssl` | macOS Mach-O, x86-64 | Exclude from the Linux package. |

Upgrading only the primary executable at `/opt/openssl/bin/openssl`
(3.5.8 in this build) would leave all three copies in place. The
[platform check](../../src/qureddy/scanners/tls/openssl_probe/resolver.py#L239-L245)
selects the packaged copies only on macOS. Give those two paths to the
packaging owner and the Linux helper to the team that maintains the probes.

<details>
<summary>Compare the file and binary inventories for the same image</summary>

Use a [local build](../how-to/docker.md#8-build-locally) or an image you
maintain. For GitHub Container Registry, pull the chosen `ghcr.io` image
first. We used Syft 1.38.2.

```bash
image=qureddy-local:latest
docker image inspect --format '{{.Os}} {{.Architecture}} {{.Id}}' "$image"
qureddy scan image "docker:$image" --timeout 300 --output image.cdx.json
jq -r '.components[] | .evidence.occurrences[]?.location
  | select(startswith("/opt/openssl-legacy/"))' image.cdx.json | sort -u
syft scan "docker:$image" -q -o json > packages.json
jq -r '.artifacts[] | select(.name == "openssl" and .foundBy == "binary-classifier-cataloger")
  | .version as $version | .locations[] | [$version, .path] | @tsv' packages.json
```

To inspect one path, copy it from a stopped container. Repeat for each
reported path and compare the output with the image's OS and architecture.

```bash
container=$(docker create --pull=never "$image" /unused)
docker cp "$container:/opt/openssl-legacy/bin/openssl" - | tar -xOf - | file -
docker rm "$container"
```

</details>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md)
