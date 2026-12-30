<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Check which certificate a container image includes

[Documentation](../README.md) › [Scans](README.md) · [Read the image security lesson](../masterclasses/cryptographic-discovery.md)

Build two local images, each with one public certificate. Compare each
copy with the replacement in your working folder. The containers never
start and the exercise needs no website, private key or registry account.

## Contents

1. [Build image A with the original certificate](#1-build-image-a-with-the-original-certificate)
2. [Replace the file and build image B](#2-replace-the-file-and-build-image-b)
3. [Inspect the two images](#3-inspect-the-two-images)
4. [Compare the certificates](#4-compare-the-certificates)
5. [Trace the original file to GitHub](#5-trace-the-original-file-to-github)
   - [5.1 Generate a report for one file](#51-generate-a-report-for-one-file)
   - [5.2 Could the next renewal repeat the mistake?](#52-could-the-next-renewal-repeat-the-mistake)
6. [Check for old software in a larger image](#6-check-for-old-software-in-a-larger-image)

## 1. Build image A with the original certificate

Use Bash on macOS or Linux. Begin in the top folder of a QuReddy checkout
that includes [these samples](../samples/cryptographic-discovery/).
Keep the same terminal open through section 4. Sections 5 and 6 are
independent exercises.

You need a running Docker engine and `jq`, a tool for reading JSON files.
For the inspection steps, install OpenSSL, the [native QuReddy CLI](../getting-started/install.md)
and [CBOMkit Theia](https://github.com/cbomkit/cbomkit-theia/releases)
on your system. Theia creates the [file inventories](../reference/cli/artifacts.md#directory-input).
Check that each program is available.

```bash
docker version
command -v jq qureddy cbomkit-theia
qureddy --version
openssl_path=$(qureddy capabilities --format json | jq -er '.openssl.path')
"$openssl_path" version
```

Check for a Docker server version, three executable paths and an OpenSSL
version. If Docker cannot connect, start the engine and retry. If the
last command fails, [select a supported OpenSSL](../getting-started/install.md#7-select-openssl-for-tls)
and repeat the checks. The [certificate command](../reference/cli/cert.md#certificate-options)
needs `--openssl` when the executable lives outside `/opt/openssl/bin/openssl`.

The saved reports used QuReddy 0.15.13. The recorded inventories used
Theia 1.3.0.

Create an empty build folder. The first `jq` command reads just the
public certificate from a saved report. The Dockerfile starts from an
empty image and copies that certificate into it.

```bash
samples="$PWD/docs/samples/cryptographic-discovery"
work=$(mktemp -d)
mkdir "$work/context"
cd "$work"
tag="qureddy-lab:$(basename "$work")"
printf 'FROM scratch\nCOPY A-server.pem /certs/A-server.pem\n' > context/Dockerfile
jq -er '.evidence[0].certificate.pem' "$samples/before.json" > context/A-server.pem
docker build --network=none -q -t "$tag-a" context
```

Docker prints the ID of image A. The tag is a convenient local name.
Record the ID when you compare builds because [tags can move](https://docs.docker.com/build/building/best-practices/#pin-base-image-versions).

## 2. Replace the file and build image B

Keep the filename and the Dockerfile unchanged. Replace the certificate,
then run the same build under a second name.

```bash
jq -er '.evidence[0].certificate.pem' "$samples/after.json" > context/A-server.pem
docker build --network=none -q -t "$tag-b" context
docker image inspect --format '{{.Id}}' "$tag-a" "$tag-b"
```

The last command prints two different image IDs. Which one contains
the file currently in `context`? Test your prediction below.

## 3. Inspect the two images

`scan image` asks Theia to find cryptographic files in each local image.
The `docker:` prefix selects your local Docker engine. `--output` saves
the inventory as a CycloneDX JSON file.

```bash
qureddy scan image "docker:$tag-a" --output a.cdx.json
qureddy scan image "docker:$tag-b" --output b.cdx.json
jq -r '.components[] | select(.cryptoProperties.assetType == "certificate")
  | [input_filename, .evidence.occurrences[0].location,
     .cryptoProperties.certificateProperties.notValidAfter] | @tsv' a.cdx.json b.cdx.json
```

Read each line from left to right. The inventory filename identifies
the build. Both paths match. The last column shows different expiry dates.

```text
a.cdx.json    /certs/A-server.pem    2012-01-14T05:14:06Z
b.cdx.json    /certs/A-server.pem    2027-03-30T02:19:54Z
```

If an inventory command fails, check [Theia and Docker access](../getting-started/docker.md#5-run-an-artifact-scan)
before continuing. A missing result leaves the contents unknown.

## 4. Compare the certificates

Docker can copy a file out of a container without starting it. The loop
creates each container, copies the certificate to `a.pem` or `b.pem`,
then removes that container. `/unused` supplies a placeholder command
because these images have no application.

```bash
for build in a b; do
  container=$(docker create --pull=never "$tag-$build" /unused)
  docker cp "$container:/certs/A-server.pem" "$build.pem"
  docker rm "$container"
done
```

Print the full SHA-256 fingerprint and the certificate assessment for
each file. OpenSSL separates the fingerprint bytes with colons.

```bash
for cert in context/A-server.pem a.pem b.pem; do
  echo "$cert"
  "$openssl_path" x509 -in "$cert" -noout -fingerprint -sha256
  qureddy scan cert "$cert" --openssl "$openssl_path" --format json | jq '.summary.quscore | {score, rating}'
done
```

The fingerprint of `b.pem` should match `context/A-server.pem` exactly.
The fingerprint of `a.pem` starts with `0D:78`. Compare your results with
the [recorded checks](../samples/cryptographic-discovery/release-check.json).

The original scan completed with a warning about the issuer's serial
number of zero. The scores of 400 F and 650 C reflect validity on the
scan date. The replacement expires on March 30, 2027.

Remove the two lab images. The last line prints the location of the
temporary folder. You can delete that folder after reviewing your files.

```bash
docker image rm "$tag-a" "$tag-b"
cd "$samples/../../.."
echo "$work"
```

## 5. Trace the original file to GitHub

Use a new, empty directory and a network connection for Git. This
exercise reads a historical OpenSSL release without building or running
its code. The checkout includes demo private keys. Keep the raw files
and unreviewed inventories private.

Git downloads the source. The first `scan dir` inventories the checkout
on disk. The second narrows the search to the Tunala demo. The `git grep`
command looks for the filename in the demo's instructions and scripts.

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

The [recorded checkout](https://github.com/openssl/openssl/tree/e818b74be2170fbe957a07b0da4401c2b694b3b8)
contained 580 inventory items, including 82 certificates. The Tunala
folder contained 22 items and three certificates. The query follows the
references in CycloneDX 1.7 to show their signatures and keys. All three
had MD5 signatures and 1,024-bit RSA keys.

### 5.1 Generate a report for one file

PDF export requires WeasyPrint on `PATH` and QuReddy’s
[private report converter](../../third_party/breachsafe-pdf/README.md).
For a checkout, run `just report-tools` at its root with Go, `just`
and `uv` installed. Run the scan in that same Python environment.
A standalone `breachsafe-pdf` on `PATH` cannot supply this converter.

The following commands select OpenSSL, extract the public certificate
and export three reports. To continue without a PDF renderer, omit
`--format pdf` and use the saved PDF below.

```bash
openssl_path=$(qureddy capabilities --format json | jq -er '.openssl.path')
"$openssl_path" x509 -in openssl-github/demos/tunala/A-server.pem -out public-server.pem
qureddy scan cert public-server.pem --openssl "$openssl_path" \
  --format json --format pdf --format nuclei -o server-review
```

Open `server-review/report.pdf`. The original has one Critical finding
and two High findings. If rendering fails, check `weasyprint --version`
and that you built the converter for the same QuReddy installation.

| Export | Original | Replacement |
| --- | --- | --- |
| Certificate report | [PDF](../samples/cryptographic-discovery/before.pdf) | [PDF](../samples/cryptographic-discovery/after.pdf) |
| Assessment | [JSON](../samples/cryptographic-discovery/before.json) | [JSON](../samples/cryptographic-discovery/after.json) |
| Inventory | [CycloneDX](../samples/cryptographic-discovery/before.cdx.json) | [CycloneDX](../samples/cryptographic-discovery/after.cdx.json) |
| DefectDojo import | [Nuclei JSONL](../samples/cryptographic-discovery/before.nuclei.jsonl) | [Nuclei JSONL](../samples/cryptographic-discovery/after.nuclei.jsonl) |

### 5.2 Could the next renewal repeat the mistake?

If an automated renewal job still selects MD5, replacing today's file
by hand leaves the cause in place. Find out which code issues the next
certificate.

Theia found zero algorithm records among 1,106 C and header files from
the [release archive](https://openssl-library.org/source/old/1.0.2/).
A separate Tree-sitter query examined the structure of the demo code
and found [six places where it chooses a digest](../samples/cryptographic-discovery/demo-calls.json).
Read the surrounding function to tell what each choice affects.

- [`X509_sign(x, pk, EVP_md5())`](https://github.com/openssl/openssl/blob/e818b74be2170fbe957a07b0da4401c2b694b3b8/demos/selfsign.c#L168)
  signs a new certificate. Check whether the issuance job uses this code.
- [`EVP_VerifyInit(&md_ctx, EVP_sha1())`](https://github.com/openssl/openssl/blob/e818b74be2170fbe957a07b0da4401c2b694b3b8/demos/sign/sign.c#L149)
  starts verification. Changing it could affect which existing signatures an application accepts.

We found no evidence linking either demo to the creation of `A-server.pem`.

## 6. Check for old software in a larger image

Start in a new, empty directory. Use [a local QuReddy build](../getting-started/docker.md#8-build-locally)
already available as `qureddy-local:latest`. This exercise also needs Syft,
`tar` and `file`. Syft identifies software packages and executables.
The following commands save both inventories and print the relevant paths.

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

The [recorded Syft inventory](../samples/cryptographic-discovery/syft-openssl.json)
used Syft 1.38.2 and a Linux ARM64 build with ID `8017a2c7ea65`.
Theia listed only `ssl/openssl.cnf` under `/opt/openssl-legacy/`.
Syft identified the main program as OpenSSL 3.5.8 and found three
executables at version 1.0.2u. Other builds may differ.

If your inventory includes the following path, check its file format
without running the executable.

```bash
container=$(docker create --pull=never "$image" /unused)
docker cp "$container:/opt/openssl-legacy/bin/openssl" - | tar -xOf - | file -
docker rm "$container"
```

The [Linux helper](../../Dockerfile.openssl-runtime) produced `ELF` for
ARM64. Repeat the check using each of the other paths printed by Syft.
The two files under `_vendor/openssl-legacy/` were `Mach-O` executables
for macOS, one for ARM64 and one for x86-64.

[Return to the release decision](../masterclasses/cryptographic-discovery.md#6-decide-when-to-close-the-ticket)
