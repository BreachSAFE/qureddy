<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Find and fix weak cryptography in code, directories and container images

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md)

**A server certificate in the OpenSSL 1.0.2u demos earned 400 (F).**
Its issuer used MD5, its RSA key was 1,024 bits and it expired in 2012.
A lab replacement cleared all three findings. Compare the
[original PDF](../samples/cryptographic-discovery/before.pdf) with the
[replacement PDF](../samples/cryptographic-discovery/after.pdf).

The first decision is whether the file ships. A demo left in a checkout,
a certificate loaded by a service and an old executable in a container
call for different fixes.

## Contents

1. [Find the file in a GitHub checkout](#1-find-the-file-in-a-github-checkout)
2. [Read the three findings](#2-read-the-three-findings)
3. [Verify the replacement](#3-verify-the-replacement)
4. [Check the source code](#4-check-the-source-code)
5. [Check what ships in the image](#5-check-what-ships-in-the-image)

## 1. Find the file in a GitHub checkout

Use Git, `jq`, OpenSSL and the [native QuReddy CLI](../how-to/install.md).
The recorded runs used QuReddy 0.15.13 and CBOMkit Theia 1.3.0. The query
below reads CycloneDX 1.7. Check `specVersion` first if you use a different
Theia build.

Start in an empty working directory. Git retrieves the files. `scan dir`
reads the checkout on disk. You can inspect this historical release
without building or running its code.

```bash
git clone --depth 1 --branch OpenSSL_1_0_2u https://github.com/openssl/openssl.git openssl-github
git -C openssl-github rev-parse HEAD
qureddy scan dir ./openssl-github --output github.cdx.json
qureddy scan dir ./openssl-github/demos/tunala --output tunala.cdx.json
jq -r '[input_filename, .specVersion, (.components | length)] | @tsv' github.cdx.json tunala.cdx.json
```

The [pinned checkout](https://github.com/openssl/openssl/tree/e818b74be2170fbe957a07b0da4401c2b694b3b8)
produced **580 components**, including 82 certificate records.
Narrowing the directory to `demos/tunala` left 22 components and three
certificates. Follow each certificate's references to resolve its
signature algorithm and public key.

```bash
jq -r '
  INDEX(.components[]; .["bom-ref"]) as $refs
  | .components[] | select(.cryptoProperties.assetType == "certificate")
  | .cryptoProperties.certificateProperties as $cert
  | [.evidence.occurrences[0].location, $cert.notValidAfter,
     ($cert.relatedCryptographicAssets[] | $refs[.ref].name)] | @tsv
' tunala.cdx.json
```

| File | Expired (UTC) | Signature | Public key |
| --- | --- | --- | --- |
| `A-client.pem` | 2012-01-14 05:19 | RSA with MD5 | RSA-1024 |
| `A-server.pem` | 2012-01-14 05:14 | RSA with MD5 | RSA-1024 |
| `CA.pem` | 2012-01-14 05:09 | RSA with MD5 | RSA-1024 |

**Why is there no QuScore?** [Directory and image scans](../reference/cli/artifacts.md)
inventory files. They cannot tell which certificate a running service
presents. A viewer may show *Unknown* for readiness when the inventory
has no assessment. Select a single public certificate to assess it.

## 2. Read the three findings

Extract the public certificate into a separate file. The PDF export
requires the [report converter](../how-to/docker.md#save-html-and-pdf-together). Keep the
original PEM files and raw inventories private until you have reviewed
their contents.

```bash
openssl x509 -in openssl-github/demos/tunala/A-server.pem -out public-server.pem
qureddy scan cert public-server.pem --format json --format pdf --format nuclei -o server-review
```

The parser may warn about a nonpositive serial number. The leaf's own
serial is 1, but its authority key identifier lists the issuer's serial
as 0. The scan completed with the three findings below and two
informational observations.

[![Original certificate report showing 400 F, a Critical MD5 signature finding, an expired certificate and a weak RSA key](../images/tunala-before.png)](../samples/cryptographic-discovery/before.pdf)

| Finding | What to check | What to change if the service uses it |
| --- | --- | --- |
| Critical · CWE-328 | The issuer signed the certificate with MD5. | Request a new certificate with a supported signature algorithm. |
| High · CWE-326 | The subject's RSA key is 1,024 bits. | Generate a new key pair. Renewing with the same key leaves this finding open. |
| High · Expired | The certificate's validity ended on January 14, 2012. | Deploy a currently valid certificate and check the renewal process. |

If a demo file reached the image by mistake, exclude it from the build
and rescan the resulting image. If the application loads it, identify the
owner and replace the certificate and key through the service's normal
issuance process.

## 3. Verify the replacement

We issued a lab leaf for `tunala-server.invalid` with a new RSA-3072 key
and a SHA-256 signature. OpenSSL verified the chain against the lab CA and checked the
hostname at capture time. We then gave QuReddy just the leaf, as in the
original scan.

| Result | Original | Lab replacement |
| --- | --- | --- |
| [Certificate QuScore](../quscore-methods.md#5-offline-certificates) | **400 F** | **650 C** |
| Critical / High / Info | 1 / 2 / 2 | 0 / 0 / 2 |
| Report | [PDF](../samples/cryptographic-discovery/before.pdf) · [JSON](../samples/cryptographic-discovery/before.json) | [PDF](../samples/cryptographic-discovery/after.pdf) · [JSON](../samples/cryptographic-discovery/after.json) |
| Inventory | [CycloneDX](../samples/cryptographic-discovery/before.cdx.json) | [CycloneDX](../samples/cryptographic-discovery/after.cdx.json) |
| DefectDojo import | [Nuclei JSONL](../samples/cryptographic-discovery/before.nuclei.jsonl) | [Nuclei JSONL](../samples/cryptographic-discovery/after.nuclei.jsonl) |

[![Replacement certificate report showing 650 C, RSA-3072, SHA-256 and two informational observations](../images/tunala-after.png)](../samples/cryptographic-discovery/after.pdf)

**Why a C?** The leaf shows the subject's key size. It does not establish
the issuer's key size. QuReddy gave the signature 40 points for the
algorithm family. The signature remains classical. The score adds 300 base
points, 110 for the key, 40 for the signature and 100 each for usage and
validity.

For a deployed service, compare the replacement's SHA-256 fingerprint
with the leaf observed by a [TLS scan](../how-to/scan-tls.md). A proxy
or a mounted secret can change which certificate clients see.

## 4. Check the source code

A certificate tells you how its issuer signed it. To find a code path that
can issue another weak certificate, inspect signing calls separately.

A separate Tree-sitter query found [six direct digest selections](../samples/cryptographic-discovery/demo-calls.json)
in the demo C files. Two examples show why the surrounding function matters.

| Source | Call | Review question |
| --- | --- | --- |
| [selfsign.c, line 168](https://github.com/openssl/openssl/blob/e818b74be2170fbe957a07b0da4401c2b694b3b8/demos/selfsign.c#L168) | `X509_sign(x, pk, EVP_md5())` | Can this code issue a new MD5-signed certificate? |
| [sign.c, line 149](https://github.com/openssl/openssl/blob/e818b74be2170fbe957a07b0da4401c2b694b3b8/demos/sign/sign.c#L149) | `EVP_VerifyInit(&md_ctx, EVP_sha1())` | Which existing signatures does the application verify? |

Theia returned three material records and zero algorithm records from
the 1,106 C and header files in the [release archive](https://openssl-library.org/source/old/1.0.2/).
Its file inventory cannot establish which calls run or which program
created `A-server.pem`.

## 5. Check what ships in the image

Use `scan image` for a Docker or OCI image. A GitHub Container Registry
reference such as `ghcr.io/owner/image:tag` identifies a built image.
A GitHub repository URL identifies source to check out in section 1.

For this separate packaging check we used a local ARM64 QuReddy image,
Docker and Syft 1.38.2. Follow the [local build guide](../how-to/docker.md#8-build-locally)
or set `image` to an image you maintain. Record its ID so both tools
inspect the same build.

```bash
image=qureddy-local:latest
docker image inspect --format '{{.Id}}' "$image"
qureddy scan image "docker:$image" --timeout 300 --output image.cdx.json
jq -r '.components[] | .evidence.occurrences[]?.location
  | select(startswith("/opt/openssl-legacy/"))' image.cdx.json | sort -u
syft scan "docker:$image" -q -o json | jq -r '
  .artifacts[] | select(.name == "openssl")
  | [.version, .foundBy, .locations[0].path] | @tsv'
```

The recorded image (`8017a2c7ea65`) produced **10,935 components**.
Under `/opt/openssl-legacy/` the CBOM listed only `ssl/openssl.cnf`.
[Syft's binary inventory](../samples/cryptographic-discovery/syft-openssl.json)
identified two different executables.

| Executable | Version | Purpose in this build |
| --- | --- | --- |
| `/opt/openssl/bin/openssl` | 3.5.8 | Primary OpenSSL runtime |
| `/opt/openssl-legacy/bin/openssl` | 1.0.2u | Isolated helper for legacy protocol evidence |

The [runtime build](../../Dockerfile.openssl-runtime) deliberately separates
the helper. For your own image, check which executable the application
invokes, remove unnecessary copies, rebuild and compare the inventories.
An empty file inventory alone cannot rule out an old binary.
