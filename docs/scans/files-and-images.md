<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Find cryptographic assets in directories and container images

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[Documentation](../README.md) › [Scans](../scans/README.md) › Files and images

Use `scan dir` to locate certificates and algorithms in a file tree.
Use `scan image` to check what ships in a container image. Both commands
return a CycloneDX cryptography bill of materials (CBOM) from CBOMkit
Theia. Follow a component to its file before deciding what to replace.

## Contents

1. [Inventory the sample directory](#1-inventory-the-sample-directory)
2. [Trace a signature to a file](#2-trace-a-signature-to-a-file)
3. [Check a missing certificate](#3-check-a-missing-certificate)
4. [Inspect a container image](#4-inspect-a-container-image)

## 1. Inventory the sample directory

Start in a fresh directory with Docker, Bash or Zsh and `jq`.
[Pull the QuReddy image](../getting-started/docker.md) while connected.
The first three sections run offline using the same local copy.

```sh
docker run --rm --pull=never --network none docker.io/breachsafe/qureddy:latest \
  scan dir /tests/artifacts/certs > directory.cdx.json
```

Expect exit `0`. Check the saved file’s format and count component records
by type. One certificate can contribute several records.

```sh
jq '{bomFormat, specVersion, total: (.components | length),
     types: (.components | group_by(.cryptoProperties.assetType) |
       map({type: .[0].cryptoProperties.assetType, records: length}))}' directory.cdx.json
```

The recorded CycloneDX 1.6 document contained **18 components**.
Twelve were algorithms, three were related cryptographic material
and three were certificates. These counts include repeated algorithms.

## 2. Trace a signature to a file

Each certificate’s `signatureAlgorithmRef` points to another component’s
`bom-ref`. Resolve that link, then print the file path, certificate name
and signature algorithm together.

```sh
jq -r 'INDEX(.components[]; ."bom-ref") as $assets |
  .components[] | select(.cryptoProperties.assetType == "certificate") |
  .cryptoProperties.certificateProperties as $cert |
  .evidence.occurrences[] as $file |
  [$file.location, .name, $assets[$cert.signatureAlgorithmRef].name] | @tsv
' directory.cdx.json
```

| File | Certificate | Signature |
| --- | --- | --- |
| `self_signed.pem` | `test.example.invalid` | `SHA256-RSA` |
| `two_cert_chain.pem` | `*.badssl.com` | `SHA256-RSA` |
| `two_cert_chain.pem` | `COMODO SSL CA` | `SHA1-RSA` |

The last two rows point to the same file. To investigate the SHA-1
signature, check the intermediate certificate in that chain. A file
path alone cannot tell you which certificate a running service presents.

## 3. Check a missing certificate

The inventory lists no ML-DSA-87 certificate. Use QuReddy’s certificate
reader on the same directory to check which certificates it can parse.

```sh
docker run --rm --pull=never --network none docker.io/breachsafe/qureddy:latest \
  scan cert /tests/artifacts/certs --format json > certificates.json
jq -r '.evidence[].certificate | select(. != null) |
  [.subject, .public_key_algorithm] | @tsv' certificates.json
```

The reader found **four certificates**. The additional row identifies
`pqc.example.invalid` with an ML-DSA-87 key. Check the file directly
before concluding that an expected algorithm is absent.

```sh
docker run --rm --pull=never --network none docker.io/breachsafe/qureddy:latest \
  scan cert /certs/ml_dsa_87.pem --format json > signing-check.json
jq '.summary.quscore | {scope, status, score, rating}' signing-check.json
```

That single file earned **850 (A+)** in the recorded run. The directory
inventory has no QuScore. Keep the two results together when documenting
this coverage gap. See [certificate inputs and grading](../reference/cli/cert.md).

## 4. Inspect a container image

Use the native QuReddy CLI with `cbomkit-theia` installed and authorized
access to the Docker daemon that holds the image. The example assumes
`nginx:latest` is already present locally. Substitute the image you want
to inspect. Record the local image ID alongside the inventory because
a tag can move.

```sh
image=nginx:latest
docker image inspect --format '{{.Id}}' "$image" > image-id.txt &&
  qureddy scan image "$image" --timeout 300 --output image.cdx.json
```

A Docker socket mount grants daemon access even when mounted read-only.
Use a trusted environment for this step. The directory examples above
need no socket mount.

On exit `0`, list each path associated with ISRG Root X1.

```sh
jq -r '.components[]? | select(.cryptoProperties.assetType == "certificate"
       and .name == "ISRG Root X1") |
  .evidence.occurrences[]?.location' image.cdx.json | sort -u
```

The Nginx image we checked produced **10,667 components**. Of those, **1,776** were certificate records. The query above found **12 paths** for ISRG Root X1, including `/etc/ssl/certs/ISRG_Root_X1.pem` and the shared `ca-certificates.crt` bundle.

Use those paths to locate the actual certificates. Compare their SHA-256 fingerprints to count distinct certificates. Several paths can point to the same file, and a bundle can hold many certificates.

[![An Nginx scan linked ISRG Root X1 to 12 locations across individual files and a shared trust bundle.](../images/artifact-inventories.svg)](../images/artifact-inventories.svg)

If the command exits `2`, check Theia availability, image access and the
timeout. For exit `4`, check the output path and options. Read the
[inventory output contract](../reference/cli/artifacts.md#inventory-bytes-and-errors)
before automating imports.
