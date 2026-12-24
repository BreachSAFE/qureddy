<p align="center">
  <a href="https://github.com/breachsafe/qureddy">
    <img src="https://static.wixstatic.com/media/393c0f_0ca31d6cc7df47f9838c96483a49dd4f~mv2.png" alt="BreachSAFE" width="112">
  </a>
</p>

# BreachSAFE QuReddy

[![Latest release](https://img.shields.io/github/v/release/BreachSAFE/qureddy?display_name=tag&style=flat-square)](https://github.com/BreachSAFE/qureddy/releases/latest)
[![CI](https://github.com/BreachSAFE/qureddy/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BreachSAFE/qureddy/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.15%2B-blue?style=flat-square&logo=python&logoColor=white)](https://www.python.org/downloads/)
[![OpenSSL 3.5.x](https://img.shields.io/badge/OpenSSL-3.5.x-721412?style=flat-square&logo=openssl)](https://openssl-library.org/)
[![Legacy OpenSSL 1.0.2u](https://img.shields.io/badge/Legacy%20OpenSSL-1.0.2u-934515?style=flat-square&logo=openssl)](https://openssl-library.org/source/old/1.0.2/)
[![CycloneDX 1.7 CBOM](https://img.shields.io/badge/CycloneDX-1.7%20CBOM-2f6690?style=flat-square)](https://cyclonedx.org/capabilities/cbom/)
[![Nuclei JSONL for DefectDojo](https://img.shields.io/badge/DefectDojo-Nuclei%20JSONL-086873?style=flat-square)](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
[![Signed releases](https://img.shields.io/badge/Sigstore-verify%20release-146b45?style=flat-square)](#5-verify-a-signed-release)
[![Use and Sharing License](https://img.shields.io/badge/license-QuReddy%201.0-495561?style=flat-square)](LICENSE)

**See your cryptographic exposure, endpoint by endpoint.** QuReddy checks
**100+ modern and legacy TLS cipher suites** and gives each measured TLS
endpoint a **QuScore** for post-quantum readiness. It also inventories SSH,
IKE, certificates, public wallets, directories and container images.

A server can negotiate a hybrid post-quantum key exchange with one client
and still accept classical connections from another. QuReddy shows what the
client negotiated, what else the server accepted and what remains unknown.

Read the **Rich** report, share **Markdown**, or use **JSON** and **JSONL**
in automation. Import **Nuclei JSONL** findings into **DefectDojo** and open a
**CycloneDX 1.7 CBOM** in a compatible viewer. Save the CBOM in
[CRYPT](#saved-reports-in-crypt) to revisit the assessment later.

**Try it with Docker.** Run this from any directory. Docker downloads the
[image](https://hub.docker.com/r/breachsafe/qureddy) on first use. QuReddy
reads the ISRG Root X1 certificate inside the container with networking disabled.

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich4
```

Look for `ISRG Root X1`, a **4096-bit RSA** public key and two informational
findings. [Save the results for DefectDojo or a CBOM viewer](docs/how-to/sample-output.md#3-create-files-for-import).

[![KRYPTONITE compares two offline BreachSAFE PQC certificates with the BadSSL TLS report and its CWE mappings](docs/images/crypt-comparison.png)](#saved-reports-in-crypt)

*BreachSAFE CRYSP's KRYPTONITE view compares two saved reports. The
offline certificate inventory on the left shows ML-DSA-87. The TLS
assessment on the right connects QuScore 453 (D) to seven CWE citations.*

## Contents

1. [Sample output from BadSSL](#1-sample-output-from-badssl)
2. [What QuReddy scans](#2-what-qureddy-scans)
3. [Try an offline scan](#3-try-an-offline-scan)
4. [Choose an output format](#4-choose-an-output-format)
5. [Verify a signed release](#5-verify-a-signed-release)
6. [Documentation and support](#6-documentation-and-support)
7. [License](#7-license)

## 1. Sample output from BadSSL

QuReddy 0.10.3 recorded **453 (D)** and **14 findings** for `badssl.com:443`
on December 20, 2026.

### Rich terminal and QuScore

![QuReddy Rich output for BadSSL with QuScore 453, grade D, 14 findings and two CWE categories](docs/images/badssl-rich.png)

[QuScore](docs/quscore.md) grades TLS endpoints from **300 to 850** using key
exchange, protocol versions, cipher suites, certificate signatures and
legacy support. QuReddy needs a TLS version and a negotiated or accepted
cipher suite to calculate the score.

For [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) and
[ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), the report shows the
**NIST security category** of each observed parameter set.
[See how a local TLS test earned 850 (A+)](docs/how-to/sample-output.md#5-compare-certificate-and-tls-results).

### DefectDojo and CWE mappings

Export with `--format nuclei`. In DefectDojo, choose **Import Scan**, select
[**Nuclei Scan**](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
and upload the JSONL file. Select **Info** as the minimum severity to include
informational results.

DefectDojo grouped 14 events into **11 findings**. Seven retained their
Common Weakness Enumeration (CWE) identifiers.

| CWE | What QuReddy recorded | Findings |
| --- | --- | ---: |
| [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | A TLS connection accepted a risky cipher suite using 3DES | 3 |
| [CWE-757](https://cwe.mitre.org/data/definitions/757.html) | The endpoint offered TLS 1.0 or 1.1, allowing a less secure negotiation | 4 |

![DefectDojo Nuclei Scan import with severity, title and CWE columns for 11 BadSSL findings](docs/images/badssl-defectdojo.png)

### CycloneDX CBOM viewer

Export with `--format cbom` and open the JSON file in a viewer that supports
[CycloneDX cryptography bills of materials](docs/reference/cbom.md).
The QuReddy CBOM Viewer counted **29 cryptographic assets** in this report.
An asset is an inventory item, such as a protocol, algorithm or certificate.
The policy banner reflects the viewer's local settings.

![QuReddy CBOM Viewer showing 29 cryptographic assets and the NIST category chart](docs/images/badssl-cbom.png)

### Saved reports in CRYPT

The BreachSAFE CRYSP console reads the saved CBOM from our CRYPT database.
Under **Reporting**, the BadSSL record shows the same **453 (D)**, **14 findings**
and **CWE-327** and **CWE-757** mappings as the terminal report. Its **23 CBOM
components** include 17 algorithms, three protocols and three certificates.
The asset table also lists entries nested inside those components.

On consoles with the knowledge graph enabled, select **Explore in KRYPTONITE**
to compare saved assessments, inspect relationships and follow a finding
to its certificate or algorithm.

![BreachSAFE CRYSP Reporting showing the saved BadSSL assessment, grade, CWE mappings and cryptographic assets](docs/images/badssl-crypt.png)

[Compare the output formats](docs/how-to/sample-output.md) or
[save a report in CRYPT](docs/how-to/sample-output.md#4-save-a-cbom-in-crypt).

## 2. What QuReddy scans

| Command | What you can inspect |
| --- | --- |
| `scan tls` | TLS handshakes, cipher suites, key exchange, certificates and [14 STARTTLS modes](docs/reference/starttls-profiles.md) |
| `scan ssh` | The SSH server's advertised key exchange, host key and encryption algorithms |
| `scan ike` | IKE responder details and transforms from `ike-scan`, included in the Docker image |
| `scan cert` | PEM or DER certificates, individually or in a directory, without a network connection |
| `scan wallet` | Public Bitcoin, Litecoin and Ethereum account records for published keys and signatures |
| `scan dir` | Cryptographic artifacts in a source tree or build directory |
| `scan image` | Cryptographic artifacts in container image layers |

TLS reports distinguish direct connections from STARTTLS upgrades and show
the negotiated, best offered and lowest observed NIST categories when known.
The certificate scanner reads every certificate in a PEM bundle. IKE reports
associate algorithms with the protocol version in which they appeared.

The 0.10.3 container listed **176 distinct candidate cipher suites** across
OpenSSL 3.5.8 and its isolated legacy OpenSSL 1.0.2u helper. Actual coverage
depends on the build, protocol and scan limits. The report shows which
suites the endpoint accepted.

Inspect only systems and data you have permission to assess. Wallet lookups
send public identifiers to an indexer. Keep wallet secrets out of the CLI.
Review reports for internal hostnames, paths and certificates before sharing.

## 3. Try an offline scan

The `capabilities` command lists the OpenSSL version and post-quantum
support inside the image.

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 capabilities
```

[Build this checkout locally](docs/how-to/docker.md#8-build-locally) to try
the [self-signed RSA](tests/fixtures/certs/self_signed.pem) and
[ML-DSA-87](tests/fixtures/certs/ml_dsa_87.pem) test certificates.
The published 0.10.3 image uses its built-in ISRG Root X1 for the example above.

### Post-quantum certificates in QuReddy and DefectDojo

QuReddy 0.10.3 read two public certificates for `pqc.breachsafe.io` from disk.
One uses **ML-KEM-1024** for key encapsulation. The other uses **ML-DSA-87**
for digital signatures. Both parameter sets have NIST security category 5.
The BreachSAFE PQC Root CA signed both certificates with ML-DSA-87.

![QuReddy Rich output showing ML-KEM-1024 and ML-DSA-87 public keys and both issuer signatures](docs/images/pqc-certificate.png)

DefectDojo grouped four Nuclei events into two informational findings.
Both certificates share the same leaf role and issuer signature algorithm.
The `public_key` rows above show where they differ.

![DefectDojo displaying the leaf role and ML-DSA-87 issuer signature from the two BreachSAFE certificates](docs/images/pqc-defectdojo.png)

[Compare the certificate inventory with a graded TLS connection](docs/how-to/sample-output.md#5-compare-certificate-and-tls-results).

See the [installation guide](docs/how-to/install.md) for
Python 3.15+ and the [Docker guide](docs/how-to/docker.md) for image options.

## 4. Choose an output format

TLS, SSH, IKE, certificate and wallet scans support these formats.

| Flag | What you get |
| --- | --- |
| `--format rich` | Terminal assessment, evidence and findings. This is the default. |
| `--format markdown` | A report for a review, issue or pull request |
| `--format json` | One complete [scan document](docs/reference/json-schema.md) |
| `--format jsonl` | One QuReddy record per finding, followed by a scan summary |
| `--format nuclei` | One Nuclei-compatible event per finding for DefectDojo |
| `--format cbom` | A CycloneDX 1.7 cryptographic inventory |

Directory and image scans produce a CBOM through CBOMkit Theia.

Use `--output-dir` to save JSON, native JSONL, Rich, Markdown, CBOM and a
manifest from one run. [Export Nuclei JSONL separately](docs/how-to/sample-output.md#3-create-files-for-import) for DefectDojo.
A [zero exit code](docs/reference/exit-codes.md) means the scan completed.
Check the findings and coverage before making a release decision.

## 5. Verify a signed release

Verify the [v0.10.3 Python release](https://github.com/BreachSAFE/qureddy/releases/tag/v0.10.3)
and [Docker Hub image](https://hub.docker.com/r/breachsafe/qureddy/tags)
from the repository root. Install `gh`, `jq` and `cosign` and sign in with `gh`.

```bash
bash scripts/verify_release_signed.sh v0.10.3 BreachSAFE/qureddy
bash scripts/verify_container_signature.sh \
  docker.io/breachsafe/qureddy@sha256:6b6709d9cde40c3d00d4a37c1b5c28615107930810ccac04ea365806c1709ba1
```

The release check requires both Python signature bundles and verifies the
wheel signature. The container check verifies the image signature by digest.
[Verify the source archive separately](docs/how-to/install.md#verify-a-signed-source-archive).

## 6. Documentation and support

- [Documentation index](docs/README.md) and [CLI options](docs/reference/cli.md)
- [QuScore calculation](docs/quscore.md) and [CBOM fields](docs/reference/cbom.md)
- [Use JSON in CI](docs/how-to/json-output-for-ci.md) and [read exit codes](docs/reference/exit-codes.md)
- [Report a bug](CONTRIBUTING.md) or [report a security issue privately](SECURITY.md)

## 7. License

QuReddy is source-available. The [QuReddy Use and Sharing License](LICENSE)
allows free personal use and internal use at work, including at for-profit
companies. You may share unchanged official copies with friends and coworkers
for free. Keep the branding, license and [notices](NOTICE) intact.

Modification, repackaging, rebranding and resale require separate permission.
The [published v0.10.3 release](https://github.com/BreachSAFE/qureddy/blob/v0.10.3/LICENSE)
retains its original PolyForm Noncommercial license.
