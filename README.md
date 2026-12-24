# BreachSAFE QuReddy

**Get a comprehensive view of an endpoint’s cryptographic exposure in minutes.**

QuReddy shows what protects your traffic today, which weaker alternatives
an endpoint still accepts and where sensitive data remains exposed to
**harvest now, decrypt later** attacks.

**7 scan types** · [**14 STARTTLS modes**](#all-14-starttls-modes) · [**179 modern and legacy TLS cipher suite candidates**](#3-check-scan-coverage-and-data-access)

<p align="center">
  <a href="https://breachsafe.io/hndl">
    <picture>
      <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/harvest-now-decrypt-later.png">
      <img src="docs/images/harvest-now-decrypt-later.svg" width="840" alt="An optical tap copies encrypted traffic between two servers into an archive for possible future decryption by a quantum computer.">
    </picture>
  </a>
</p>

**A future upgrade cannot protect traffic an adversary has already captured.**
The [U.S.-China Economic and Security Review Commission](https://www.uscc.gov/research/threats-americas-encrypted-data-china-ai-and-quantum-computing)
cites evidence that China is pursuing a strategy of collecting encrypted
data for future decryption. [Prioritize services](https://www.bis.org/speeches/20261215-bank-resilience-age-ai-and-emerging-risks-cryptography.pdf#page=6)
that carry financial records, identity documents and other information
that must stay confidential for years.

- **Assess live services.** Compare the key exchange negotiated over TLS
  or STARTTLS with the classical, hybrid and post-quantum alternatives the
  service accepts. Review SSH host keys and IKE proposals.
- **Inventory cryptography in software and files.** Examine certificate chains,
  public wallet keys and signatures, source directories and container images.
- **Get a [QuScore™](docs/quscore.md) from 300 to 850 and a grade from A+ to F**
  for each measured TLS or STARTTLS endpoint. Trace the grade to protocols,
  cipher suites, key exchange, certificate signatures and legacy support.
  See [NIST security categories](docs/quscore.md#2-nist-categories-and-quscore)
  for individual post-quantum algorithms.
- **Keep the evidence.** Review a Rich terminal report, export Markdown,
  JSON or JSONL, build a CycloneDX 1.7 CBOM or import Nuclei JSONL into DefectDojo.

[Start with Docker](#1-start-with-docker) · [Compare four QuScores](#2-compare-four-tls-results) · [Save audit evidence](#5-save-and-verify-audit-evidence)

[![Latest release](https://img.shields.io/github/v/release/BreachSAFE/qureddy?display_name=tag&style=flat-square)](https://github.com/BreachSAFE/qureddy/releases/latest)
[![Python](https://img.shields.io/badge/python-3.15%2B-blue?style=flat-square&logo=python&logoColor=white)](https://www.python.org/downloads/)
[![OpenSSL 3.5.x](https://img.shields.io/badge/OpenSSL-3.5.x-721412?style=flat-square&logo=openssl)](https://openssl-library.org/)
[![Legacy OpenSSL 1.0.2u](https://img.shields.io/badge/Legacy%20OpenSSL-1.0.2u-934515?style=flat-square&logo=openssl)](https://openssl-library.org/source/old/1.0.2/)
[![CycloneDX 1.7 CBOM](https://img.shields.io/badge/CycloneDX-1.7%20CBOM-2f6690?style=flat-square)](https://cyclonedx.org/capabilities/cbom/)
[![Nuclei JSONL for DefectDojo](https://img.shields.io/badge/DefectDojo-Nuclei%20JSONL-086873?style=flat-square)](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
[![Signed releases](https://img.shields.io/badge/Sigstore-verify%20release-146b45?style=flat-square)](#verify-a-signed-release)
[![Use and Sharing License](https://img.shields.io/badge/license-QuReddy%201.0-495561?style=flat-square)](LICENSE)

## Contents

1. [Start with Docker](#1-start-with-docker) · [Try an ML-DSA-87 certificate](#try-an-ml-dsa-87-certificate)
2. [Compare four TLS results](#2-compare-four-tls-results) · [Understand QuScore](#how-to-read-quscore)
3. [Check scan coverage and data access](#3-check-scan-coverage-and-data-access) · [STARTTLS](#all-14-starttls-modes) · [Public examples](#public-examples-with-docker)
4. [Review BadSSL findings and CWE mappings](#4-review-badssl-findings-and-cwe-mappings) · [DefectDojo](#defectdojo-and-cwe-mappings) · [CBOM graph](#visualize-cbom-evidence)
5. [Save and verify audit evidence](#5-save-and-verify-audit-evidence) · [Output formats](#choose-an-output-format)
6. [Verify the release and check license terms](#6-verify-the-release-and-check-license-terms)
7. [Documentation and support](#7-documentation-and-support)

## 1. Start with Docker

[Docker Hub](https://hub.docker.com/r/breachsafe/qureddy) provides Linux
AMD64 and ARM64 images with both OpenSSL versions included.

> **Using QuReddy at work?** The [current source license](LICENSE) permits
> internal business use of unmodified builds. The published
> [0.10.3 image](https://github.com/BreachSAFE/qureddy/blob/v0.10.3/LICENSE)
> carries the PolyForm Noncommercial license. The [local build](#try-an-ml-dsa-87-certificate)
> below uses the current source.

Run this from any directory. Docker pulls the image on first use. The
container reads its own public root certificate with networking disabled.

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich4
```

Expect **ISRG Root X1**, a **4096-bit RSA** public key and two informational
findings. A certificate file contains no negotiated protocol or cipher suite,
so the report shows `QuScore —`.

### Try an ML-DSA-87 certificate

Build from the [current source](https://github.com/BreachSAFE/qureddy).
The local image includes the [public demo certificate](tests/fixtures/certs/ml_dsa_87.pem)
at `/certs/ml_dsa_87.pem`.

```bash
git clone --depth 1 https://github.com/BreachSAFE/qureddy.git
cd qureddy
docker build --tag qureddy:local .
docker run --rm --network none qureddy:local scan cert /certs/ml_dsa_87.pem --format rich4
```

Look for `pqc.example.invalid`, **ML-DSA-87** in both `public_key` and
`signature`, and **NIST category 5**. The demo certificate has a one-year validity period.

**Native CLI on Apple Silicon.** With QuReddy and Homebrew `openssl@3.5`
installed, run this from the repository root.

```bash
qureddy scan cert certs/ml_dsa_87.pem --openssl /opt/homebrew/opt/openssl@3.5/bin/openssl --format rich4
```

For Python 3.15+, see the TestPyPI instructions for
[pip](docs/how-to/install.md#6-install-in-a-virtual-environment) or
[pipx](docs/how-to/install.md#2-install-with-pipx).

### Check both OpenSSL versions in Docker

```bash
docker run --rm --network none --entrypoint /opt/openssl/bin/openssl docker.io/breachsafe/qureddy:0.10.3 version
docker run --rm --network none --entrypoint /opt/openssl-legacy/bin/openssl docker.io/breachsafe/qureddy:0.10.3 version
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 capabilities
```

The primary runtime is **OpenSSL 3.5.8**. QuReddy uses an isolated
**OpenSSL 1.0.2u** helper for legacy TLS coverage. `capabilities` describes
the primary runtime. During a TLS assessment, `--vvv` logs the helper path
and version under `legacy_openssl.resolved`.

## 2. Compare four TLS results

### BreachSAFE CBOM Visualizer

These four snapshots show QuReddy’s CycloneDX exports in our proprietary
**BreachSAFE CBOM Visualizer**. Select any image for the full result.

<table>
  <tbody>
    <tr>
      <th width="50%" align="center">Local PQC lab · 850 (A+)</th>
      <th width="50%" align="center">PostgreSQL STARTTLS · 799 (A)</th>
    </tr>
    <tr>
      <td><a href="docs/images/lab-quscore.png"><img src="docs/images/lab-quscore.png" alt="Local lab, 850 A+, ML-KEM-1024 and ML-DSA-87"></a></td>
      <td><a href="docs/images/postgres-quscore.png"><img src="docs/images/postgres-quscore.png" alt="PostgreSQL, 799 A, X25519MLKEM768 and ML-DSA-87"></a></td>
    </tr>
    <tr>
      <th align="center">example.com · 715 (B)</th>
      <th align="center">badssl.com · 453 (D)</th>
    </tr>
    <tr>
      <td><a href="docs/images/example-quscore.png"><img src="docs/images/example-quscore.png" alt="example.com, 715 B, X25519MLKEM768 and ECDSA"></a></td>
      <td><a href="docs/images/badssl-quscore.png"><img src="docs/images/badssl-quscore.png" alt="BadSSL, 453 D, RSA-2048 and seven CWE citations"></a></td>
    </tr>
  </tbody>
</table>

*Saved assessments from QuReddy 0.10.2 (local PQC lab) and 0.10.3 (other endpoints).*

**A hybrid handshake can coexist with classical fallback.** In the
[715 (B) assessment](docs/images/example-quscore.png), `example.com` negotiated
`X25519MLKEM768` on the primary connection. The same endpoint also accepted
classical `X25519`, TLS 1.0 and TLS 1.1. QuReddy recorded these results in
**2.2 seconds**.

The PostgreSQL service negotiated the same hybrid group. Its certificate
used ML-DSA-87, while the website’s certificate used ECDSA. QuReddy records
key exchange and authentication separately so teams can track both migrations.

### How to read QuScore

[QuScore](docs/quscore.md) grades a TLS endpoint using the observed key
exchange, protocol versions, cipher suites, certificate signature and
legacy support. A score requires a TLS version and an accepted cipher suite.

| Grade | A+ | A | B | C | D | F |
| --- | --- | --- | --- | --- | --- | --- |
| QuScore | 800–850 | 750–799 | 700–749 | 600–699 | 450–599 | 300–449 |

**BreachSAFE defines the endpoint grade.** QuReddy uses NIST security
categories for individual post-quantum parameter sets. For example,
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) provides the
category 3 component of the hybrid exchange above.
[ML-DSA-87](https://csrc.nist.gov/pubs/fips/204/final) is a category 5
signature scheme.

For [harvest now, decrypt later risk](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography),
start with the key exchange the connection actually used. Prioritize services
that carry data you need to keep confidential for years. Check the certificate
signature separately when reviewing how the service authenticates itself.
[See the scoring rules and worked examples](docs/quscore.md#7-example-scores).

## 3. Check scan coverage and data access

QuReddy’s 0.10.3 Docker image covers **179 candidate TLS cipher suites**.
Its two OpenSSL runtimes list 176 distinct candidates for TLS 1.0 through
1.2. QuReddy checks three additional TLS 1.3 suites. The TLS report shows
which suites the endpoint accepted and where coverage was incomplete.

QuReddy checks three hybrid groups and three pure ML-KEM parameter sets
alongside classical X25519. The [JSON report](docs/reference/json-schema.md)
distinguishes the group negotiated on the primary connection from the
strongest and weakest alternatives observed. It reports present-day protocol
issues and harvest now, decrypt later exposure separately.

| Command | Evidence | Access |
| --- | --- | --- |
| `scan tls` | Protocols, ciphers, key exchange and certificate chain | Direct TLS or STARTTLS connection |
| `scan ssh` | Advertised key exchange, host key and encryption algorithms | SSH service |
| `scan ike` | IKE versions and transforms reported by `ike-scan` | VPN gateway |
| `scan cert` | PEM or DER certificates, chains, keys and signatures | Local file or directory. Works offline |
| `scan wallet` | Public Bitcoin, Litecoin and Ethereum key and signature records | Public identifiers sent to an indexer for online lookups |
| `scan dir` | Cryptographic artifacts in source trees and build outputs | Read access to the selected directory |
| `scan image` | Cryptographic artifacts in container layers | Access to the image and its runtime or registry |

Assess only authorized systems. Keep wallet secrets out of the CLI.
Review reports for hostnames, file paths and certificate details before
sharing them. The [Docker guide](docs/how-to/docker.md) covers mounts and
runtime permissions.

### All 14 STARTTLS modes

| Service | Values for `--starttls` |
| --- | --- |
| Mail delivery and retrieval | `smtp`, `lmtp`, `imap`, `pop3` |
| Mail filtering and news | `sieve` (ManageSieve), `nntp` |
| Databases | `postgres` (PostgreSQL), `mysql` |
| Messaging | `xmpp` (client to server), `xmpp-server` (server to server), `irc` |
| File transfer, directories and remote terminals | `ftp`, `ldap`, `telnet` |

[STARTTLS compatibility by service and OpenSSL version](docs/reference/starttls-profiles.md#cli-mode-and-live-evidence-matrix)

The PostgreSQL result above used `--starttls postgres` on port 5432.

### Public examples with Docker

These examples make outbound connections. The [offline certificate scan](#1-start-with-docker)
runs without a network connection once the image is available.

**Direct TLS on port 443.** Read the public certificate from
[Cloudflare's post-quantum demo](https://pq.cloudflareresearch.com/).
In the saved example, OpenSSL negotiated `X25519MLKEM768` over TLS 1.3.
QuReddy found a 256-bit EC key and an ECDSA signature. The certificate
report shows `QuScore —` because `scan cert` reads a file.

```bash
docker run --rm --entrypoint sh docker.io/breachsafe/qureddy:0.10.3 -ec '
  openssl s_client -connect pq.cloudflareresearch.com:443 -showcerts \
    -verify_return_error -verify_hostname pq.cloudflareresearch.com \
    -CAfile /etc/ssl/certs/ca-certificates.crt </dev/null >/tmp/session.txt
  grep -E "^New,|^Negotiated TLS1.3 group:" /tmp/session.txt || true
  openssl x509 -in /tmp/session.txt -out /tmp/leaf.pem
  qureddy scan cert /tmp/leaf.pem --format rich4
'
```

**IMAP on port 143.** Use the image's OpenSSL client to upgrade an IMAP
connection on the [Rebex test server](https://test.rebex.net/) to TLS.

```bash
docker run --rm --entrypoint openssl docker.io/breachsafe/qureddy:0.10.3 s_client \
  -brief -starttls imap -connect test.rebex.net:143 \
  -verify_return_error -verify_hostname test.rebex.net \
  -CAfile /etc/ssl/certs/ca-certificates.crt
```

## 4. Review BadSSL findings and CWE mappings

QuReddy 0.10.3 recorded **453 (D)** and **14 findings** for `badssl.com:443`.

![BadSSL Rich terminal report with QuScore 453 D and 14 findings](docs/images/badssl-rich.png)

### DefectDojo and CWE mappings

Export with `--format nuclei`. In DefectDojo, choose **Import Scan**, select
[**Nuclei Scan**](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
and upload the JSONL file. Select **Info** to include informational results.

DefectDojo grouped 14 events into **11 findings**. Seven retained their
Common Weakness Enumeration (CWE) identifiers.

| CWE | Saved observation | Findings |
| --- | --- | ---: |
| [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | The endpoint accepted a cipher suite using 3DES | 3 |
| [CWE-757](https://cwe.mitre.org/data/definitions/757.html) | The endpoint offered TLS 1.0 or 1.1 | 4 |

![BadSSL findings and CWE identifiers after import into DefectDojo](docs/images/badssl-defectdojo.png)

### Visualize CBOM evidence

We imported the CycloneDX CBOM for `badssl.com` into a database and mapped
the connections between its certificate chain, TLS versions, cipher suites
and CWE findings.

![BadSSL graph connecting certificates, protocols, cipher suites and two CWE categories](docs/images/crypt-explore.png)

*Visualized with BreachSAFE CRYPT, a proprietary platform in development.*

### Post-quantum certificates in QuReddy and DefectDojo

QuReddy 0.10.3 read two public certificates for `pqc.breachsafe.io` from disk.
One uses **ML-KEM-1024** for key encapsulation. The other uses **ML-DSA-87**
for digital signatures. Both parameter sets have NIST security category 5.
The BreachSAFE PQC Root CA signed both certificates with ML-DSA-87.

![QuReddy Rich output showing ML-KEM-1024 and ML-DSA-87 public keys and both issuer signatures](docs/images/pqc-certificate.png)

DefectDojo grouped four Nuclei events into two informational findings.
Both certificates share the same leaf role and issuer signature algorithm.

![DefectDojo displaying the leaf role and ML-DSA-87 issuer signature from the two BreachSAFE certificates](docs/images/pqc-defectdojo.png)

[Compare the certificate inventory with a graded TLS connection](docs/how-to/sample-output.md#5-compare-certificate-and-tls-results).

## 5. Save and verify audit evidence

Use a fresh, writable directory for each assessment. This offline example
writes a report bundle under `reports/cert`.

```bash
mkdir -p reports
docker run --rm --network none -v ./reports:/reports docker.io/breachsafe/qureddy:0.10.3 scan cert /etc/ssl/certs/ISRG_Root_X1.pem --output-dir /reports/cert
```

| Review question | Evidence to retain |
| --- | --- |
| What ran, against which asset and when? | `scan.json` includes `scan.scan_id`, `scan.scanner_version`, `target.locator` and UTC timestamps |
| What did the scanner observe? | Keep `evidence`, `findings`, `summary` and any `coverage` entries. Record skipped checks and timeouts as gaps |
| What did the inventory contain? | `scan.cdx.json` holds the CycloneDX CBOM. `cbom.md` provides a readable summary |
| Have the files changed? | Keep the original `manifest.json` in a protected location and compare its SHA-256 hashes with the files under review |

To check an offline bundle you generated, run this from the directory
containing `reports` with `jq` and `shasum` installed.

```bash
(
  cd reports/cert || exit 1
  jq -r '.artifacts[] | "\(.sha256)  \(.name)"' manifest.json | shasum -a 256 -c -
)
```

For each exception, record the control, service owner, decision, review
date and follow-up alongside the scan ID. A [zero exit code](docs/reference/exit-codes.md)
means the scan completed. The report can still contain critical findings.

### Choose an output format

| Flag | Use |
| --- | --- |
| `--format rich` or `--format rich4` | Terminal review. Rich is the default |
| `--format markdown` | Reviews, tickets and pull requests |
| `--format json` | Complete [scan document](docs/reference/json-schema.md) |
| `--format jsonl` | One record per finding and a final scan summary |
| `--format nuclei` | DefectDojo’s Nuclei importer |
| `--format cbom` | [CycloneDX 1.7 cryptographic inventory](docs/reference/cbom.md) |

TLS, SSH, IKE, certificate and wallet scans support these formats. Directory
and image scans produce a CBOM through CBOMkit Theia.

`--output-dir` also saves `scan.rich.txt`, `scan.md`, `scan.jsonl` and a
public `certificate.pem` when available. Generate Nuclei JSONL separately
for DefectDojo. [Create both import files with Docker](docs/how-to/sample-output.md#3-create-files-for-import).

## 6. Verify the release and check license terms

### Verify a signed release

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

### License

QuReddy is source-available. The [QuReddy Use and Sharing License](LICENSE)
allows free personal use and internal use at work, including at for-profit
companies. You may share unchanged official copies with friends and coworkers
for free. Keep the branding, license and [notices](NOTICE) intact.

Modification, repackaging, rebranding and resale require separate permission.
The [published v0.10.3 release](https://github.com/BreachSAFE/qureddy/blob/v0.10.3/LICENSE)
retains its original PolyForm Noncommercial license.

The Docker image also includes [CBOMkit Theia](LICENSES/Apache-2.0.txt)
and [`ike-scan`](third_party/ike-scan/copyright). See the [third-party
notices](NOTICE) for license texts, exceptions and source links.
[Debian publishes the corresponding `ike-scan` source](https://packages.debian.org/trixie/ike-scan).

## 7. Documentation and support

- [Documentation index](docs/README.md) and [CLI options](docs/reference/cli.md)
- [QuScore calculation](docs/quscore.md) and [CBOM fields](docs/reference/cbom.md)
- [Use JSON in CI](docs/how-to/json-output-for-ci.md) and [read exit codes](docs/reference/exit-codes.md)
- [Report a bug](CONTRIBUTING.md) or [report a security issue privately](SECURITY.md)

<p align="center">
  <a href="https://www.python.org/"><img src="https://cdn.simpleicons.org/python/3776AB" alt="Python" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://openssl-library.org/"><img src="https://cdn.simpleicons.org/openssl/00D4FF" alt="OpenSSL" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://www.docker.com/"><img src="https://cdn.simpleicons.org/docker/2496ED" alt="Docker" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://test.pypi.org/project/breachsafe-qureddy/"><img src="https://cdn.simpleicons.org/pypi/3775A9" alt="TestPyPI" width="48" height="48"></a>
</p>

[Click](https://click.palletsprojects.com/) and
[Rich](https://github.com/Textualize/rich) power the CLI.
[CycloneDX](https://cyclonedx.org/capabilities/cbom/) defines the CBOM format.
[uv](https://docs.astral.sh/uv/) manages the development environment.
