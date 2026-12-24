# BreachSAFE QuReddy

[![Latest release](https://img.shields.io/github/v/release/BreachSAFE/qureddy?display_name=tag&style=flat-square)](https://github.com/BreachSAFE/qureddy/releases/latest)
[![Python](https://img.shields.io/badge/python-3.15%2B-blue?style=flat-square&logo=python&logoColor=white)](https://www.python.org/downloads/)
[![OpenSSL 3.5.x](https://img.shields.io/badge/OpenSSL-3.5.x-721412?style=flat-square&logo=openssl)](https://openssl-library.org/)
[![Legacy OpenSSL 1.0.2u](https://img.shields.io/badge/Legacy%20OpenSSL-1.0.2u-934515?style=flat-square&logo=openssl)](https://openssl-library.org/source/old/1.0.2/)\
[![CycloneDX 1.7 CBOM](https://img.shields.io/badge/CycloneDX-1.7%20CBOM-2f6690?style=flat-square)](https://cyclonedx.org/capabilities/cbom/)
[![Nuclei JSONL for DefectDojo](https://img.shields.io/badge/DefectDojo-Nuclei%20JSONL-086873?style=flat-square)](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
[![Signed releases](https://img.shields.io/badge/Sigstore-verify%20release-146b45?style=flat-square)](#71-verify-a-signed-release)
[![Use and Sharing License](https://img.shields.io/badge/license-QuReddy%201.0-495561?style=flat-square)](LICENSE)

Sophisticated adversaries can [collect encrypted traffic today](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography)
and store it for years. Advances in quantum computing or new attacks on
encryption could eventually expose the financial records, identity documents
and trade secrets in those archives. **Upgrading a service tomorrow cannot
protect traffic an adversary records today.**

**Get a comprehensive view of an endpoint’s cryptographic exposure in minutes.**
QuReddy shows which key exchange protected the connection, which weaker
alternatives the service still accepts and what to upgrade first. Each
measured TLS or STARTTLS endpoint gets a **QuScore™ from 300 to 850**
and a **grade from A+ to F**. The same CLI inventories SSH, IKE, certificates,
public wallets, directories and container images.

**7 scan types** · **14 STARTTLS modes** · **179 candidate cipher suites across TLS 1.0–1.3**

## Contents

1. [**Harvest now, decrypt later**](#1-harvest-now-decrypt-later)
2. [**Docker quick start**](#2-docker-quick-start)<br>
   [2.1 ML-DSA-87 certificate](#21-ml-dsa-87-certificate) · [2.2 OpenSSL versions in Docker](#22-openssl-versions-in-docker)
3. [**Scan coverage and STARTTLS modes**](#3-scan-coverage-and-starttls-modes)<br>
   [3.1 TLS coverage](#31-tls-coverage) · [3.2 All 14 STARTTLS modes](#32-all-14-starttls-modes) · [3.3 Public Docker examples](#33-public-docker-examples)
4. [**QuScore and TLS assessments**](#4-quscore-and-tls-assessments)<br>
   [4.1 BreachSAFE CBOM Visualizer](#41-breachsafe-cbom-visualizer)
5. [**Output formats, DefectDojo and CBOMs**](#5-output-formats-defectdojo-and-cboms)<br>
   [5.1 BadSSL findings and CWE mappings](#51-badssl-findings-and-cwe-mappings) · [5.2 CBOM visualization](#52-cbom-visualization) · [5.3 Post-quantum certificates in DefectDojo](#53-post-quantum-certificates-in-defectdojo)
6. [**Audit evidence**](#6-audit-evidence)
7. [**Release verification and licensing**](#7-release-verification-and-licensing)<br>
   [7.1 Verify a signed release](#71-verify-a-signed-release) · [7.2 License](#72-license)
8. [**Documentation and support**](#8-documentation-and-support)

## 1. Harvest now, decrypt later

<p align="center">
  <a href="https://breachsafe.io/hndl">
    <picture>
      <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/harvest-now-decrypt-later.png">
      <img src="docs/images/harvest-now-decrypt-later.svg" width="840" alt="An optical tap copies encrypted traffic between two servers into an archive for possible future decryption by a quantum computer.">
    </picture>
  </a>
</p>

Start with services that carry data you need to keep confidential for years.
A service can negotiate post-quantum key exchange with one client and accept a classical fallback with another. The
[715 (B) assessment](#41-breachsafe-cbom-visualizer) shows both outcomes.

## 2. Docker quick start

Run this from any directory. The [Docker Hub image](https://hub.docker.com/r/breachsafe/qureddy)
includes OpenSSL and the sample certificate. The scan runs offline.

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich4
```

The report shows **ISRG Root X1**, a **4096-bit RSA** key and two informational
findings. A certificate file has no TLS handshake, so its QuScore field shows `—`.

### 2.1 ML-DSA-87 certificate

Build the current source to include the [public demo certificate](tests/fixtures/certs/ml_dsa_87.pem)
at `/certs/ml_dsa_87.pem`.

```bash
git clone --depth 1 https://github.com/BreachSAFE/qureddy.git
cd qureddy
docker build --tag qureddy:local .
docker run --rm --network none qureddy:local scan cert /certs/ml_dsa_87.pem --format rich4
```

The one-year certificate for `pqc.example.invalid` uses **ML-DSA-87** for
both the public key and the issuer signature. QuReddy reports **NIST category 5**.

On Apple Silicon with [QuReddy](docs/how-to/install.md) and Homebrew
`openssl@3.5` installed, run this from the repository root.

```bash
qureddy scan cert certs/ml_dsa_87.pem --openssl /opt/homebrew/opt/openssl@3.5/bin/openssl --format rich4
```

### 2.2 OpenSSL versions in Docker

The Linux AMD64 and ARM64 images include **OpenSSL 3.5.8** and an isolated
**OpenSSL 1.0.2u** helper for legacy TLS.

```bash
docker run --rm --network none --entrypoint /opt/openssl/bin/openssl docker.io/breachsafe/qureddy:0.10.3 version
docker run --rm --network none --entrypoint /opt/openssl-legacy/bin/openssl docker.io/breachsafe/qureddy:0.10.3 version
docker run --rm --network none docker.io/breachsafe/qureddy:0.10.3 capabilities
```

`capabilities` lists the primary runtime. During a TLS assessment, `--vvv`
shows the helper path and version under `legacy_openssl.resolved`.

## 3. Scan coverage and STARTTLS modes

| Command | What QuReddy records | Access required |
| --- | --- | --- |
| `scan tls` | Protocols, cipher suites, key exchange and certificate chain | Direct TLS or STARTTLS connection |
| `scan ssh` | Key exchange, host key and encryption algorithms | SSH service |
| `scan ike` | IKE versions and transforms reported by `ike-scan` | VPN gateway |
| `scan cert` | PEM or DER certificates, chains, public keys and signatures | Local file or directory |
| `scan wallet` | Public Bitcoin, Litecoin and Ethereum key and signature records | Online lookups send public identifiers to an indexer |
| `scan dir` | Cryptographic artifacts in source trees and build outputs | Read access to the directory |
| `scan image` | Cryptographic artifacts in container layers | Access to the image and container runtime |

Assess only authorized systems. Use public wallet identifiers only.
The [Docker guide](docs/how-to/docker.md) covers file mounts and runtime access.

### 3.1 TLS coverage

The 0.10.3 image lists **176 distinct cipher suite candidates for TLS 1.0–1.2**
and **three for TLS 1.3**. Each report identifies the suites the service
accepted and flags incomplete checks.

QuReddy checks three hybrid groups, three pure ML-KEM parameter sets and
classical X25519. The [JSON report](docs/reference/json-schema.md) records
the negotiated group and the highest and lowest NIST categories observed.

### 3.2 All 14 STARTTLS modes

| Service | Values for `--starttls` |
| --- | --- |
| Mail delivery and retrieval | `smtp`, `lmtp`, `imap`, `pop3` |
| Mail filtering and news | `sieve` (ManageSieve), `nntp` |
| Databases | `postgres` (PostgreSQL), `mysql` |
| Messaging | `xmpp` (client to server), `xmpp-server` (server to server), `irc` |
| File transfer, directories and remote terminals | `ftp`, `ldap`, `telnet` |

[STARTTLS compatibility by service and OpenSSL version](docs/reference/starttls-profiles.md#cli-mode-and-live-evidence-matrix)

### 3.3 Public Docker examples

These examples use outbound connections. The first reads the public certificate
from [Cloudflare’s post-quantum demo](https://pq.cloudflareresearch.com/).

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

In the saved run, OpenSSL negotiated `X25519MLKEM768` over TLS 1.3.
QuReddy read a 256-bit EC key and an ECDSA signature from the certificate.

The second example upgrades an IMAP connection on the
[Rebex test server](https://test.rebex.net/) to TLS.

```bash
docker run --rm --entrypoint openssl docker.io/breachsafe/qureddy:0.10.3 s_client \
  -brief -starttls imap -connect test.rebex.net:143 \
  -verify_return_error -verify_hostname test.rebex.net \
  -CAfile /etc/ssl/certs/ca-certificates.crt
```

## 4. QuScore and TLS assessments

QuScore combines key exchange, protocol versions, cipher suites, certificate
signatures and legacy support. A grade requires a TLS version and an accepted
cipher suite.

| Grade | A+ | A | B | C | D | F |
| --- | --- | --- | --- | --- | --- | --- |
| QuScore | 800–850 | 750–799 | 700–749 | 600–699 | 450–599 | 300–449 |

BreachSAFE defines the [scoring rules](docs/quscore.md). NIST categories
describe individual algorithm parameter sets. For example,
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) is category 3 and
[ML-DSA-87](https://csrc.nist.gov/pubs/fips/204/final) is category 5.

### 4.1 BreachSAFE CBOM Visualizer

Each diagram shows a CycloneDX cryptography bill of materials (CBOM)
from QuReddy in our proprietary **BreachSAFE CBOM Visualizer**. Select a
diagram to enlarge it.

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

*The local PQC lab used QuReddy 0.10.2. The other assessments used 0.10.3.*

**Classical fallback.** The primary connection to `example.com` negotiated
`X25519MLKEM768`. Separate connections also succeeded with classical
`X25519`, TLS 1.0 and TLS 1.1. The assessment took **2.2 seconds**.

**Certificate signatures.** PostgreSQL on port 5432 and `example.com`
negotiated the same hybrid group. The database used ML-DSA-87 for its
certificate signature and the website used ECDSA.

## 5. Output formats, DefectDojo and CBOMs

| Flag | Use |
| --- | --- |
| `--format rich` or `--format rich4` | Terminal review. Rich is the default |
| `--format markdown` | Reviews, tickets and pull requests |
| `--format json` | Complete [scan document](docs/reference/json-schema.md) |
| `--format jsonl` | One record per finding and a final scan summary |
| `--format nuclei` | DefectDojo’s Nuclei importer |
| `--format cbom` | [CycloneDX 1.7 cryptographic inventory](docs/reference/cbom.md) |

TLS, SSH, IKE, certificate and wallet scans support all six formats.
Directory and image scans produce CycloneDX CBOMs through CBOMkit Theia.
[Create the import files with Docker](docs/how-to/sample-output.md#3-create-files-for-import).

### 5.1 BadSSL findings and CWE mappings

QuReddy 0.10.3 recorded **453 (D)** and **14 findings** for `badssl.com:443`.

![BadSSL Rich terminal report with QuScore 453 D and 14 findings](docs/images/badssl-rich.png)

Export with `--format nuclei`. In DefectDojo, select **Import Scan**,
choose [**Nuclei Scan**](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/)
and upload the JSONL file. Set the minimum severity to **Info** to include
informational findings.

DefectDojo grouped 14 events into **11 findings**. Seven retained a
Common Weakness Enumeration (CWE) identifier.

| CWE | Saved observation | Findings |
| --- | --- | ---: |
| [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | The endpoint accepted a cipher suite using 3DES | 3 |
| [CWE-757](https://cwe.mitre.org/data/definitions/757.html) | The endpoint offered TLS 1.0 or 1.1 | 4 |

![BadSSL findings and CWE identifiers after import into DefectDojo](docs/images/badssl-defectdojo.png)

### 5.2 CBOM visualization

We imported the BadSSL CBOM into a database to trace how certificates,
TLS versions and cipher suites connect to the two CWE categories.

![BadSSL graph connecting certificates, protocols, cipher suites and two CWE categories](docs/images/crypt-explore.png)

*Visualized with BreachSAFE CRYPT, a proprietary platform in development.*

### 5.3 Post-quantum certificates in DefectDojo

QuReddy read two public certificates for `pqc.breachsafe.io` from disk.
One used **ML-KEM-1024** for key encapsulation and the other **ML-DSA-87**
for signatures. The BreachSAFE PQC Root CA signed both with ML-DSA-87.

![QuReddy Rich output showing ML-KEM-1024 and ML-DSA-87 public keys and both issuer signatures](docs/images/pqc-certificate.png)

DefectDojo grouped four Nuclei events into two informational findings.
Both certificates shared the same leaf role and issuer signature algorithm.

![DefectDojo displaying the leaf role and ML-DSA-87 issuer signature from the two BreachSAFE certificates](docs/images/pqc-defectdojo.png)

[Compare certificate and TLS reports](docs/how-to/sample-output.md#5-compare-certificate-and-tls-results).

## 6. Audit evidence

Use a fresh output directory for each assessment. This offline example
saves the reports under `reports/cert`.

```bash
mkdir -p reports
docker run --rm --network none -v ./reports:/reports docker.io/breachsafe/qureddy:0.10.3 \
  scan cert /etc/ssl/certs/ISRG_Root_X1.pem --output-dir /reports/cert
```

| File | Evidence |
| --- | --- |
| `scan.json` | Scan ID, scanner version, target, UTC timestamps, findings and coverage |
| `scan.cdx.json` and `cbom.md` | CycloneDX inventory and readable summary |
| `scan.rich.txt` and `scan.md` | Terminal and Markdown reports |
| `scan.jsonl` | Individual findings and scan summary |
| `certificate.pem` | Public certificate, when available |
| `manifest.json` | File names and SHA-256 hashes |

Keep a protected copy of `manifest.json`. To verify the files listed in
the local manifest, run this from the directory containing `reports`.
The command requires `jq` and `shasum`.

```bash
(
  cd reports/cert || exit 1
  jq -r '.artifacts[] | "\(.sha256)  \(.name)"' manifest.json | shasum -a 256 -c -
)
```

A [zero exit code](docs/reference/exit-codes.md) means the scan completed.
Check for critical findings, skipped checks and timeouts.
Record exceptions with the scan ID, control, owner and next review date.
Before sharing a report, review hostnames, file paths and certificate details.

## 7. Release verification and licensing

### 7.1 Verify a signed release

From the repository root, use `gh`, `jq` and `cosign` to verify the
[v0.10.3 Python release](https://github.com/BreachSAFE/qureddy/releases/tag/v0.10.3)
and [Docker image](https://hub.docker.com/r/breachsafe/qureddy/tags).
Sign in with `gh` first.

```bash
bash scripts/verify_release_signed.sh v0.10.3 BreachSAFE/qureddy
bash scripts/verify_container_signature.sh \
  docker.io/breachsafe/qureddy@sha256:6b6709d9cde40c3d00d4a37c1b5c28615107930810ccac04ea365806c1709ba1
```

The release script checks for both Python signature bundles and verifies
the wheel signature. The container script verifies the image by digest.
[Verify the source archive separately](docs/how-to/install.md#verify-a-signed-source-archive).

### 7.2 License

| Build | License |
| --- | --- |
| Current source | [QuReddy Use and Sharing License 1.0](LICENSE) |
| Published v0.10.3 release and Docker image | [PolyForm Noncommercial 1.0.0](https://github.com/BreachSAFE/qureddy/blob/v0.10.3/LICENSE) |

Under the current source license, you can run unmodified QuReddy for free
at home or internally at work. You can give friends and coworkers unchanged
official copies at no charge. Keep the branding, license and [notices](NOTICE)
intact. Modification, repackaging, rebranding and resale require separate permission.

The Docker image includes [CBOMkit Theia](LICENSES/Apache-2.0.txt) and
[`ike-scan`](third_party/ike-scan/copyright).
[Third-party notices](NOTICE) list license terms and exceptions.
[Debian publishes the corresponding `ike-scan` source](https://packages.debian.org/trixie/ike-scan).

## 8. Documentation and support

- [Documentation](docs/README.md) · [Installation](docs/how-to/install.md) · [CLI options](docs/reference/cli.md)
- [QuScore calculation](docs/quscore.md) · [CBOM fields](docs/reference/cbom.md) · [Sample reports](docs/how-to/sample-output.md)
- [JSON in CI](docs/how-to/json-output-for-ci.md) · [Exit codes](docs/reference/exit-codes.md)
- [Report a bug](CONTRIBUTING.md) · [Report a security issue privately](SECURITY.md)

<p align="center">
  <a href="https://www.python.org/"><img src="https://cdn.simpleicons.org/python/3776AB" alt="Python" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://openssl-library.org/"><img src="https://cdn.simpleicons.org/openssl/00D4FF" alt="OpenSSL" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://www.docker.com/"><img src="https://cdn.simpleicons.org/docker/2496ED" alt="Docker" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://test.pypi.org/project/breachsafe-qureddy/"><img src="https://cdn.simpleicons.org/pypi/3775A9" alt="TestPyPI" width="48" height="48"></a>
</p>
