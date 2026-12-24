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
and store it for years. A sufficiently powerful quantum computer is expected
to make RSA and conventional elliptic-curve cryptography obsolete for
[key establishment and digital signatures](https://csrc.nist.gov/pubs/ir/8547/final).
**Upgrading a service tomorrow cannot protect traffic an adversary records today.**

[Advances in AI are accelerating research into attacks on encryption](https://www.cyber.gc.ca/en/guidance/advances-artificial-intelligence-reinforce-need-prepare-future-cryptographic-threats).
NIST is reassessing how long today’s public-key algorithms will remain secure
and [urges organizations to accelerate the transition](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
to post-quantum cryptography (PQC), starting with critical systems.

**Assess your cryptographic security posture and post-quantum readiness in minutes.**

QuReddy provides a comprehensive assessment of cryptographic algorithms,
protocols, cipher suites, certificates and key exchanges across your
infrastructure, identifying exposure to conventional and emerging quantum threats.

**Supported Protocols, Assets and Scan Types**

- **TLS** — Check **179 candidate cipher suites** across TLS 1.0–1.3 in Docker.
  Compare the negotiated key exchange with the alternatives the server accepts.
- **STARTTLS** — Assess TLS upgrades in [**14 modes**](#32-all-14-starttls-modes),
  including SMTP, IMAP, PostgreSQL, MySQL and LDAP.
- **SSH** — Review host keys, key exchange and encryption algorithms.
- **IKE** — Identify the IKE versions and cryptographic transforms a VPN gateway supports.
- **Certificates** — Inspect PEM and DER files for certificate chains, public keys,
  issuer signatures and expiry dates.
- **Public wallets** — Review public keys and signatures on Bitcoin, Litecoin and Ethereum.
- **Directories** — Inventory certificates, keys and OpenSSL configurations in
  source repositories and build outputs.
- **Container images** — Find cryptographic files packaged in image layers.

**QuScore™** grades each measured TLS or STARTTLS endpoint from **300 to 850
(F to A+)**. See [how four endpoints scored](#41-breachsafe-cbom-visualizer)
and which algorithms they negotiated.

Read the results in **Rich** or **Markdown**, automate reporting with **JSON**
or **JSONL**, export a **CycloneDX CBOM** or send findings to **DefectDojo**
as **Nuclei JSONL**.

## Contents

1. [**Harvest now, decrypt later**](#1-harvest-now-decrypt-later)<br>
   [1.1 Plan the migration](#11-plan-the-migration)
2. [**Docker quick start**](#2-docker-quick-start)<br>
   [2.1 SSH, STARTTLS and public wallets](#21-ssh-starttls-and-public-wallets) · [2.2 OpenSSL versions in Docker](#22-openssl-versions-in-docker)
3. [**Scan coverage and STARTTLS modes**](#3-scan-coverage-and-starttls-modes)<br>
   [3.1 TLS coverage](#31-tls-coverage) · [3.2 All 14 STARTTLS modes](#32-all-14-starttls-modes) · [3.3 PostgreSQL before and after](#33-postgresql-before-and-after)
4. [**QuScore and TLS assessments**](#4-quscore-and-tls-assessments)<br>
   [4.1 BreachSAFE CBOM Visualizer](#41-breachsafe-cbom-visualizer)
5. [**Output formats, DefectDojo and CBOMs**](#5-output-formats-defectdojo-and-cboms)<br>
   [5.1 BadSSL findings and CWE mappings](#51-badssl-findings-and-cwe-mappings) · [5.2 CBOM visualization](#52-cbom-visualization)
6. [**Audit evidence**](#6-audit-evidence)<br>
   [6.1 Financial sector requirements](#61-financial-sector-requirements)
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

### 1.1 Plan the migration

Start with services that carry financial records, identity documents or
trade secrets. Prioritize data that must stay confidential for years and
systems that will take the longest to upgrade.

1. **Inventory the cryptography in use.**
   - Export a **CycloneDX cryptography bill of materials (CBOM)** for each service.
   - Record the owner, the data it carries and how long that data must remain confidential.
2. **Review key establishment.**
   - Check whether the connection negotiated [**ML-KEM**](https://csrc.nist.gov/pubs/fips/203/final) on its own or in a hybrid exchange.
   - Identify classical fallback, as in the [715 (B) assessment](#41-breachsafe-cbom-visualizer).
3. **Review authentication separately.**
   - A service can negotiate a hybrid key exchange and still use an **RSA certificate**.
   - Track the transition to [**ML-DSA**](https://csrc.nist.gov/pubs/fips/204/final) or [**SLH-DSA**](https://csrc.nist.gov/pubs/fips/205/final) for digital signatures.
4. **Verify the change.**
   - Check [client interoperability](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) and compare the new report with the original.
   - Record remaining fallback options and incomplete checks.

## 2. Docker quick start

**Get a QuScore with one Docker command.** Start a temporary TLS 1.3
service and assess it inside the same container. Docker supplies QuReddy
and OpenSSL. The service listens only on the container’s loopback interface.

```bash
docker run --pull=always --rm --network none --entrypoint sh docker.io/breachsafe/qureddy:latest -ec '
  openssl req -x509 -newkey ML-DSA-87 -noenc -subj /CN=localhost \
    -keyout /tmp/key.pem -out /tmp/cert.pem -days 1
  openssl s_server -quiet -www -accept 127.0.0.1:8443 -tls1_3 \
    -key /tmp/key.pem -cert /tmp/cert.pem > /tmp/server.log 2>&1 &
  sleep 1
  qureddy scan tls 127.0.0.1:8443 --format rich
'
```

The demo scored **705 (B)**. It negotiated **X25519MLKEM768** and also
accepted classical **X25519**. The local CLI produced this Rich report.

![Local QuReddy TLS assessment with QuScore 705 B, NIST negotiated category 3 and floor 0](docs/images/local-tls-rich.png)

### 2.1 SSH, STARTTLS and public wallets

Select an example. Each uses the tools in the Docker image and makes
one public request or connection.

<details>
<summary><strong>SSH</strong> · Read the saved GitHub SSH inventory</summary>

This [QuReddy CBOM](tests/conformance/fixtures/positive/p3-ssh-hybrid.cbom.json)
lists the algorithms GitHub offered in the recorded session. Look for
`ssh-ed25519` and `sntrup761x25519-sha512`.

```bash
docker run --rm -e SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
  --entrypoint python docker.io/breachsafe/qureddy:latest -c '
import json, urllib.request
url = "https://raw.githubusercontent.com/BreachSAFE/qureddy/main/tests/conformance/fixtures/positive/p3-ssh-hybrid.cbom.json"
report = json.load(urllib.request.urlopen(url, timeout=15))
print(report["metadata"]["component"]["name"])
print(*(item["name"] for item in report["components"]), sep="\n")
'
```

</details>

<details>
<summary><strong>STARTTLS</strong> · Upgrade an SMTP connection on port 587</summary>

OpenSSL negotiated **TLS 1.3** with **X25519MLKEM768** and verified
`smtp.gmail.com`. This example stops before sign-in.

```bash
docker run --rm --entrypoint openssl docker.io/breachsafe/qureddy:latest s_client \
  -brief -starttls smtp -connect smtp.gmail.com:587 \
  -verify_return_error -verify_hostname smtp.gmail.com \
  -CAfile /etc/ssl/certs/ca-certificates.crt
```

</details>

<details>
<summary><strong>Public wallet</strong> · Read the Bitcoin genesis address’s transaction count</summary>

This lookup sends the [public Bitcoin address](https://blockstream.info/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa)
to Blockstream’s indexer and prints its confirmed transaction count.

```bash
docker run --rm -e SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
  --entrypoint python docker.io/breachsafe/qureddy:latest -c '
import json, urllib.request
address = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
data = json.load(urllib.request.urlopen("https://blockstream.info/api/address/" + address, timeout=15))
print(data["address"], "confirmed transactions", data["chain_stats"]["tx_count"])
'
```

</details>

### 2.2 OpenSSL versions in Docker

The Linux AMD64 and ARM64 images include **OpenSSL 3.5.x** and an isolated
**OpenSSL 1.0.2u** helper for legacy TLS.

```bash
docker run --rm --network none --entrypoint /opt/openssl/bin/openssl docker.io/breachsafe/qureddy:latest version
docker run --rm --network none --entrypoint /opt/openssl-legacy/bin/openssl docker.io/breachsafe/qureddy:latest version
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
| `scan dir` | Certificates, keys and OpenSSL configurations in project files | Read access to the directory |
| `scan image` | Cryptographic files in container layers | Access to the image and container runtime |

Assess only authorized systems. Use public wallet identifiers only.
The [Docker guide](docs/how-to/docker.md) covers file mounts and runtime access.

### 3.1 TLS coverage

- **Cipher suites** — The Docker image lists 176 distinct candidates for
  TLS 1.0–1.2 and three for TLS 1.3.
- **Key exchange** — QuReddy checks three hybrid groups, three pure ML-KEM
  parameter sets and classical X25519.
- **Results** — The [JSON report](docs/reference/json-schema.md) identifies
  accepted suites, incomplete checks, the negotiated group and the highest
  and lowest NIST categories observed.

### 3.2 All 14 STARTTLS modes

| Service | Values for `--starttls` |
| --- | --- |
| Mail delivery and retrieval | `smtp`, `lmtp`, `imap`, `pop3` |
| Mail filtering and news | `sieve` (ManageSieve), `nntp` |
| Databases | `postgres` (PostgreSQL), `mysql` |
| Messaging | `xmpp` (client to server), `xmpp-server` (server to server), `irc` |
| File transfer, directories and remote terminals | `ftp`, `ldap`, `telnet` |

[See recorded results for all 14 modes](docs/reference/starttls-profiles.md#31-recorded-starttls-results).

### 3.3 PostgreSQL before and after

We changed [`ssl_groups`](https://www.postgresql.org/docs/current/runtime-config-connection.html#GUC-SSL-GROUPS)
on a local database. Adding **X25519MLKEM768** raised its QuScore by
**85 points**. Both connections used TLS 1.3, `TLS_AES_256_GCM_SHA384`
and the same ML-DSA-87 certificate.

| Before · X25519 · 590 (D) | After · X25519MLKEM768 · 675 (C) |
| --- | --- |
| [![Local PostgreSQL assessment before enabling hybrid key exchange](docs/images/postgres-before.png)](docs/images/postgres-before.png) | [![Local PostgreSQL assessment with hybrid key exchange](docs/images/postgres-after.png)](docs/images/postgres-after.png) |

The server still accepted classical X25519. The second report shows
**NIST negotiated 3** for the hybrid connection and **NIST floor 0**
for the classical alternative. [See the scoring breakdown](docs/reference/starttls-profiles.md#32-postgresql-comparison).

## 4. QuScore and TLS assessments

QuScore combines key exchange, protocol versions, cipher suites, certificate
signatures and legacy support. A grade requires a TLS version and an accepted
cipher suite.

| Grade | A+ | A | B | C | D | F |
| --- | --- | --- | --- | --- | --- | --- |
| QuScore | 800–850 | 750–799 | 700–749 | 600–699 | 450–599 | 300–449 |

BreachSAFE sets the [scoring rules](docs/quscore.md). If an endpoint misses any
[A+ requirement](docs/quscore.md#3-score-range-and-qurating), its score is capped at **799**.
NIST categories
describe individual algorithm parameter sets. For example,
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) is category 3 and
[ML-DSA-87](https://csrc.nist.gov/pubs/fips/204/final) is category 5.

### 4.1 BreachSAFE CBOM Visualizer

Our proprietary **BreachSAFE CBOM Visualizer** displays these four CBOMs
exported by QuReddy. Select a diagram to enlarge it.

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

- **Classical fallback** — The primary connection to `example.com` negotiated
  `X25519MLKEM768`. Separate connections also succeeded with classical
  `X25519`, TLS 1.0 and TLS 1.1. The assessment took **2.2 seconds**.
- **Certificate signatures** — PostgreSQL and `example.com` negotiated the
  same hybrid group. The database used **ML-DSA-87** for its certificate
  signature and the website used **ECDSA**.
- **NIST transition references** — The [CBOM properties](docs/reference/cbom.md#nist-ir-8547-transition-properties)
  for `example.com` map two algorithms to [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
  - **Table 2** covers the ECDSA signature.
  - **Table 4** covers classical X25519 key establishment.

## 5. Output formats, DefectDojo and CBOMs

| Flag | Use |
| --- | --- |
| `--format rich` | Terminal review. Rich is the default |
| `--format markdown` | Reviews, tickets and pull requests |
| `--format json` | Complete [scan document](docs/reference/json-schema.md) |
| `--format jsonl` | One record per finding and a final scan summary |
| `--format nuclei` | DefectDojo’s Nuclei importer |
| `--format cbom` | [CycloneDX 1.7 cryptographic inventory](docs/reference/cbom.md) |

- **TLS, SSH, IKE, certificate and wallet scans** support all six formats.
- **Directory and image scans** use [CBOMkit Theia](https://github.com/cbomkit/cbomkit-theia/blob/v1.1.2/README.md)
  to inventory files and produce a **CycloneDX CBOM**. Source code analysis
  of cryptographic API calls requires a separate tool.

[Create the import files with Docker](docs/how-to/sample-output.md#3-create-files-for-import).

### 5.1 BadSSL findings and CWE mappings

**BadSSL** · `badssl.com:443` · **QuScore 453 (D)** · **14 findings**

![BadSSL Rich terminal report with QuScore 453 D and 14 findings](docs/images/badssl-rich.png)

1. Export the **TLS findings** with `--format nuclei`.
2. In **DefectDojo**, select **Import Scan** and choose [**Nuclei Scan**](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/).
3. Upload the **Nuclei JSONL** file. Set the minimum severity to **Info** to include informational findings.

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

## 6. Audit evidence

Use a fresh output directory for each assessment. This offline example
saves a certificate inventory under `reports/cert`. QuScore requires a TLS handshake.

```bash
mkdir -p reports
docker run --rm --network none -v ./reports:/reports docker.io/breachsafe/qureddy:latest \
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

- **Review findings** even when the [exit code is zero](docs/reference/exit-codes.md).
  Check for critical findings, skipped checks and timeouts.
- **Record exceptions** with the scan ID, control, owner and next review date.
- **Before sharing**, check for internal hostnames, file paths and certificate details.

### 6.1 Financial sector requirements

- **[New York, 23 NYCRR § 500.15](https://www.dfs.ny.gov/industry_guidance/cybersecurity/23_nycrr_part_500#page=13)**<br>
  Firms subject to this section must implement a written policy requiring
  industry-standard encryption of nonpublic information in transit over external networks
  and at rest. The rule specifies an exception process for data at rest.
  - Keep TLS reports for external services alongside separate evidence for storage
    encryption.
- **[EU, DORA technical standards, Article 7](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=OJ%3AL_202401774#page=11)**<br>
  Financial entities subject to the full framework must maintain a register of
  certificates and certificate-storing devices for systems supporting critical or
  important functions and renew certificates before expiry.
  - Match certificate fingerprints and expiry dates to devices in the register.
- **[Canada, OSFI supervisory expectations](https://www.osfi-bsif.gc.ca/en/guidance/guidance-library/osfi-expects-institutions-accelerate-post-quantum-cryptography-pqc-migration)**<br>
  OSFI expects federally regulated financial institutions to accelerate
  post-quantum migration and demonstrate progress.
  - Compare dated CBOMs and record owners, milestones and outstanding dependencies.

## 7. Release verification and licensing

### 7.1 Verify a signed release

Use `gh`, `jq`, Docker Buildx and `cosign` to verify the
[latest Python release](https://github.com/BreachSAFE/qureddy/releases/latest)
and [Docker image](https://hub.docker.com/r/breachsafe/qureddy/tags).
Sign in with `gh` and run these commands from the repository root.

```bash
tag=$(gh release view --repo BreachSAFE/qureddy --json tagName --jq .tagName) &&
  bash scripts/verify_release_signed.sh "$tag" BreachSAFE/qureddy

image=docker.io/breachsafe/qureddy
digest=$(docker buildx imagetools inspect "$image:latest" --format '{{.Manifest.Digest}}') &&
  bash scripts/verify_container_signature.sh "$image@$digest"
```

The release script checks for both Python signature bundles and verifies
the wheel signature. The container script verifies the image by digest.
[Verify the source archive separately](docs/how-to/install.md#verify-a-signed-source-archive).

### 7.2 License

| Build | License |
| --- | --- |
| Current source | [QuReddy Use and Sharing License 1.0](LICENSE) |
| Published v0.10.3 release and Docker image | [PolyForm Noncommercial 1.0.0](https://github.com/BreachSAFE/qureddy/blob/v0.10.3/LICENSE) |

- **Personal and internal use** — Run unmodified builds of the current source
  for free at home or internally at work.
- **Sharing** — Under the current source license, you may give friends and
  coworkers unchanged official copies at no charge.
  Keep the branding, license and [notices](NOTICE) intact.

Modification, repackaging, rebranding and resale require separate permission.

The Docker image includes [CBOMkit Theia](LICENSES/Apache-2.0.txt) and
[`ike-scan`](third_party/ike-scan/copyright).
[Third-party notices](NOTICE) list license terms and exceptions.
[Debian publishes the corresponding `ike-scan` source](https://packages.debian.org/trixie/ike-scan).

## 8. Documentation and support

**Try a post-quantum certificate offline.** The repository includes a
[public ML-DSA-87 certificate](tests/fixtures/certs/ml_dsa_87.pem).
Use Docker to inspect its public key and issuer signature.

```bash
git clone --depth 1 https://github.com/BreachSAFE/qureddy.git
cd qureddy
docker run --rm --network none -v ./tests/fixtures/certs:/examples:ro \
  docker.io/breachsafe/qureddy:latest scan cert /examples/ml_dsa_87.pem --format rich
```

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
