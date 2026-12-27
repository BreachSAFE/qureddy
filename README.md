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

**Assess your cryptographic security posture and post-quantum readiness in minutes.**

QuReddy provides a comprehensive assessment of cryptographic algorithms,
protocols, cipher suites, certificates and key exchanges across your
infrastructure, identifying exposure to conventional and emerging quantum threats.

## Supported protocols, assets and scan types

- **TLS** — Check **179 candidate cipher suites** across TLS 1.0–1.3 in Docker.
  Compare the negotiated key exchange with the alternatives the server accepts.
- **STARTTLS** — Assess TLS upgrades in [**14 modes**](#32-all-14-starttls-modes),
  including SMTP, IMAP, PostgreSQL, MySQL and LDAP.
- **Email** — Review [domain policy](docs/quscore.md#12-email), verify a signed
  message, check one SMTP connection or inspect a recorded delivery.
  Each grade identifies its scope.
- **SSH** — Get a [QuScore for the server’s advertised algorithms](docs/quscore.md#11-ssh-offers).
  Review key exchange, host keys, ciphers and message authentication codes (MACs).
- **IKE** — Identify the IKE versions and cryptographic transforms a VPN gateway supports.
- **Certificates** — Inspect PEM and DER files for certificate chains, public keys,
  issuer signatures and expiry dates.
- **Public wallets** — Review public keys and signatures on Bitcoin, Litecoin and Ethereum.
- **Directories** — Inventory certificates, keys and OpenSSL configurations in
  source repositories and build outputs.
- **Container images** — Find cryptographic files packaged in image layers.

Each measured TLS or STARTTLS endpoint receives a **[QuScore™](#4-quscore-and-tls-assessments)**
from **300 to 850 (F to A+)**. [Compare four assessments](#41-breachsafe-cbom-visualizer)
from a post-quantum lab to BadSSL.

Read the report in **Rich** or **Markdown**, automate reviews with **JSON**
or **JSONL**, inventory assets in a **CycloneDX cryptography bill of materials
(CBOM)** and import **Nuclei JSONL** findings into **DefectDojo**.

## Contents

1. [**Harvest now, decrypt later**](#1-harvest-now-decrypt-later)
   - [1.1 Plan the migration](#11-plan-the-migration)
2. [**Docker quick start**](#2-docker-quick-start)
   - [2.1 SSH, STARTTLS and public wallets](#21-ssh-starttls-and-public-wallets)
   - [2.2 Offline certificate](#22-offline-certificate)
3. [**Scan coverage and STARTTLS modes**](#3-scan-coverage-and-starttls-modes)
   - [3.1 TLS coverage](#31-tls-coverage)
   - [3.2 All 14 STARTTLS modes](#32-all-14-starttls-modes)
   - [3.3 PostgreSQL before and after](#33-postgresql-before-and-after)
   - [3.4 Offline ML-DSA-87 example](#34-offline-ml-dsa-87-example)
4. [**QuScore and TLS assessments**](#4-quscore-and-tls-assessments)
   - [4.1 BreachSAFE CBOM Visualizer](#41-breachsafe-cbom-visualizer)
5. [**Output formats, DefectDojo and CBOMs**](#5-output-formats-defectdojo-and-cboms)
   - [5.1 DefectDojo integration](#51-defectdojo-integration)
   - [5.2 ArcherySec integration](#52-archerysec-integration)
   - [5.3 CBOM visualization](#53-cbom-visualization)
6. [**Audit evidence**](#6-audit-evidence)
   - [6.1 Financial sector requirements](#61-financial-sector-requirements)
7. [**Release verification and licensing**](#7-release-verification-and-licensing)
   - [7.1 Verify a signed release](#71-verify-a-signed-release)
   - [7.2 License](#72-license)
8. [**Documentation and support**](#8-documentation-and-support)

## 1. Harvest now, decrypt later

A payment file takes seconds to reach a clearing partner. Suppose the bank
needs to keep the account details confidential for **ten years**. An adversary
who intercepts the encrypted transfer has that entire window to find a way
to read it.

In a **harvest now, decrypt later (HNDL)** attack, the payment arrives as
expected. An optical tap sends a second copy to an archive, where it can
remain until a sufficiently powerful quantum computer becomes available.

<p align="center">
  <a href="https://breachsafe.io/hndl">
    <picture>
      <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/harvest-now-decrypt-later.png">
      <img src="docs/images/harvest-now-decrypt-later.svg" width="840" alt="An optical tap copies encrypted traffic between two servers into an archive for possible future decryption by a quantum computer.">
    </picture>
  </a>
</p>

Before the next transfer, the payments team can use QuReddy to check which
key exchange protects the gateway and whether an older client can still
negotiate a classical connection.

### 1.1 Plan the migration

[AI is accelerating research into attacks on encryption](https://www.cyber.gc.ca/en/guidance/advances-artificial-intelligence-reinforce-need-prepare-future-cryptographic-threats).
[NIST recommends accelerating the transition](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
to post-quantum cryptography (PQC), starting with critical systems.
Prioritize services that carry long-lived data and take the longest to upgrade.

1. **Document the transfer.** The payments team records the gateway owner,
   clearing partner and ten-year confidentiality period, then saves a **CBOM**.
2. **Check key exchange.** Identify whether the gateway negotiated
   [**ML-KEM**](https://csrc.nist.gov/pubs/fips/203/final) alone or in a hybrid
   exchange. Look for classical fallback in the [715 (B) example](#41-breachsafe-cbom-visualizer).
3. **Check authentication.** A gateway can negotiate a hybrid exchange and
   still use an **RSA certificate**. Track its signing algorithm separately
   as you plan for [**ML-DSA**](https://csrc.nist.gov/pubs/fips/204/final)
   or [**SLH-DSA**](https://csrc.nist.gov/pubs/fips/205/final).
4. **Verify the change with the partner.** If policy requires hybrid exchange,
   [test each client](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
   before retiring classical fallback. Attach before-and-after reports to the change
   ticket and document any exceptions.

## 2. Docker quick start

For internal business use, [build the current source](docs/how-to/docker.md#8-build-locally).
[Check the license for your build](#72-license).

**Inspect a certificate offline.** Run this command from any directory.
The image includes ISRG Root X1.

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:latest scan cert /etc/ssl/certs/ISRG_Root_X1.pem --format rich
```

**Read a saved email delivery offline.** The example is inside the image.

```sh
docker run --rm --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline --format rich4 --vvv
```

Expect **725 (B)** for this recorded delivery. A domain check measures
published policy. TXT records alone can bring the score to **625**.
They cannot establish which TLS session protected a message.
[Compare the nine reports](tests/artifacts/README.md#2-compare-the-reports)
or [download the examples and two complete runs](https://github.com/BreachSAFE/qureddy/releases/download/v0.12.1/qureddy-examples-0.12.1.tar.gz).

**Get a QuScore with Docker.** These commands start a temporary
[Caddy HTTPS server](https://caddyserver.com/docs/command-line#caddy-file-server),
run QuReddy and stop the server. Docker downloads both images. The demo
uses an [isolated loopback network](https://docs.docker.com/engine/network/drivers/none/)
and publishes no ports. QuReddy includes OpenSSL.

```bash
docker run -d --rm --name qureddy-demo --network none \
  docker.io/library/caddy:latest caddy file-server --domain localhost &&
docker run --rm -t --network container:qureddy-demo \
  docker.io/breachsafe/qureddy:latest scan tls localhost:443 --format rich &&
docker stop qureddy-demo
```

Our run scored **710 (B)**. The server negotiated **X25519MLKEM768**
and also accepted **X25519**. One legacy TLS 1.1 check timed out.
[See what the coverage fields mean](#31-tls-coverage).

![QuReddy on Caddy, 710 B, negotiated category 3 with a classical fallback and category 0 floor](docs/images/docker-tls-rich.png)

### 2.1 SSH, STARTTLS and public wallets

**SSH · GitHub.** The [saved SSH inventory](tests/conformance/fixtures/positive/p3-ssh-hybrid.cbom.json)
for `github.com` lists `ssh-ed25519` among the host key algorithms and
`sntrup761x25519-sha512` among the key exchanges. The CBOM records the
server’s offer before a client chooses an algorithm.

**STARTTLS · Gmail.** The [recorded SMTP handshake](docs/reference/starttls-profiles.md#33-smtp-handshake)
upgraded the mail connection to **TLS 1.3** and negotiated **X25519MLKEM768**.
Compare the [PostgreSQL results](#33-postgresql-before-and-after)
to see how a change in key exchange affects QuScore.

**Bitcoin · Taproot.** QuReddy App uses this public
[BIP 350 test address](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki#test-vectors).
The table compares its decoded fields with a saved QuReddy report for the
[Bitcoin genesis address](https://blockstream.info/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa).

```text
bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
```

| Bitcoin example | Network | Address encoding | Script type |
| --- | --- | --- | --- |
| BIP 350 Taproot | Mainnet | Bech32m | `v1_p2tr` |
| Genesis address | Mainnet | Base58Check | `p2pkh` |

QuReddy decodes these fields locally. Online wallet lookups also send the
public address to an indexer.

### 2.2 Offline certificate

The first command inspects the issuer and **4096-bit RSA public key**
of ISRG Root X1 in the image’s trust store.
Read the [certificate grade](docs/quscore.md#13-offline-certificates)
alongside its purpose and validity. A file cannot establish which key
exchange a server negotiates or whether a client trusts the certificate.

## 3. Scan coverage and STARTTLS modes

Direct TLS and STARTTLS share `scan tls`. Add `--starttls` to select the service protocol.

| Command | What QuReddy records | Access required |
| --- | --- | --- |
| `scan tls` | Protocols, cipher suites, key exchange and certificate chain | Direct TLS or STARTTLS connection |
| `scan ssh` | Key exchange, host key and encryption algorithms | SSH service |
| `scan ike` | IKE versions and transforms reported by `ike-scan` | VPN gateway |
| `scan cert` | PEM or DER certificates, chains, public keys and signatures | Local file or directory |
| [`scan dns`](docs/reference/cli.md#mail-domain-dns) | Mail policy, CAA, MX and SMTP TLSA observations with a scoped DNS grade | Mail domain, configured `.test` zone or local JSON snapshot |
| [`scan email`](docs/reference/email-profiles.md) | DNS policy, DKIM, ARC, live or saved SMTP transport and provider evidence | Domain, SMTP server, dedicated inbox, local message, stdin or saved receipt |
| `scan wallet` | Public Bitcoin, Litecoin and Ethereum key and signature records | Online lookups send public identifiers to an indexer |
| `scan dir` | Certificates, keys and OpenSSL configurations in project files | Read access to the directory |
| `scan image` | Cryptographic files in container layers | Access to the image and container runtime |

Assess only authorized systems. Use public wallet identifiers only.
The [Docker guide](docs/how-to/docker.md) covers file mounts and runtime access.

**Check your mail domain.** Replace `example.org` with the domain after `@`.

```sh
qureddy scan dns example.org -vvv
qureddy scan email example.org -vvv
```

Both commands accept a domain or host-only URL such as `https://example.org/`.
Use the exact domain. `www.example.org` and `example.org` are different subjects.
`scan dns` grades [seven publication controls](docs/architecture/dns-evidence.md#standalone-dns-scoring-budget)
when all are measurable. Use `-vvv` to trace each contribution to its DNS answer.
`scan email` evaluates mail policy separately and can retrieve MTA-STS and
BIMI over HTTPS. Neither domain command contacts SMTP.
System DNS leaves DNSSEC indeterminate. To validate ordinary domains and
hosted mail routes, [configure a trusted resolver](docs/reference/email-profiles.md#use-a-trusted-dns-validator).

For an offline report from a [saved DNS snapshot](tests/fixtures/dns/snapshot.json), run
`uv run --locked qureddy scan dns tests/fixtures/dns/snapshot.json -vvv`.
The report distinguishes saved DNSSEC status from local validation.

With [local DNS and MailHog](docs/reference/email-profiles.md#collect-an-original-from-a-test-inbox),
compare `qureddy scan dns qureddy.test -vvv` with
`qureddy scan email qureddy.test --inbox http://127.0.0.1:8025 -vvv`.
In our [local checks](docs/reference/cli.md#local-mail-dns), `scan dns` earned
**325/375 direct publication units** with **5/7 controls assessed**. DNSSEC
and DANE remained unresolved, so the overall DNS policy stayed ungraded.
A hybrid TLS exchange describes a particular connection. It cannot fill
either DNS gap.
The separate email policy score was **625 provisional**. Four TXT controls
added 325 to the email base of 300.
The 125 unresolved DANE points could change the letter grade.
The inbox report scores the message separately and marks unmeasured
SMTP transport **Not assessed**.

Use an original message and key or a dedicated inbox to verify a signature.
[Email setup](docs/reference/email-profiles.md) covers input selection.
[QuScore](docs/quscore.md#12-email) explains the grades.
The [email security masterclass](docs/how-to/scan/masterclass/email-security.md)
traces a signature through a message edit and into a CBOM.
Run `qureddy scan email --help` for more examples.

**Check one SMTP connection.** Use the current source build. Replace
`smtp.example.org` with the name on your server certificate and choose a
fresh output directory.

```sh
qureddy scan email smtp.example.org:587 --output-dir ./smtp-run
qureddy scan email smtps://smtp.example.org
```

The first command requires STARTTLS. The second starts TLS immediately on
port 465. Both verify the server certificate and hostname. QuReddy never
falls back to plaintext, logs in or sends mail. The transport QuScore
covers only that connection. A bare hostname selects the domain check.

For the first command, open `smtp-run/scan.rich.txt` to read the verdict.
Follow the [live SMTP walkthrough](docs/how-to/scan/masterclass/email-security.md#check-a-live-smtp-connection)
to trace the peer certificate into `scan.cdx.json`. If required STARTTLS is
missing, the report records an adverse result and the command exits `2`.
See [SMTP server targets](docs/reference/cli.md#smtp-server-targets) for
other outcomes. To check TLS versions, groups and ciphers separately, use
`qureddy scan tls smtp.example.org:587 --starttls smtp`.

**Try the offline email example** from the repository root.

```sh
mail=tests/fixtures/email
uv run --locked qureddy scan email "$mail/delivery.eml" --offline --dkim-key "$mail/delivery-key.txt" -vvv
uv run --locked qureddy scan email "$mail/delivery.json" --offline --output-dir ./mail-run
```

Add `--format html --format pdf` to the second command to include both
reports and their SHA-256 digests in the bundle. Omit `--dkim-key` from
the first to inspect headers alone.

Compare the saved [PDF](tests/artifacts/reports/delivery.pdf) and
[HTML](tests/artifacts/reports/delivery.html) with
[JSON](tests/artifacts/reports/delivery.json), [CSV](tests/artifacts/reports/delivery.csv),
[CBOM](tests/artifacts/reports/delivery.cdx.json) and
[Nuclei JSONL](tests/artifacts/reports/delivery.nuclei.jsonl).
The [offline guide](tests/artifacts/README.md#2-compare-the-reports) also covers
SARIF, OCSF, JSONL, ARC and [saving complete runs](tests/artifacts/README.md#4-save-a-complete-run).

**Try a certificate chain** from the same checkout with OpenSSL 3.5 on your PATH.

```sh
uv run --locked qureddy scan cert tests/fixtures/certs/two_cert_chain.pem --openssl "$(command -v openssl)" --output-dir ./cert-run
```

For the packaged inputs, see the [Docker instructions](docs/how-to/docker.md#10-read-a-saved-email-receipt)
and [copy the examples](tests/artifacts/README.md#3-copy-the-examples).

### 3.1 TLS coverage

The [two OpenSSL runtimes](docs/how-to/docker.md#whats-in-the-image)
in Docker provide **179 candidate suites** across TLS 1.0–1.2 (176)
and TLS 1.3 (3). QuReddy also checks three hybrid groups, three pure
ML-KEM parameter sets and classical X25519.

In the [Docker demo](#2-docker-quick-start), the server accepted **six
distinct suites** across TLS 1.2 and 1.3. The [JSON report](docs/reference/json-schema.md)
recorded **six complete coverage checks** and one timeout. One coverage entry can
represent many suites tested with the same protocol and runtime.

A [separate TLS lab](docs/images/local-tls-rich.png) completed all seven
checks and scored **705 (B)**. Coverage tells you how much QuReddy measured.
QuScore reflects the cryptography the service offered.

### 3.2 All 14 STARTTLS modes

| Service | Values for `--starttls` |
| --- | --- |
| Mail delivery and retrieval | `smtp`, `lmtp`, `imap`, `pop3` |
| Mail filtering and news | `sieve` (ManageSieve), `nntp` |
| Databases | `postgres` (PostgreSQL), `mysql` |
| Messaging | `xmpp` (client to server), `xmpp-server` (server to server), `irc` |
| File transfer, directories and remote terminals | `ftp`, `ldap`, `telnet` |

[Compare TLS versions and grades for all 14 modes](docs/reference/starttls-profiles.md#31-recorded-starttls-results).
Six results come from service reports and eight from loopback tests.

### 3.3 PostgreSQL before and after

We changed [`ssl_groups`](https://www.postgresql.org/docs/current/runtime-config-connection.html#GUC-SSL-GROUPS)
on a local database. Adding **X25519MLKEM768** raised its QuScore by
**85 points**, all from key exchange. Both connections used TLS 1.3,
`TLS_AES_256_GCM_SHA384`
and the same ML-DSA-87 certificate.

| Before · X25519 · 590 (D) | After · X25519MLKEM768 · 675 (C) |
| --- | --- |
| [![Local PostgreSQL assessment before enabling hybrid key exchange](docs/images/postgres-before.png)](docs/images/postgres-before.png) | [![Local PostgreSQL assessment with hybrid key exchange](docs/images/postgres-after.png)](docs/images/postgres-after.png) |

The server still accepted classical X25519. The second report shows
**NIST negotiated 3** for the hybrid connection and **NIST floor 0**
for the classical alternative. [See the scoring breakdown](docs/reference/starttls-profiles.md#32-postgresql-comparison).

### 3.4 Offline ML-DSA-87 example

The repository includes a
[public ML-DSA-87 certificate](tests/fixtures/certs/ml_dsa_87.pem).
Compare it with the [RSA root](#22-offline-certificate). Here both the
public key and the certificate signature use **ML-DSA-87**.

A currently valid, compatible ML-DSA-87 leaf with an ML-DSA-87 issuer can
earn **850 (A+)** under [certificate-v2](docs/quscore.md#13-offline-certificates).
The 300 base gains 200 for the subject key, 150 for the issuer signature,
100 for compatible usage and 100 for validity. Check the method in your
report. Images through 0.14.1 predate this certificate grade.

```bash
git clone --depth 1 https://github.com/BreachSAFE/qureddy.git
cd qureddy
docker run --rm --network none -v ./tests/fixtures/certs:/examples:ro \
  docker.io/breachsafe/qureddy:latest scan cert /examples/ml_dsa_87.pem --format rich
```

## 4. QuScore and TLS assessments

Check the [scoring matrix](docs/quscore.md#1-overview) before comparing
reports. TLS, SSH, certificate, DNS and email assessments each have their own
scope. IKE, wallet, directory and image commands report inventory.

The TLS QuScore combines key exchange, protocol versions, cipher suites, certificate
signatures and legacy support. A dash (`—`) means the assessment lacked
a measured TLS version or an accepted cipher suite. For a TLS endpoint,
check the handshake status and coverage before repeating the assessment.

| Grade | A+ | A | B | C | D | F |
| --- | --- | --- | --- | --- | --- | --- |
| QuScore | 800–850 | 750–799 | 700–749 | 600–699 | 450–599 | 300–449 |

BreachSAFE sets the [scoring rules](docs/quscore.md). If a TLS endpoint misses any
[A+ requirement](docs/quscore.md#3-score-range-and-qurating), its score is capped at **799**.

**NIST security categories** describe individual algorithm parameter sets.
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) is category 3 and
[ML-DSA-87](https://csrc.nist.gov/pubs/fips/204/final) is category 5.

### 4.1 BreachSAFE CBOM Visualizer

These four diagrams come from **BreachSAFE CBOM Visualizer**, a proprietary
application that reads QuReddy’s CycloneDX exports. The **799 (A)** result
comes from a separate PostgreSQL deployment. Select any diagram to enlarge it.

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

The **453 (D)** assessment above shows two ways to use the evidence.
Import individual findings into **DefectDojo** to track remediation.
Use the **CBOM** to trace a finding back to the affected assets.

| Flag | Use |
| --- | --- |
| `--format rich4` | Detailed terminal report. Email defaults to `rich4` and accepts `rich` as an alias. |
| `--format markdown` | Reviews, tickets and pull requests |
| `--format json` | Complete [scan document](docs/reference/json-schema.md) |
| `--format jsonl` | Findings, any explicit TLS 1.3 suite probes and a final scan summary |
| `--format nuclei` | DefectDojo's Nuclei importer |
| `--format sarif` | SARIF rules and results |
| `--format ocsf` | OCSF events in JSON Lines |
| `--format cbom` | [CycloneDX 1.7 cryptographic inventory](docs/reference/cbom.md) |
| `--format csv` | 140-column Prisma CSPM CSV for ArcherySec with one row per finding |
| `--format pdf` | Executive report in `report.pdf` |
| `--format html` | Standalone report in `report.html` |

**[Save several formats in Docker](docs/how-to/docker.md#save-html-and-pdf-together).**
Use `--format html --format pdf --format json -o reports` for three files
from one scan. Use `--output-dir reports` instead of `-o reports` for the
full bundle and manifest. Use `breachsafe/qureddy:0.14.1` or a newer
image for the bundled HTML and PDF tools.
See [file names and requirements](docs/reference/cli.md#10-output-formats).

- **TLS, SSH, IKE, certificate, wallet and email scans** support the formats above.
  Email HTML and PDF preview up to three findings and label any separate
  DNS policy grade alongside the primary assessment. Use JSON for all
  findings, score factors and evidence.
- **DNS scans** support the same formats. Use `--output-dir dns-reports` for
  a bundle. JSON, JSONL, CBOM and SARIF retain observations even when
  the scan has no findings. CSV, Nuclei and OCSF contain only real findings.
- **Directory and image scans** use [CBOMkit Theia](https://github.com/cbomkit/cbomkit-theia/blob/v1.1.2/README.md)
  to inventory files and produce a **CycloneDX CBOM**. Source code analysis
  of cryptographic API calls requires a separate tool.

[Compare the two JSONL formats](docs/how-to/sample-output.md#2-compare-jsonl-formats) or [export the Docker demo](docs/how-to/sample-output.md#3-create-files-for-import).

### 5.1 DefectDojo integration

Export findings with `--format nuclei` and import into **DefectDojo** using the [**Nuclei Scan**](https://docs.defectdojo.com/supported_tools/parsers/file/nuclei/) parser.

The screenshot below shows **180 findings** from **16 public endpoints** including BadSSL variants, GitHub, GitLab, Bitbucket, Google and Cloudflare PQ research servers.

| CWE | Saved observation | Example |
| --- | --- | --- |
| [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | Weak cipher accepted (3DES, RC4, NULL) | `tls.transport.weak` |
| [CWE-757](https://cwe.mitre.org/data/definitions/757.html) | Deprecated protocol offered (TLS 1.0, 1.1) | `tls.legacy.protocol_offered` |

![180 QuReddy findings from 16 endpoints imported into DefectDojo](docs/images/badssl-defectdojo.png)

### 5.2 ArcherySec integration

Export findings with `--format csv` or use `scan.csv` from an output bundle. Filter by QuScore, protocol, algorithm, CWE and readiness. Import findings into **ArcherySec** with the **Prisma CSPM** parser, or map the columns in **DefectDojo Pro**. ArcherySec ignores additional columns, so the description carries the score when available.

For email, `Cloud Account Id` holds the stable domain asset ID. Use `scan_id`
to distinguish runs. Separate policies preserve different DKIM verdicts and
SMTP outcomes when you export the same receipt again.

```bash
qureddy scan tls example.com --format csv --output scan.csv
```

### 5.3 CBOM visualization

We imported the CycloneDX CBOM into a database to explore the same evidence
by relationship. In the BadSSL graph, follow **3DES-EDE-CBC** to
**CWE-327** or **TLSv1.1** to **CWE-757**.

![BadSSL graph connecting certificates, protocols, cipher suites and two CWE categories](docs/images/crypt-explore.png)

*Visualized with BreachSAFE CRYPT, a proprietary platform in development.*

## 6. Audit evidence

Save the [Docker demo](#2-docker-quick-start) as an evidence bundle for
a change ticket. Run this in a writable directory with a fresh
`reports/tls` path. QuReddy writes the reports to disk.

```bash
mkdir -p reports
docker run -d --rm --name qureddy-demo --network none \
  docker.io/library/caddy:latest caddy file-server --domain localhost &&
docker run --rm --network container:qureddy-demo -v ./reports:/reports docker.io/breachsafe/qureddy:latest \
  scan tls localhost:443 --output-dir /reports/tls &&
docker stop qureddy-demo
```

Start with `reports/tls/scan.md` for the grade and `scan.json` for
the underlying measurements. Each file in the bundle describes the same run.

| File | Evidence |
| --- | --- |
| `scan.json` | Scan ID, scanner version, target, UTC timestamps, findings and coverage |
| `scan.cdx.json` and `cbom.md` | CycloneDX inventory and readable summary |
| `scan.rich.txt` and `scan.md` | Terminal and Markdown reports |
| `scan.jsonl` | Individual findings and scan summary |
| `scan.csv` | Prisma CSV for import |
| `certificate.pem` | Validated public certificates in file or wire order, including repeated occurrences |
| `evidence.csv` | One row per captured certificate with its evidence ID, hashes and quoted public PEM |
| `manifest.json` | File names and SHA-256 hashes |

Keep a protected copy of `manifest.json`. To verify the files listed in
the local manifest, run this from the directory containing `reports`.
The command requires `jq` and `shasum`.

```bash
(
  cd reports/tls || exit 1
  jq -r '.artifacts[] | "\(.sha256)  \(.name)"' manifest.json | shasum -a 256 -c -
)
```

Expect `OK` for each file listed in the demo manifest.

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
  - Match each fingerprint and expiry date to the device register. For the
    payment gateway, include the device owner, renewal ticket and the new
    certificate’s fingerprint.
- **[Canada, OSFI supervisory expectations](https://www.osfi-bsif.gc.ca/en/guidance/guidance-library/osfi-expects-institutions-accelerate-post-quantum-cryptography-pqc-migration)**<br>
  OSFI expects federally regulated financial institutions to accelerate
  post-quantum migration and demonstrate progress.
  - Compare dated CBOMs and record owners, milestones and outstanding dependencies.

## 7. Release verification and licensing

Record the exact build that produced the evidence. The Docker tag
`latest` can change between assessments.

### 7.1 Verify a signed release

For [v0.12.1](https://github.com/BreachSAFE/qureddy/releases/tag/v0.12.1),
follow the [manual signature checks](docs/how-to/install.md#verify-a-signed-source-archive)
for the Python wheel, source archive and container image. The release uses a
version-specific Cosign public key. GitHub Actions was disabled for this build.

Keep the tag, public key fingerprint, image digest and successful verification
output with the change ticket. The verification scripts for workflow-signed
builds require a GitHub Actions identity and will reject this release.

### 7.2 License

Check the version of your downloaded image, then read the license at the
matching [release tag](https://github.com/BreachSAFE/qureddy/releases).

```bash
docker run --rm --network none docker.io/breachsafe/qureddy:latest --version
```

| Build | Terms |
| --- | --- |
| [Current source](docs/how-to/docker.md#8-build-locally) | [QuReddy Use and Sharing License 1.0](LICENSE) permits personal and internal business use of unmodified builds. |
| Published v0.10.3 release and Docker image | [PolyForm Noncommercial 1.0.0](https://github.com/BreachSAFE/qureddy/blob/v0.10.3/LICENSE) applies to this release. |

Under the **current source license**, you may share reports and give friends
and coworkers unchanged official copies at no charge. Keep the branding,
license and [notices](NOTICE) intact. Modification, repackaging, rebranding
and resale require separate permission.

The Docker image includes [CBOMkit Theia](LICENSES/Apache-2.0.txt) and
[`ike-scan`](third_party/ike-scan/copyright).
[Third-party notices](NOTICE) list license terms and exceptions.
[Debian publishes the corresponding `ike-scan` source](https://packages.debian.org/trixie/ike-scan).

## 8. Documentation and support

- **Get started** · [Documentation](docs/README.md) · [Installation](docs/how-to/install.md) · [CLI options](docs/reference/cli.md)
- **Read a report** · [QuScore calculation](docs/quscore.md) · [CBOM fields](docs/reference/cbom.md) · [Sample reports](docs/how-to/sample-output.md)
- **Automate** · [JSON in CI](docs/how-to/json-output-for-ci.md) · [Exit codes](docs/reference/exit-codes.md)
- **Get help** · [Report a bug](CONTRIBUTING.md) · [Report a security issue privately](SECURITY.md)

<p align="center">
  <a href="https://www.python.org/"><img src="https://cdn.simpleicons.org/python/3776AB" alt="Python" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://openssl-library.org/"><img src="https://cdn.simpleicons.org/openssl/00D4FF" alt="OpenSSL" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://www.docker.com/"><img src="https://cdn.simpleicons.org/docker/2496ED" alt="Docker" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://test.pypi.org/project/breachsafe-qureddy/"><img src="https://cdn.simpleicons.org/pypi/3775A9" alt="TestPyPI" width="48" height="48"></a>
</p>
