<p align="center">
  <a href="https://github.com/breachsafe/qureddy">
    <img src="https://static.wixstatic.com/media/393c0f_0ca31d6cc7df47f9838c96483a49dd4f~mv2.png" alt="BreachSAFE" width="112">
  </a>
</p>

# BreachSAFE QuReddy

[![Latest release](https://img.shields.io/github/v/release/BreachSAFE/qureddy?display_name=tag&style=flat-square)](https://github.com/BreachSAFE/qureddy/releases/latest)
[![CI](https://github.com/BreachSAFE/qureddy/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BreachSAFE/qureddy/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/breachsafe/qureddy/badge)](https://securityscorecards.dev/viewer/?uri=github.com/breachsafe/qureddy)
[![Python](https://img.shields.io/badge/python-3.14%2B-blue?style=flat-square&logo=python&logoColor=white)](https://www.python.org/downloads/)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue?style=flat-square)](LICENSE)
[![OpenSSL 3.5.x](https://img.shields.io/badge/OpenSSL-3.5.x-721412?style=flat-square&logo=openssl)](https://github.com/openssl/openssl)
[![CycloneDX 1.7 CBOM](https://img.shields.io/badge/CycloneDX-1.7%20CBOM-2f6690?style=flat-square)](https://cyclonedx.org/docs/1.7/)
[![GHCR image](https://img.shields.io/badge/GHCR-qureddy-blue?style=flat-square&logo=docker)](https://github.com/BreachSAFE/qureddy/pkgs/container/qureddy)
[![Docker Hub mirror](https://img.shields.io/badge/Docker%20Hub-mirror-blue?style=flat-square&logo=docker)](https://hub.docker.com/r/breachsafe/qureddy)
[![TestPyPI package](https://img.shields.io/badge/TestPyPI-breachsafe--qureddy-blue?style=flat-square&logo=pypi)](https://test.pypi.org/project/breachsafe-qureddy/)

## Contents

1. [1. Start here](#1-start-here)
2. [2. What QuReddy scans](#2-what-qureddy-scans)
3. [3. Install locally](#3-install-locally)
4. [4. Docker and development](#4-docker-and-development)
5. [5. Use cases and scan lanes](#5-use-cases-and-scan-lanes)
6. [6. Choose an output format](#6-choose-an-output-format)
7. [7. Read the result correctly](#7-read-the-result-correctly)
8. [8. QuScore PQC readiness rating](#8-quscore-pqc-readiness-rating)
9. [9. Exit codes](#9-exit-codes)
10. [10. Network and privacy](#10-network-and-privacy)
11. [11. Documentation](#11-documentation)
12. [12. Contributing](#12-contributing)
13. [13. Open-source stack](#13-open-source-stack)
14. [14. License](#14-license)

QuReddy is an open-source field kit for finding out what cryptography is
actually in use and assessing readiness for the age when quantum computers can
attack today’s public-key cryptography. It helps you investigate the “harvest
now, decrypt later” risk: data that can be collected today and decrypted when
more capable quantum machines arrive.

Point QuReddy at a hostname, SSH server, VPN gateway, wallet address, artifact
directory, or container image. It probes the target, records the evidence, and
shows what it found.

Use Rich output while investigating, JSON or JSONL in automation, and
CycloneDX CBOM when the result belongs in a cryptographic inventory. QuReddy
connects observed algorithms, certificates, key establishment, legacy
protocols, and post-quantum signals to the evidence collected during the run.

## 1. Start here

The container is the quickest way to try QuReddy. It includes the runtime tools
needed for TLS, IKE, and artifact scans, including two isolated OpenSSL
versions for broad TLS coverage:

```text
OpenSSL 3.5.x  → modern TLS and post-quantum capability probes
OpenSSL 1.0.2u → legacy fallback probes for historical cipher suites
```

```console
$ docker run --rm ghcr.io/breachsafe/qureddy:latest scan tls badssl.com:443
$ docker run --rm ghcr.io/breachsafe/qureddy:latest scan ssh github.com
$ docker run --rm ghcr.io/breachsafe/qureddy:latest \
    scan tls smtp.gmail.com:587 --starttls smtp
```

A scan can report a weak or incomplete posture and still exit successfully:
read the result and the exit code together. Add `--format json` for a complete
machine-readable scan document:

```console
$ docker run --rm ghcr.io/breachsafe/qureddy:latest \
    scan tls badssl.com:443 --format json > scan.json
```

Run `qureddy --help` for the short command map, or open the
[CLI reference](docs/reference/cli.md) for every option and exit code.

## 2. What QuReddy scans

| Target | Command | Evidence collected | Output |
| --- | --- | --- | --- |
| TLS endpoint | `scan tls` | Handshake, key exchange, certificate signatures, protocol offers, and cipher behavior | Rich, JSON, JSONL, CBOM |
| STARTTLS service | `scan tls --starttls SERVICE` | Cleartext upgrade followed by TLS evidence | Rich, JSON, JSONL, CBOM |
| SSH or SFTP endpoint | `scan ssh` | Server identification, KEXINIT algorithms, host keys, and authentication methods | Rich, JSON, JSONL, CBOM |
| IKE endpoint | `scan ike` | Responder discovery, transforms, modes, and explicit tool responses | Rich, JSON, JSONL, CBOM |
| Artifact directory | `scan dir` | Cryptographic artifacts discovered by CBOMkit Theia | CycloneDX CBOM |
| Container image | `scan image` | Cryptographic artifacts discovered from image layers by CBOMkit Theia | CycloneDX CBOM |
| Wallet account | `scan wallet` | Public account state, key publication, signatures, nonce reuse, and indexer evidence | Rich, JSON, JSONL, CBOM |

The wallet lane supports Bitcoin, Litecoin, and Ethereum. STARTTLS supports
SMTP, POP3, IMAP, FTP, XMPP, XMPP server, Telnet, IRC, MySQL, PostgreSQL,
LMTP, NNTP, Sieve, and LDAP. See the [STARTTLS profile
reference](docs/reference/starttls-profiles.md) for service-specific ports and
upgrade behavior.

## 3. Install locally

QuReddy currently distributes the package through TestPyPI. Python 3.14 or
newer is required; Python 3.15.3 is the validated current runtime:

```bash
pipx install --python 3.15.3 \
  --index-url https://test.pypi.org/simple/ \
  --pip-args '--extra-index-url https://pypi.org/simple/' \
  breachsafe-qureddy
```

Verify the installation:

```console
$ qureddy --version
BreachSAFE QuReddy <version> -- https://github.com/breachsafe/qureddy
```

Local SSH scans work without an external scanner. TLS scans require a
supported OpenSSL 3.5.x LTS build with the `X25519MLKEM768` TLS group. IKE
scans require stock `ike-scan`. Directory and image scans require
`cbomkit-theia`; the container includes it.

### Python 3.15 compatibility

The source package requires Python 3.14 or newer and declares support for
CPython 3.14 and 3.15. The official container is pinned to CPython 3.15.3.
Python 3.15.3 validation covers the CLI, scanner, certificate, build, wheel,
sdist, and container paths.

When building on Python 3.15, use `build` 1.6.1 or newer. `build` 1.3.0 is
not compatible with Python 3.15.3's `argparse` changes.

See [installation and troubleshooting](docs/how-to/install.md) for platform
setup, executable discovery, and failure diagnostics.

## 4. Docker and development

GHCR is the canonical container registry. Docker Hub is an opt-in distribution
mirror and may lag GHCR. Pull the canonical image explicitly when using
`:latest`; use a release tag or immutable digest when reproducibility matters:

The image bundles the scanner runtime and its external scan tools: CPython
3.15.3, OpenSSL 3.5.x, isolated legacy OpenSSL 1.0.2u, Debian `ike-scan`, and
CBOMkit Theia. The base images and Theia source are pinned; release images
should still be consumed by release tag or digest rather than an unreviewed
candidate tag.

```bash
docker pull --quiet ghcr.io/breachsafe/qureddy:latest
docker run --pull=always --rm ghcr.io/breachsafe/qureddy:latest --version
```

Automated Docker Hub promotion is opt-in and requires the repository mirror
gate plus Docker Hub credentials. Compare immutable digests to verify that
both registries serve the same release.

```bash
docker pull --quiet docker.io/breachsafe/qureddy:latest
docker run --pull=always --rm docker.io/breachsafe/qureddy:latest --version
```

See the [Docker Hub quick reference](docs/dockerhub/README.md) for the full
Docker scan surface, including TLS/STARTTLS, SSH, IKE, wallets, directories,
and container images.

For reproducible deployments, replace `:latest` with a release tag or an
immutable digest. To build locally from a fresh clone:

```bash
docker build --tag qureddy:local .
docker run --rm qureddy:local --version
```

For a guided TLS or SSH run, use
[`examples/guided-scan.sh`](examples/guided-scan.sh). It asks for the target
and authorization before invoking the container.

To exercise every scan family exposed by the CLI and validate the machine
projections, run the real all-scan smoke script from a checked-out repository:

```bash
scripts/smoke_all_scans.sh
```

It runs TLS, SSH, IKE, and wallet scans, checks the JSON/JSONL/Nuclei/CBOM
outputs, and reports directory/image scans as explicit skips unless
`cbomkit-theia` and (for an image) `QUREDDY_SMOKE_IMAGE` are available. Set
`QUREDDY_SMOKE_TIMEOUT` or `QUREDDY_SMOKE_ARTIFACT_TIMEOUT` to adjust the
timeouts. To run the same suite through the freshly pulled container, with all
stdout/stderr streamed at maximum verbosity:

```bash
QUREDDY_SMOKE_IMAGE=ghcr.io/breachsafe/qureddy:latest \
  scripts/smoke_all_scans.sh \
  --container ghcr.io/breachsafe/qureddy:latest --vvv
```

Container mode uses `docker run --pull=always`; its defaults are 100 seconds
per endpoint probe and 300 seconds for directory/image artifact scans.
The public IKE smoke target may be silent from a given network; that is a
valid canonical `target_connect_failed` result (exit `2`), not a harness crash.

## 5. Use cases and scan lanes

Quantum migration starts with a simple question: where is classical
cryptography still doing important work? QuReddy gives engineering and security
teams a fast path from that question to evidence. Scan the public edge, the
protocols behind it, the wallets that publish keys, and the artifacts waiting
to ship. Use the results to prioritize upgrades, prove hardening work, and give
the next review a baseline it can compare with.

| Risk area | Use QuReddy when you need to… | Copy and paste | How it helps you decide |
| --- | --- | --- | --- |
| Harvest now, decrypt later | Find public services whose key exchange or certificate chain protects long-lived data | `docker run --rm ghcr.io/breachsafe/qureddy:latest scan tls badssl.com:443` | Shows the negotiated exchange, certificate signatures, and post-quantum signals so teams can identify migration work at the public edge |
| Legacy TLS exposure | Find weak or deprecated protocol and cipher combinations that modern defaults can hide | `docker run --rm ghcr.io/breachsafe/qureddy:latest scan tls rc4.badssl.com:443` | Produces concrete weak-cipher findings, severity, and CWE identifiers when available, giving remediation tickets an actionable starting point |
| STARTTLS downgrade surface | Check whether mail, directory, or database services complete their cleartext-to-TLS upgrade | `docker run --rm ghcr.io/breachsafe/qureddy:latest scan tls smtp.gmail.com:587 --starttls smtp` | Connects the application upgrade to the resulting TLS evidence, so a “TLS enabled” claim can be checked at the service boundary |
| SSH fallback | Review the algorithms an SSH server offers before a policy or migration change | `docker run --rm ghcr.io/breachsafe/qureddy:latest scan ssh github.com` | Separates hybrid, classical, and weak options from the server’s direct algorithm offer, helping teams choose what to retire |
| VPN negotiation | Inspect an IKE responder before trusting its negotiated protection | `docker run --rm ghcr.io/breachsafe/qureddy:latest scan ike public-vpn-114.opengw.net --nat-t` | Preserves the responder's transforms and explicit tool responses so network teams can distinguish observed support from assumptions |
| Public-key wallet exposure | Understand whether a public account has published key material or signing history | `docker run --rm ghcr.io/breachsafe/qureddy:latest scan wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` | Connects address type, key publication, signatures, nonce reuse, and balance to public indexer evidence for a defensible account review |
| Artifact inventory | Inventory cryptographic material already present in a directory before release | `docker run --rm -v "$PWD:/scan:ro" ghcr.io/breachsafe/qureddy:latest scan dir /scan` | Produces a CycloneDX CBOM from the artifact bytes so inventory can enter build, review, and governance workflows |
| Container-image inventory | Inspect an image’s layers before deployment | `docker run --rm --group-add 0 -v /var/run/docker.sock:/var/run/docker.sock:ro ghcr.io/breachsafe/qureddy:latest scan image nginx:latest` | Carries image-layer findings into a CycloneDX CBOM, making crypto dependencies visible before the image reaches production |

Each lane keeps the observed evidence, the assessment, and the limits of the
probe together. That makes the output useful for an engineering baseline,
remediation ticket, or repeatable migration check.

### TLS

```bash
qureddy scan tls badssl.com:443
qureddy scan tls tls-v1-2.badssl.com:1012 --format json
qureddy scan tls smtp.gmail.com:587 --starttls smtp
qureddy scan tls 1.1.1.1:443 --sni one.one.one.one
```

TLS scanning uses the selected OpenSSL 3.5.x LTS executable. Set
`QUREDDY_OPENSSL` or pass `--openssl PATH` when automatic discovery is not
the one you want. QuReddy also runs an isolated legacy OpenSSL 1.0.2u lane by
default when the managed runtime or `QUREDDY_LEGACY_OPENSSL` is available.
On macOS, install the native helper at
`/opt/homebrew/opt/openssl@1.0/bin/openssl`; QuReddy checks that machine-level
location first, before application caches. Matching static 1.0.2u release
assets are available for manual installation when the machine is offline.
That lane exposes historical TLS protocol and cipher suites that the modern
OpenSSL build no longer offers, so a normal run can include both current
post-quantum capability and older weak-cipher evidence. The run details
identify the legacy runtime separately; the modern TLS runtime remains the
primary collector. The modern, legacy, and certificate supplemental probes run
concurrently, while their evidence is emitted in stable order. If broad cipher
negotiation fails, the legacy lane makes a bounded best-effort pass over the
remaining candidates with up to five workers and a 120-second lane budget; it
does not stop after an arbitrary failure count. Any timeout or partial sweep is
retained as evidence and surfaced as incomplete coverage. If 1.0.2u cannot be
found, the scan continues with a prominent incomplete-coverage warning. Use
`--skip-legacy-openssl` only when an explicit opt-out is required.

The compatibility lane is designed to widen suite coverage across the families
that modern OpenSSL builds commonly remove or disable. The live badssl.com
coverage exercises RC4, 3DES, NULL encryption, SEED, and CAMELLIA. The shared
cipher catalog also recognizes AES, ChaCha20, RC4/Arcfour, single DES, 3DES,
RC2, NULL, EXPORT, SEED, IDEA, Camellia, ARIA, Twofish, Serpent, CAST-128,
Blowfish, Rijndael, and GOST spellings.

QuReddy records the exact suite a target accepts, the protocol version, the
runtime that produced the evidence, and the associated finding severity and
CWE when one is defined. Coverage depends on the target and runtime. The result
names the suites accepted by the target.

### SSH

```bash
qureddy scan ssh github.com
qureddy scan ssh sftp://sftp.vendor.example:2222 --format cbom
```

SSH reads the server identification and KEXINIT offer directly.

### IKE

```bash
ike-scan --version
qureddy scan ike public-vpn-114.opengw.net --nat-t
```

The Python installation needs stock `ike-scan`; the container includes its
pinned package. IKE results represent lower-trust responder discovery and
tool-reported transforms. Run probes only against systems you are authorized
to test.

### Directories and images

Directory scans pass local artifact files to Theia:

```bash
qureddy scan dir /opt/application --timeout 120 --output application.cdx.json
```

Image scans read image layers through the Docker daemon. When using the
container, mount the read-only Docker socket:

```bash
docker run --rm --group-add 0 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  ghcr.io/breachsafe/qureddy:latest \
  scan image nginx:latest --timeout 120 > nginx.cdx.json
```

Both artifact commands emit Theia's CycloneDX CBOM to standard output and
write diagnostics to standard error. They preserve the CBOM document produced
by Theia, including its `specVersion` and component model.

### Wallets

```bash
qureddy scan wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
qureddy scan wallet Ler4HNAEfwYhBmGXcFP2Po1NpRUEiK8km2 --type litecoin
qureddy scan wallet 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045
```

Wallet scans query the configured public indexer or RPC endpoint and inspect
published account data.

## 6. Choose an output format

Network and wallet scans derive every projection from one canonical scan result:

```bash
### Human-readable terminal report
qureddy scan ssh github.com --format rich

### Complete QuReddy scan document
qureddy scan ssh github.com --format json > scan.json

### Legacy QuReddy JSONL: one finding record per line
qureddy scan ssh github.com --format jsonl > scan.jsonl

### Strict Nuclei ResultEvent JSONL for DefectDojo import
qureddy scan ssh github.com --format nuclei > findings.jsonl

### CycloneDX 1.7 cryptographic inventory (1.7.2 conformance)
qureddy scan ssh github.com --format cbom > scan.cdx.json

### Write all projections from one scan
qureddy scan ssh github.com --output-dir evidence/github-ssh
```

The bundle contains `scan.json`, `scan.jsonl`, `scan.cdx.json`, `scan.rich.txt`,
`scan.md`, `cbom.md`, and `manifest.json`. Machine-readable data goes to standard output;
diagnostics go to standard error. Use `-v`, `-vv`, or `-vvv` for progressively
more process diagnostics. Use `--deterministic` when stable bytes are required
for content addressing.

`jsonl` is QuReddy's legacy projection; `nuclei` is a separate strict
Nuclei `ResultEvent` projection and should be used for Nuclei-compatible
ingestion. QuReddy's endpoint and wallet CBOMs use CycloneDX 1.7 crypto properties
(validated against the pinned 1.7.2 conformance assets),
evidence occurrences, annotations, and namespaced provenance. The artifact
lane forwards Theia's own CycloneDX document. See the
[CBOM reference](docs/reference/cbom.md) for the exact schemas and evidence
model.

## 7. Read the result correctly

QuReddy reports observations, local scanner capabilities, findings, and
interpretations as separate parts of a result. A finding can identify weak or
classical cryptography even when the scan itself completed successfully.
Unknown and unavailable states remain explicit so automation can distinguish
missing evidence from a favorable result.

The scan describes the evidence collected from the selected target. TLS
certificate trust and revocation, SSH authentication, and an authenticated IKE
tunnel require evidence outside the corresponding discovery probe.

## 8. QuScore PQC readiness rating

QuScore is a 300-850 numeric score measuring an endpoint's post-quantum cryptography
readiness, aligned with NSA CNSA 2.0 (Commercial National Security Algorithm Suite)
timeline requirements and NIST PQC standardization.

CNSA 2.0 establishes NSA's mandatory transition timeline for National Security Systems:
ML-KEM and ML-DSA required by 2030 for software/firmware, 2033 for hardware. QuScore
rewards endpoints already supporting these algorithms while penalizing legacy protocols
and weak ciphers that increase cryptographic risk. The scoring model uses FICO-style
bands (300-850) for familiar interpretation.

QuScore appears in the Assessment section of Rich output and in the `summary.quscore`
field of JSON results. The full factor breakdown is available in JSON output.

### Score range and rating bands

| Rating | Range | Description |
| --- | --- | --- |
| A+ | 800-850 | CNSA 2.0 compliant: ML-KEM-1024, ML-DSA-87, AES-256, TLS 1.3 only |
| A | 750-799 | PQ-capable with CNSA-approved KEX, minor gaps |
| B | 700-749 | PQ-capable (Category 3), not CNSA compliant |
| C | 600-699 | Classical-secure, PQ transition needed |
| D | 450-599 | Weak ciphers or protocols present |
| F | 300-449 | Broken crypto, immediate action required |

### Scoring pillars

QuScore distributes 550 points (300 base + 550 = 850 max) across five independent pillars:

| Pillar | Max | Weight | Measures |
| --- | --- | --- | --- |
| PQ Key Exchange | +180 | 33% | ML-KEM hybrid or pure; classical fallback scores lower |
| Protocol | +140 | 25% | TLS 1.3 earns full; legacy TLS 1.0/1.1 triggers penalties |
| Cipher | +110 | 20% | Strong AEAD (AES-256-GCM, ChaCha20); weak ciphers penalize |
| Certificate | +90 | 16% | ML-DSA signatures earn most; RSA-2048 earns least |
| Clean Legacy | +30 | 5% | Bonus for zero weak ciphers offered |

### PQ key exchange points

| Algorithm | Points | NIST Level | CNSA 2.0 |
| --- | --- | --- | --- |
| ML-KEM-1024 | +180 | 5 | Approved |
| SecP384r1MLKEM1024 | +175 | 5 (hybrid) | Approved |
| ML-KEM-768 | +130 | 3 | - |
| X25519MLKEM768 | +125 | 3 (hybrid) | - |
| SecP256r1MLKEM768 | +120 | 3 (hybrid) | - |
| ML-KEM-512 | +90 | 1 | - |
| X25519 | +40 | classical | - |
| secp384r1 | +40 | classical | - |
| secp256r1 | +35 | classical | - |

### Protocol points and penalties

| Protocol | Points | Penalty if offered alongside TLS 1.3 |
| --- | --- | --- |
| TLS 1.3 | +140 | - |
| TLS 1.2 | +70 | -0 |
| TLS 1.1 | +30 | -10 |
| TLS 1.0 | +0 | -15 |
| SSLv3 | +0 | -40 |

### Weak cipher penalties

| Cipher | Negotiated | Offered only |
| --- | --- | --- |
| NULL | -60 | -40 |
| EXPORT | -60 | -40 |
| RC4 | -50 | -25 |
| DES | -40 | -20 |
| 3DES | -30 | -15 |

### Certificate signature points

| Algorithm | Points | Standard | CNSA 2.0 |
| --- | --- | --- | --- |
| ML-DSA-87 | +90 | FIPS 204 Level 5 | Approved |
| LMS/XMSS | +90 | SP 800-208 | Approved (firmware) |
| SLH-DSA-SHA2-256s/f | +75 | FIPS 205 | - |
| ML-DSA-65 | +65 | FIPS 204 Level 3 | - |
| ML-DSA-44 | +50 | FIPS 204 Level 2 | - |
| ECDSA-384 | +40 | classical | Deprecated 2035 |
| ECDSA-256 | +35 | classical | Deprecated 2035 |
| RSA-4096 | +30 | classical | Deprecated 2035 |
| RSA-3072 | +25 | classical | Deprecated 2035 |
| RSA-2048 | +20 | classical | Deprecated 2035 |

### Rich output

The Assessment section displays QuScore alongside Readiness:

```
           Assessment

 Field              Value
 ────────────────────────────────
 QuScore            705 (B)
 Readiness          Hybrid: OK
 Highest severity   Low · 2 total
```

### JSON output

```json
{
  "summary": {
    "quscore": {
      "score": 705,
      "rating": "B",
      "rating_description": "Strong classical, PQ-capable",
      "pq_kex_points": 155,
      "protocol_points": 140,
      "legacy_penalty": -25,
      "cipher_points": 110,
      "certificate_points": 40,
      "factors": [...]
    }
  }
}
```

For complete point tables and integration details, see [docs/quscore.md](docs/quscore.md).

## 9. Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Scan completed; inspect the reported posture and findings |
| `2` | Target connection, handshake, timeout, or parse failure |
| `3` | Required local tool is missing or unusable |
| `4` | Invalid target, option, or configuration |
| `70` | Internal QuReddy error |

Scripts should branch on the exit code and then inspect the structured result.
See the [exit-code reference](docs/reference/exit-codes.md) for scanner-specific
behavior.

## 10. Network and privacy

QuReddy connects to the target named on the command line. TLS, SSH, and IKE
scans use bounded probes; wallet scans contact the configured indexer or RPC
endpoint; image scans use the Docker daemon when requested. QuReddy sends no
telemetry to BreachSAFE. Scan history and redirected result files remain on the
operator's system unless the operator sends them elsewhere.

Scan only systems and accounts you are authorized to inspect.

## 11. Documentation

- [Documentation index](docs/README.md)
- [CLI reference](docs/reference/cli.md)
- [QuScore PQC readiness scoring](docs/quscore.md)
- [Install and troubleshoot](docs/how-to/install.md)
- [Docker and GHCR guide](docs/how-to/docker.md)
- [Scan an IKE endpoint](docs/how-to/scan-ike.md)
- [Generate and validate a CBOM](docs/how-to/generate-a-cbom.md)
- [JSON output for CI](docs/how-to/json-output-for-ci.md)
- [Security policy](SECURITY.md)
- [Issue tracker](https://github.com/breachsafe/qureddy/issues)

## 12. Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and the
[contributor documentation](docs/contributors/). Changes should preserve the
single canonical result model, bounded subprocess behavior, output parity, and
the evidence contracts documented in this repository.

## 13. Open-source stack

<p align="center">
  <a href="https://www.python.org/"><img src="https://cdn.simpleicons.org/python/3776AB" alt="Python" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://www.openssl.org/"><img src="https://cdn.simpleicons.org/openssl/00D4FF" alt="OpenSSL" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://www.docker.com/"><img src="https://cdn.simpleicons.org/docker/2496ED" alt="Docker" width="48" height="48"></a>&nbsp;&nbsp;
  <a href="https://test.pypi.org/project/breachsafe-qureddy/"><img src="https://cdn.simpleicons.org/pypi/3775A9" alt="TestPyPI" width="48" height="48"></a>
</p>

CLI: [Click](https://click.palletsprojects.com/) and
[Rich](https://github.com/Textualize/rich) · Artifacts:
[CycloneDX CBOM](https://cyclonedx.org/) · Tooling:
[uv](https://docs.astral.sh/uv/)

## 14. License

PolyForm-Noncommercial-1.0.0. See [`LICENSE`](LICENSE), [`LICENSES/`](LICENSES/), and
[`REUSE.toml`](REUSE.toml).
