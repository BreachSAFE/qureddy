# Changelog

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="docs/images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](README.md) › [Documentation](docs/README.md)

[![Status: Alpha](https://img.shields.io/badge/status-alpha-blue?style=flat-square)](https://github.com/BreachSAFE/qureddy)
[![Latest release](https://img.shields.io/github/v/release/BreachSAFE/qureddy?display_name=tag&style=flat-square)](https://github.com/BreachSAFE/qureddy/releases/latest)
[![Keep a Changelog](https://img.shields.io/badge/keep%20a%20changelog-1.1.0-orange?style=flat-square)](https://keepachangelog.com/en/1.1.0/)
[![PEP 440](https://img.shields.io/badge/versioning-PEP%20440-blue?style=flat-square)](https://peps.python.org/pep-0440/)

All notable user-visible changes to QuReddy are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and package
versions follow [PEP 440](https://peps.python.org/pep-0440/).

<details>
<summary>Find the changes that apply to your installation</summary>

```mermaid
flowchart TD
    accTitle: Find the changes that apply to your installation
    accDescr: Use the version printed by the CLI to find the corresponding release section. Unreleased changes are tracked separately.
    Need{"What changed?"}:::focus
    Need -->|Installed build| Version["qureddy --version"]
    Version --> Release["Read the matching release entry"]:::result
    Need -->|Work in progress| Unreleased["Read Unreleased"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## Contents

1. [Unreleased](#unreleased)
2. [0.15.24](#01524---2027-01-02)
3. [0.15.23](#01523---2027-01-01)
4. [0.15.22](#01522---2027-01-01)
5. [0.15.21](#01521---2027-01-01)
6. [0.15.20](#01520---2027-01-01)
7. [0.15.19](#01519---2027-01-01)
8. [0.15.18](#01518---2026-12-31)
9. [0.15.17](#01517---2026-12-31)
10. [0.15.16](#01516---2026-12-31)
11. [0.15.15](#01515---2026-12-30)
12. [0.15.14](#01514---2026-12-30)
13. [0.15.13](#01513---2026-12-29)
14. [0.15.12](#01512---2026-12-29)
15. [0.15.11](#01511---2026-12-28)
16. [0.15.10](#01510---2026-12-28)
17. [0.15.9](#0159---2026-12-28)
18. [0.15.8](#0158---2026-12-27)
19. [0.15.7](#0157---2026-12-27)
20. [0.15.6](#0156---2026-12-26)
21. [0.15.5](#0155---2026-12-26)
22. [0.15.4](#0154---2026-12-26)
23. [0.15.3](#0153---2026-12-26)
24. [0.15.2](#0152---2026-12-26)
25. [0.15.1](#0151---2026-12-26)
26. [0.15.0](#0150---2026-12-26)
27. [0.14.1](#0141---2026-12-26)
28. [0.14.0](#0140---2026-12-26)
29. [0.13.5](#0135---2026-12-25)
30. [0.13.4](#0134---2026-12-25)
31. [0.13.3](#0133---2026-12-25)
32. [0.13.2](#0132---2026-12-25)
33. [0.13.1](#0131---2026-12-25)
34. [0.13.0](#0130---2026-12-25)
35. [0.12.1](#0121---2026-12-25)
36. [0.12.0](#0120---2026-12-25)
37. [0.11.7](#0117---2026-12-24)
38. [0.11.6](#0116---2026-12-24)
39. [0.11.5](#0115---2026-12-24)
40. [0.11.4](#0114---2026-12-24)
41. [0.11.3](#0113---2026-12-24)
42. [0.11.2](#0112---2026-12-23)
43. [0.11.1](#0111---2026-12-22)
44. [0.11.0](#0110---2026-12-21)
45. [0.10.3](#0103---2026-12-20)
46. [0.10.2](#0102---2026-12-20)
47. [0.10.1](#0101---2026-12-20)
48. [0.9.39](#0939---2026-12-20)
49. [0.9.38](#0938---2026-12-20)
50. [0.9.37](#0937---2026-12-19)
51. [0.9.36](#0936---2026-12-19)
52. [0.9.35](#0935---2026-12-12)
53. [0.9.34](#0934---2026-12-12)
54. [0.9.33](#0933---2026-12-08)
55. [0.9.32](#0932---2026-10-24)
56. [0.9.31](#0931---2026-09-13)
57. [0.9.30](#0930---2026-09-12)
58. [0.9.24](#0924---2026-09-10)
59. [0.9.23](#0923---2026-09-09)
60. [0.9.22](#0922---2026-09-08)
61. [0.9.21](#0921---2026-09-08)
62. [0.9.20](#0920---2026-09-07)
63. [0.9.19](#0919---2026-09-07)
64. [0.9.18](#0918---2026-09-07)
65. [0.9.17](#0917---2026-09-07)
66. [0.9.16](#0916---2026-09-07)
67. [0.9.15](#0915---2026-09-07)
68. [0.9.13](#0913---2026-09-06)
69. [0.9.12](#0912---2026-09-06)
70. [0.9.11](#0911---2026-09-06)
71. [0.9.10](#0910---2026-09-06)
72. [0.9.9](#099---2026-09-04)
73. [0.9.8](#098---2026-09-02)
74. [0.9.7](#097---2026-09-02)
75. [0.9.6](#096---2026-09-02)
76. [0.9.5](#095---2026-09-02)
77. [0.9.4](#094---2026-09-02)
78. [0.9.3](#093---2026-09-01)
79. [0.9.2](#092---2026-09-01)
80. [0.9.1](#091---2026-08-31)
81. [0.9.0.10](#09010---2026-08-30)
82. [0.9.0.9](#0909---2026-08-26)
83. [0.9.0.8](#0908---2026-08-26)
84. [0.9.0.7](#0907---2026-08-26)
85. [0.9.0.6](#0906---2026-08-26)
86. [0.9.0.5](#0905---2026-08-26)
87. [0.9.0.4](#0904---2026-08-26)
88. [0.9.0.3](#0903---2026-08-25)
89. [0.9.0.2](#0902---2026-08-25)
90. [0.9.0.1](#0901---2026-08-24)
91. [0.9.0.0](#0900---2026-08-24)

## Unreleased

### Added

- Check a single SMTP connection with `scan email HOST:PORT`, `smtp://`
  or `smtps://`. The report separates transport from domain policy and
  message signatures (#2047).
- Issue #113: `--format csv` outputs Prisma CSPM CSV for ArcherySec import with
  QuScore, rule_id, CWE, and readiness embedded in the Description suffix.
- Email reports support Prisma CSV, standard bundles and the optional HTML/PDF
  converter. Import Ed25519 and historical RSA-SHA1 observations, validate Google
  Postmaster rate filters and reject mismatched DKIM key types.

### Changed

- DNS reports distinguish direct publication units, assessment coverage
  and the full DNS grade. Quantum readiness is outside DNS policy scope.
  CBOMs identify the DNS scoring policy and Markdown includes collector coverage.
- The QuReddy Use and Sharing License permits free personal and internal
  business use and free sharing of unmodified releases with friends and
  coworkers. It prohibits modification, rebranding, repackaging and resale.
  Earlier releases retain their original licenses.
- The README illustrates the Rich report, Nuclei JSONL import into DefectDojo,
  CycloneDX CBOM viewer and CRYPT reporting using one recorded TLS assessment.

- The all-scan smoke script now supports container execution with
  `--container IMAGE`, always pulls the selected image, streams `--v`/`--vv`/
  `--vvv`, and uses separate long timeouts for endpoint and artifact scans.
- Issue #1331 assigns deterministic, asset-scoped evidence and finding
  identities in the canonical result before JSON, JSONL, Nuclei, and CBOM
  projection; repeated identical observations remain distinct instead of
  crashing or being silently merged.
- Issue #1333 resolves OID, NIST category, classical strength, and explicit
  classification status once at canonical result finalization.
- Issue #1332 promotes IKE exchange mode, transport, parser state, and bounded
  probe provenance into the canonical evidence graph.
- Issue #1330 gives logical assets stable `qr-asset` identities and gives each
  scan execution a readable, run-unique `qr-scan` identifier.

### Fixed

- DNS reports separate controls assessed from credit earned and identify
  unresolved checks and inapplicable DANE checks. The [DNSSEC guide](docs/concepts/dnssec.md#from-dns-query-to-pdf)
  traces the report back to individual answers (#2102).
- TLS JSON reloads directly into `ScanResult`. The renderer no longer adds
  the undeclared `tls13_ciphersuites` array. Rich and JSONL still report
  each suite from its recorded evidence (#2055).
- Public X.509 certificates, fingerprints, issuer identifiers and occurrence
  references survive offline JSON replay. Wallet transport retains the
  presented chain. Bundles keep the 140-column findings CSV and add quoted
  public certificates in `evidence.csv` when captured (#2059).
- Bundle checks compare the ordered public chain and evidence CSV with
  `scan.json` even when the manifest matches an incomplete export (#1409).
- Verified SMTP connections report the negotiated NIST category, including
  classical zero, separately from the issuer signature and inventory. A single
  connection leaves the endpoint's best offer and floor unknown (#2053).
- Rebuilding a CBOM from saved scan JSON preserves certificate assets,
  their links and the findings that cite them (#2048).
- Missing required STARTTLS produces an adverse, ungraded SMTP result
  (#2049). Issuer signature warnings cite the observed peer certificate
  alongside the negotiation (#2050).
- SARIF reports link mapped rules and results to the same CWE entries so
  DefectDojo retains the assigned weaknesses on import (#889).
- Bitcoin and Litecoin reports distinguish the transactions examined on one
  page from the address's confirmed output totals and balance (#950).
- CBOMs retain TLS cipher observations on the protocol when a suite is split
  into its constituent algorithms. Each occurrence keeps the suite name,
  evidence ID and recorded runtime (#1988).
- Prisma CSV descriptions retain the reason for a limited or missing QuScore
  when importers discard the extra QuReddy columns (#1650).
- Native JSONL summaries retain recorded attempt counts, including zero,
  when the scan has no elapsed time measurement (#600).
- Postmaster findings show the same first eight daily measurements as the
  assessment, including dates, filters and measured zeros (#1576).
- DNS and email CBOMs inventory SHA-256 and SHA-512 when declared by TLSA
  records. Each hash links to its source observation independently of any
  SMTP certificate check.
- HTML and PDF show measured DNS policy units, collector limitations and
  distinct signature observations. DNS CBOMs carry each control explanation
  with its evidence reference.
- Nuclei exports use the finding hash as `matcher-name` so DefectDojo can
  distinguish findings across runtimes, ports and certificate files. Algorithm,
  protocol and group values remain in `extracted-results`.

## [0.15.24] - 2027-01-02

### Changed

- TLS assessments name the confirmed TLS 1.0 and TLS 1.1 offers. Mixed
  handshakes retain the hybrid key exchange recommendation (#2087).
- TLS reports lead with CWE counts and list every observed TLS version
  on the right. PDF and HTML separate the scored offer from the inventory
  and identify the scanner that contributed to the BreachSAFE Score.
- A+ certificate reports name the public key and issuer signature algorithms.
  HTML and PDF highlight High and Critical severity in red and Quantum
  Vulnerable readiness in orange (#2132).
- The [TLS policy examples](docs/samples/tls/policy/captures.json) compare
  three policies using recorded CLI results (#2130).

### Fixed

- TLS 1.3 suite probes reuse a confirmed key exchange. Rich and JSONL mark
  generic handshake failures as inconclusive and link any successful
  negotiation of the same suite on that endpoint and runtime (#2067).
- Offline certificate scans retain end-entity certificates with an empty
  subject and a critical subject alternative name (SAN). Rich and CycloneDX
  use the SAN to label the certificate.
- IKE reports regenerated from saved JSON preserve the original scanner
  and OpenSSL tool roles in the CycloneDX inventory (#2132).

## [0.15.23] - 2027-01-01

### Added

- IKE evidence and CBOM metadata record the count and lengths of Vendor ID
  payloads. QuReddy redacts the corresponding tool output before saving
  excerpts or computing digests (#563, #2127).

### Fixed

- SSH inventories include OIDs for AES-128-CBC, AES-192-CBC and AES-256-CBC.
  CBOM guidance identifies their confidentiality role and the integrity role
  of HMAC-SHA2-256 and HMAC-SHA2-512, including the OpenSSH encrypt-then-MAC
  variants. Evidence preserves the offered names and status (#1838, #2125).

## [0.15.22] - 2027-01-01

### Added

- `scan tls --legacy PATH` selects OpenSSL 1.0.2u for compatibility checks.
  Pass `--openssl PATH` independently to select the primary OpenSSL 3.5 runtime.
  Each flag takes priority over its environment variable.

### Fixed

- Offline certificate scans honor `QUREDDY_OPENSSL` when `--openssl` is absent.
  Invalid overrides stop the scan before certificate parsing (#2014).

## [0.15.21] - 2027-01-01

### Changed

- BreachSAFE rates a standalone IKEv2 selection of ECDH-P-256 (group 19)
  High while NIST deprecates its use for new key establishment. The
  [catalog policy](docs/reference/crypto-registry.md#4-check-a-catalog-or-probe-plan-offline)
  preserves the NIST status, CWE-327 mapping and IKE exposure score.

## [0.15.20] - 2027-01-01

### Added

- TLS 1.3 inventories resolve the five suites in RFC 9846 to IANA codes,
  encryption algorithms and hashes. IKEv2 reports include object identifiers
  for recognized pseudorandom functions and explicitly sized AES transforms
  ([#1838](https://github.com/BreachSAFE/qureddy/issues/1838),
  [#2123](https://github.com/BreachSAFE/qureddy/pull/2123)).

## [0.15.19] - 2027-01-01

### Fixed

- Native IKE uses the executable selected by `QUREDDY_OPENSSL` throughout
  collection. QuReddy checks the executable and its linked library before
  contacting the gateway. An invalid local runtime returns exit code 3
  with zero attempts. Offline session files remain independent of OpenSSL.
- The Linux AMD64 and ARM64 images bundle OpenSSL 3.5.10.

## [0.15.18] - 2026-12-31

### Fixed

- Native IKEv2 selections now reach the findings, CBOM and Nuclei reports.
  A selected additional exchange stays linked to its original attempt.
  QuReddy leaves readiness open until the completed exchange is known.
- The CBOM reads NIST guidance from the bundled BreachSAFE registry for
  each operation at scan completion. It includes the named curve OID,
  the applicable timelines and their citations.
- Selected standalone classical IKE groups receive CWE-327 under the
  long-term confidentiality policy. A deprecated or disallowed selection
  gets the more specific NIST finding once. Offers alone receive neither
  finding.

## [0.15.17] - 2026-12-31

### Added

- `scan ike` runs a native IKEv2 pass beside ike-scan. It offers each key
  exchange group, follows the group an `INVALID_KE_PAYLOAD` reply names and
  records the suite the gateway selected. A gateway that accepts one group
  and stays silent to ike-scan's fixed proposal now reports `completed`.
  The report states whether the gateway selected an RFC 9370 additional key
  exchange and whether it advertised RFC 9242 `IKE_INTERMEDIATE`.
  Set `QUREDDY_NATIVE_IKE=0` to run ike-scan alone.

## [0.15.16] - 2026-12-31

### Changed

- QuReddy ships a local [crypto registry](src/qureddy/data/breachsafe-crypto-registry.json)
  with 113 algorithm identities and 143 entries across nine protocol families.
  The CLI and Docker image use the same snapshot offline. Maintainers can
  verify a signed update with `just catalog-build` before packaging it.
- CycloneDX reports link hybrid SSH and TLS exchanges to their component
  algorithms. SSH also records the exchange hash. DNSSEC, DANE and email
  reports use the same registry to identify signatures and digests.

### Fixed

- IKE reports identify the curve and classical security level for ECP groups.
  For example, group 20 now appears as ECDH with P-384 in the CBOM.
- STARTTLS coverage credit requires a completed TLS 1.3 session. An offered
  TLS version alone leaves the negotiation unconfirmed.

## [0.15.15] - 2026-12-30

### Added

- [IKE reports](docs/scans/ike.md) show the reply, transport and evidence ID
  for each IKEv1 Main Mode, IKEv1 Aggressive Mode and IKEv2 attempt.
  `--verify-main` checks the selected Main Mode policy against a local sender capture.
- QuReddy can read matching strongSwan sessions on the scanning client.
  Use `--no-local-sessions` for discovery alone or [review saved sessions](docs/scans/ike.md#81-review-strongswan-sessions-offline)
  with `--strongswan-log`. Reports separate IKE setup from ESP traffic protection.

### Changed

- [IKE exposure](docs/reports/quscore-methods.md#7-ike-exposure) uses
  `ike-exposure-v2` and scope `ike_exposure`. A valid reply scores **600 C**,
  a weak IKEv2 transform **450 D** and confirmed IKEv1 **300 F**.
  The lowest applicable score counts once. Silence alone stays unscored.
- The CBOM keys attempts by mode, transport and attempt number. Nuclei
  findings carry evidence IDs. Only the finding cited by the score carries
  that grade into the export.

### Fixed

- An IKEv2 cookie challenge or key exchange mismatch now produces
  `notified`. A three-mode rejection requires a rejection for each mode.
  A Main Mode transform requires a matching sender proposal to count as selected.
- Offline review accepts completed strongSwan sessions with a pre-shared
  key and certificate requests that precede the opening exchange. Reports
  keep [both versions](docs/scans/ike.md#82-compare-two-tunnels-in-kryptonite)
  when a scan includes IKEv1 and IKEv2.

## [0.15.14] - 2026-12-30

### Added

- DNS and email lookups can use a temporary Unbound validator. DNS reports
  trace mail routes to DNSSEC keys, signatures and TLSA associations (#2095).
- The [DNS security masterclass](docs/masterclasses/dns-security.md)
  follows a gateway change through public DNS records, a signed lab and
  the evidence behind each score.

### Changed

- Partial DNS assessments show a provisional QuScore and list unresolved
  controls. Complete assessments include a letter grade. Rich, HTML, PDF
  and CycloneDX reports link policy decisions to the supporting records.

### Fixed

- DNS and email scans flag SPF policies that authorize every sender before
  a trailing hard fail. DNS exports include the finding in Nuclei JSONL.
- DANE reports distinguish authenticated TLSA publication from a match
  against the key a gateway presents during an SMTP connection.

## [0.15.13] - 2026-12-29

### Changed

- Email reports use distinct messages for plaintext delivery, failed STARTTLS
  and unavailable STARTTLS. MTA-STS findings include guidance for mail
  exchangers outside the published policy (#2087).
- Email and wallet reports use the same registry for finding guidance
  and CWE references (#2088).
- The scoring guide includes measured TLS reports and compares rejected
  strongSwan proposals with a confirmed IKEv1 response. Docker examples
  follow the latest published image (#2090).

## [0.15.12] - 2026-12-29

### Added

- Use `--theme black` for dark HTML and PDF reports. White remains the default.
- Confirmed IKEv1 support earns the minimum QuScore of 300 (F). The report
  cites RFC 9395 §3. A rejected proposal alone leaves the score ungraded.

### Changed

- HTML and PDF share the Quantum Threat Exposure Report layout across
  scanners. Both show the protocol beside the target, distinguish warnings
  from errors and color the score by grade. Endpoint filenames include the
  host, port and UTC completion time.
- TLS reports link scored factors, signatures, chain verification and name
  checks to their evidence. Executive reports omit raw PEM text. The CBOM
  and certificate bundle retain the public certificates.
- TLS QuScore deducts 20 points for deprecated protocols, 35 for weak
  ciphers and 25 for obsolete TLS 1.2 key exchange. Each category counts
  once per endpoint. The [score breakdown](docs/reports/quscore-methods.md#what-costs-points)
  links each deduction to evidence. Rescan endpoints whose saved scores
  used earlier weights before strict validation.
- A separate TLS 1.3 handshake that confirms classical fallback alongside
  a hybrid or post-quantum exchange costs 30 points once and caps the
  grade at B.

### Fixed

- TLS recommendations now agree across Rich, JSON, JSONL, CBOM, HTML and
  PDF. When TLS 1.3 already works with X25519 alone, the report recommends
  enabling X25519MLKEM768. It recommends restricting fallback only when
  confirmed. Failed certificate checks take priority.
- HTML and PDF use the converter installed for this QuReddy version.
  A copy on PATH cannot override it. From a checkout, run `just report-tools`
  before exporting documents. The Docker image includes the converter.

## [0.15.11] - 2026-12-28

### Changed

- TLS QuScore v2 grades one observed path and records the endpoint leaf
  separately. Only findings citing that path receive its grade. Native
  JSON now uses `qureddy.scan.v2` with signed factors, a ceiling and a
  status of `assessed`, `limited` or `provisional`. TLS adds B+ at 690,
  removes the sweep bonus and reaches 820. RSA and ECDSA credit still
  requires the verified signing key.

### Fixed

- TLS keeps a negotiated group with no assigned weight ahead of a legacy
  offer. Classical-only exchanges stay in the evidence and out of
  `pq_groups_accepted`.
- All twelve SLH-DSA issuer variants receive their configured points.
  A certificate with an unknown role earns no leaf credit, even when
  the server sends the issuer alongside it.
- Reassigning evidence IDs preserves score factors during strict JSON
  replay. Local cipher enumeration failures report incomplete coverage.
- HTML and PDF retain endpoint recommendations on provisional reports.

## [0.15.10] - 2026-12-28

### Fixed

- A STARTTLS endpoint can earn the full TLS sweep bonus when the primary
  runtime confirms TLS 1.3 and rejects all three earlier TLS versions, even
  if the optional legacy helper lacks that upgrade mode. Missing probes,
  timeouts and contradictory results still block this exception.
- TLS QuScore uses the key that verifies the leaf signature to award RSA
  and ECDSA points. An unknown issuer size earns zero points. Grade
  descriptions no longer infer protocol support from a letter (#2058).
- SSH grading requires a classified exchange in the server’s successful
  offers. TLS and SSH reports check point values and evidence references
  when reloaded.

### Documentation

- Compare [three PostgreSQL configurations](docs/reference/starttls-profiles.md#32-postgresql-comparison)
  on the same listener. The [illustrated scores](docs/diagrams/README.md#quscore-examples)
  link each example to the observations and point values behind it.

## [0.15.9] - 2026-12-28

### Changed

- `scan image` now allows 300 seconds by default for Theia to inspect
  container layers, up from 120. `scan dir` keeps its 120-second default.
  Both commands accept `--timeout` from 1 to 300 seconds.

### Documentation

- Follow all nine scan commands from input to report in the
  [architecture guide](docs/masterclasses/architecture.md). Compare nine
  [sample reports](tests/artifacts/reports/) from the same email delivery.

## [0.15.8] - 2026-12-27

### Fixed

- Nuclei and JSONL exports no longer add the `pqc` tag to every finding.
  Both formats retain the scanner name and finding type. Nuclei also retains
  the `BreachSAFE` and `QuReddy` tags.

## [0.15.7] - 2026-12-27

### Fixed

- Findings now include the registry's references alongside scanner citations.
  Exports preserve their order and remove duplicate links. DNS and email keep
  their scanner-specific wording ([#2071](https://github.com/BreachSAFE/qureddy/issues/2071)).
- Certificate, TLS, SSH, IKE and wallet findings retain observed details when
  the registry adds a description and remediation. Reloading a saved report
  no longer repeats the guidance ([#2072](https://github.com/BreachSAFE/qureddy/pull/2072)).

## [0.15.6] - 2026-12-26

### Changed

- CBOM writers share one path for TLS suite components and preserve the
  original names of unrecognized suites (#1909, #1537, #1538).
- XMPP connection arguments and legacy coverage reports now use one rule for
  deciding when the server name requires `-xmpphost` (#1978).
- TLS uses the shared file logging policy. TLS, SSH and IKE use the same
  formatter to build and validate endpoint locators (#1905, #1908).

### Fixed

- Ethereum account evidence preserves the exact nonce and balance in wei,
  including changes below the displayed ETH precision (#2038).
- TLS attempt totals count timed-out sweeps and exclude coverage gaps
  regardless of the order in which evidence is merged (#1977).
- Wallet HTTP evidence distinguishes error responses from unanswered requests.
  Recorded status codes now contribute to the evidence identity (#2027).
- TLS reports recognize both OpenSSL spellings of suite `0x00,0x16`. The CBOM
  lists one suite per protocol version and retains both runtime observations (#2025).
- TLS scoring uses stable evidence IDs to break ties. Repeated observations now
  retain the same citations and deterministic CBOM digest (#2023).
- TLS reports keep explicitly skipped legacy OpenSSL coverage visible without
  listing the unchecked runtime as a missing dependency (#2032).
- SARIF results keep their own certificate details and protocol versions.
  Reordering findings no longer changes the shared rule description (#2012).
- CBOMs keep signature strength and transition guidance tied to the verified
  signer size when certificates share a signature algorithm, regardless of
  PEM order (#2039).
- Findings backed only by unobserved checks keep `not_observed` and omit
  algorithm strength and NIST level across reports (#2006).
- Bitcoin and Litecoin ledger evidence includes the measured value. Different
  transaction counts, output counts and balances on the same address have
  distinct evidence IDs (#2028, #2031).
- Wallet reports use Schnorr for Taproot and ECDSA for P2PKH. Only signing
  observations and their findings carry the signing algorithm and strength (#2007).
- Wallet CBOMs omit address hashes when the witness program does not
  identify a supported script (#2010).

## [0.15.5] - 2026-12-26

### Fixed

- TLS, certificate and capability checks require OpenSSL 3.5.x LTS with
  both the executable and linked library at 3.5.8 or later. Older builds
  return exit code 3. The isolated 1.0.2u helper is unchanged (#906).
- CBOMs retain each runtime's verdict and evidence on the endpoint when
  a TLS protocol was not offered (#2000).
- SARIF reports distinguish DKIM verification outcomes from signing policy
  violations and keep each signature's details on its own result (#1996, #1997).
- CBOM expiry findings and verdicts identify the cited certificate even
  when multiple certificates share a signature algorithm (#1999).
- `scan tls --help` lists both OpenSSL environment variables and explains
  when command-line options override them (#870).
- Certificate evidence and finding IDs stay with their certificate when
  PEM blocks are reordered. Existing IDs can change once on upgrade (#1998).

## [0.15.4] - 2026-12-26

### Fixed

- TLS warnings identify when the operator skips the OpenSSL 1.0.2u check.
  Failed connections no longer trigger a request to install the helper (#870).

## [0.15.3] - 2026-12-26

### Fixed

- Certificate scans keep valid results when files with the same name in
  different directories or multiple PEM blocks in one file fail to parse (#1982).
- Wallet certificate requests now honor the scan's per-probe timeout.
  HTTP evidence records the timeout used for the request (#1003).
- CycloneDX preserves the factors behind a primary QuScore and links each
  cited contribution to its evidence in the same report (#1649).
- TLS scores now include `scope: "endpoint"` in JSON and JSONL, matching
  the scope already reported in Nuclei and CycloneDX (#1648).
- Offline certificate reports identify the file or directory instead of
  reporting a connection to `offline:443`. The source identity digest stays
  the same. Readable asset IDs and derived finding hashes change once
  when switching to path-based identifiers (#1648, #1649, #1651).
- OCSF exports keep confidence in the existing enrichment. The extra
  top-level `confidence_id` caused both finding classes to fail base-schema
  validation. The lifecycle field remains `status_id` (#1627, #1632).

## [0.15.2] - 2026-12-26

### Fixed

- TLS reports distinguish unsupported STARTTLS options on the OpenSSL 1.0.2
  helper from timeouts. A missing or skipped helper no longer earns a clean
  legacy bonus on STARTTLS. The primary runtime still runs (#941, #870).
- TLS reports include elapsed time for each attempted legacy protocol sweep.
  Each runtime's sweep counts once, regardless of how many ciphers it accepted
  or whether it timed out (#1117).
- TLS and STARTTLS reports now apply the same subject key usage checks as
  offline PEM reports. A usage conflict links to the certificate that
  declares it, including in the CBOM (#1462).
- IKE reports preserve Main Mode policy selections and separate rejections
  in a mixed run. Each observation carries its own confidence across Rich,
  JSON, JSONL and CBOM (#1106, #1107).
- Offline PEM reports use each certificate's recorded role. CBOM annotations
  for weak signatures and incompatible key usage point to the certificate
  identified by the evidence, even when certificates share an algorithm (#890, #1462).
- Wallet reports use the address as entered for Ethereum checksum evidence.
  The collector and direct API share a single list of wallet schemes and
  reject mismatched protocols before lookup (#1005, #1012).
- Wallet lookups reject invalid account statistics and impossible balances,
  keep valid partial results and return exit 2 when every attempted lookup
  fails (#1010, #1011, #1453).
- QuScore requires a recorded leaf certificate and its evidence ID before
  awarding signature points. An algorithm label alone earns none (#1450).
- When an SMTP peer check fails without enough data for a transport grade,
  the report names the failure and keeps the DNS score separate (#1665).
- TLS protocol credit follows the negotiated version regardless of evidence
  order. Duplicate observations cannot change a version's penalty. Missing
  leaf signatures remain explicit even on zero-point protocols (#1450, #1452).
- TLS reports and certificate bundles use the recorded wire positions when
  evidence arrives out of order. The display keeps the leaf last (#890).
- Email reports retain a single ungraded SMTP session when publisher policy
  earns the primary grade. Finding exports identify the separate DNS assessment.
  Policy grades exclude SMTP transport and message signatures ([#1665](https://github.com/BreachSAFE/qureddy/issues/1665)).

## [0.15.1] - 2026-12-26

### Fixed

- DNS and email verify NSEC3 Opt-Out proofs for direct children using
  authenticated parent keys. Incomplete proofs stay indeterminate. A proven
  insecure path earns zero authenticated DANE points (#1859).
- Email policy checks with unresolved evidence show a provisional subtotal
  and possible range even within a single rating band. SMTP and message
  scores remain separate (#1665).
- DNS and email follow a returned TLSA alias to the final answer or denial
  and retain the original mail exchanger and shortest positive TTL (#1865).
- DNSSEC reports link specific validation failures to the affected question.
  Coverage separates unresolved replies from failed lookups and counts DS
  queries (#1669, #1859).
- Inherited DMARC policy keeps failed author queries in the evidence. A
  missing alias destination no longer makes an existing sender name appear
  absent (#1670, [#1968](https://github.com/BreachSAFE/qureddy/pull/1968)).

## [0.15.0] - 2026-12-26

### Added

- Scan summaries link signing methods to evidence and report future quantum
  forgery risk independently of traffic confidentiality. Rich compares distinct
  signing methods. JSONL, SARIF and CBOM preserve the observations (#1961).
- `scan dns` reports direct mail policy and CAA with redacted evidence.
  A complete assessment earns a `dns-policy-v1` QuScore. Partial reports
  identify unresolved controls and retain measured units (#1724, #1674).
- DNS accepts the shared output formats, repeated `--format` and
  `--output-dir`. Reports retain observations even when there are no findings.

### Fixed

- A single certificate receives a role-specific grade for its subject key,
  issuer signature, permitted use and validity. Directories and bundles keep
  the individual observations. The scan group help lists which commands can
  produce a grade. Rebuild the document converter for the certificate scope
  and limitation on HTML and PDF cards (#1448, #1957).
- SARIF and OCSF link each email finding and assessment to its delivery or
  domain. SARIF also identifies which delivery supplied the run grade
  (#1651, #1652).
- Email HTML, PDF and Rich delivery tables keep a provisional numeric
  score when the letter is unresolved. Document cards identify the scope
  and assessment status. Native users should rebuild the
  [document converter](third_party/breachsafe-pdf/README.md#build-and-run)
  with this checkout (#1952).
- The bundle validator checks grades against their evidence and compares JSON,
  JSONL, Markdown, Rich and CBOM scores by scope. A valid manifest alone cannot
  hide a contradictory grade. Reports with no observed cryptography can omit
  that empty section (#1463, #1455).

## [0.14.1] - 2026-12-26

### Fixed

- Docker includes the tools for HTML and PDF reports. Repeat `--format` and
  use `-o reports/` to save the selected formats from one scan. HTML and PDF
  share the same CBOM and scan ID. See #1942 and #1943.
- A Critical DNSSEC finding now supplies the email summary's next action.
  Unavailable lookups still count as gaps in coverage (#1948).
- A saved route with an unavailable TLSA association keeps a provisional
  subtotal when a peer match could change the letter (#1944).
- Inherited DMARC policy now accounts for test mode before comparing
  possible requests. The grade reflects only reachable scores (#1947).
- SMTP certificate outcomes and separate deliveries on the same domain
  have distinct import keys in Nuclei and Prisma. Existing importers may
  see a one-time change to those keys (#1945, #1946).

## [0.14.0] - 2026-12-26

### Added

- Check a single SMTP server with `qureddy scan email HOST:PORT`. QuReddy
  verifies STARTTLS or implicit TLS and reports a transport QuScore for
  that connection. It never signs in, sends mail or retries in plaintext.
- Use `smtp://HOST` for STARTTLS on port 587 or `smtps://HOST` for implicit TLS
  on port 465. An explicit port overrides the default. Bare domains still
  select DNS policy. A failed connection returns exit 2 without a grade (#1940).

### Fixed

- Email reports preserve the SMTP mode and the reason a connection failed.
  Live sessions no longer appear as saved transport in CBOM, HTML or PDF.
- A saved policy assessment records unresolved MTA-STS retrieval, unknown
  MX applicability and ambiguous inherited DMARC policy. An omitted fetch
  does not count as a failed check (#1670).
- Mail DNS checks distinguish positive TLSA answers from negative responses
  and separate the domain's DNSSEC verdicts from hosted MX routes (#1667).

## [0.13.5] - 2026-12-25

### Fixed

- DANE scores and CSV cite the failing MX or TLSA answer even when a healthy
  backup exists. A lookup failure alone remains unassessed (#1932).
- Nuclei template IDs and Prisma policy names distinguish message format and
  DANE outcomes. Existing imports may see a one-time identity change (#1933).
- Inherited DMARC aggregate and failure reporting findings identify the policy
  publisher first and retain the child lookups (#1934).
- Receipt imports reject conflicting key sizes or types for the same DKIM
  fingerprint across deliveries before scoring or CBOM export (#1935).

## [0.13.4] - 2026-12-25

### Fixed

- Docker images now use Debian’s trusted CA bundle for Python TLS clients.
  This restores HTTPS verification for MTA-STS policies and BIMI logos.
  The image build fails if the CLI user cannot load any trusted CAs.
  See [#1936](https://github.com/BreachSAFE/qureddy/issues/1936).

## [0.13.3] - 2026-12-25

### Fixed

- Mail domain inputs accept the same host in bare form or as a host-only
  HTTP(S) URL. Trusted DNS lookups accept complete TXT alias chains, including
  delegated MTA-STS policies.
- A [trusted local validator](docs/reference/email-profiles.md#use-a-trusted-dns-validator)
  can now validate ordinary mail domains and hosted MX routes for both
  `scan dns` and `scan email`. Reports distinguish a proven unsigned
  delegation from a missing trust verdict. See #1859, #1669, #1865 and #1667.

## [0.13.2] - 2026-12-25

### Added

- `scan dns DOMAIN` and `scan email DOMAIN` now share MX and SMTP TLSA
  lookups through the system resolver, including third-party mail hosts.
  Plain DNS leaves DNSSEC trust indeterminate. See
  [mail domain DNS](docs/reference/cli/dns.md#mail-domain-dns) and #1865.
- For domains with an eligible mail route and a valid MTA-STS indicator,
  `scan email` retrieves the published policy over verified HTTPS. The
  report distinguishes retrieval from SMTP delivery. See #1675.

### Fixed

- OCSF keeps the finding hash, evidence links and every assigned CWE
  (#1921, #1922). Findings without a CWE use Detection Finding 2004 even
  on endpoints with ports. SARIF and OCSF retain supplied CVSS scores and
  metrics independently (#1923).
- #1914 keeps the shared SARIF DNSSEC rule independent of the first DNS
  question. SARIF and OCSF now expose each finding's subtype alongside its
  identity and evidence links.
- [ARC findings](https://github.com/BreachSAFE/qureddy/issues/1920) retain
  message and seal signature methods for every set. The CBOM shares one
  algorithm component across ARC and DKIM and keeps key sizes on the
  signatures for which a matching key was available.

## [0.13.1] - 2026-12-25

### Fixed

- [Multi-delivery reports](https://github.com/BreachSAFE/qureddy/issues/1911)
  reject an incomplete score index on replay. A DKIM finding keeps the
  message score when its signing key comes from the shared domain.
- [DANE findings](https://github.com/BreachSAFE/qureddy/issues/1912) cite
  the route with the missing association in the score and CSV, even when
  another mail exchanger has a valid TLSA record.
- [DMARC findings](https://github.com/BreachSAFE/qureddy/issues/1913)
  retain the exact questions used to select a policy and keep aggregate
  and failure report authorizations separate.
- [DANE publication](https://github.com/BreachSAFE/qureddy/issues/1667)
  keeps certificate and public key digests separate from the DNS answer
  fingerprint. Scoring requires a usable association on each linked route.
- [MTA-STS](https://github.com/BreachSAFE/qureddy/issues/1675) checks the
  HTTPS policy media type and distinguishes certificate, redirect and
  content failures when correlating findings.
- [Email policy grades](https://github.com/BreachSAFE/qureddy/issues/1670)
  account for scores that could fall when a check completes. Flat exports
  retain the provisional subtotal and unresolved control codes.
- [Email assessments](https://github.com/BreachSAFE/qureddy/issues/1665)
  identify unmeasured SMTP transport alongside message and policy scores.
- [DNS and email](https://github.com/BreachSAFE/qureddy/issues/1669) link
  reported DNSSEC failures to the affected question. Configured mail zones
  can delegate validation to a trusted loopback DNS-over-TLS resolver.
  Failed TLS connections leave the lookup unavailable.
- [#1903](https://github.com/BreachSAFE/qureddy/pull/1903) separates
  [DNSSEC evidence](https://github.com/BreachSAFE/qureddy/issues/1859),
  SMTP DANE publication and local MTA-STS retrieval. Email reports keep a
  provisional subtotal when unresolved checks could change the grade.
  [OCSF assessments](https://github.com/BreachSAFE/qureddy/issues/1651)
  retain the direction and bounds of a provisional QuScore.
  Include class 2004 in OCSF filters for mail and DNS observations without
  a mapped CWE. Hostnames, IP addresses and ports use observable IDs 1, 2 and 11.
- Live DKIM and ARC findings now cite their signing-key lookups and retain
  the message QuScore. OCSF events carry the ordered evidence IDs.
- DNS and email reports now export `dns.rrset_sha256` for positive answers,
  including in email CBOMs. Negative responses and errors omit the digest.
  Earlier reports without a positive answer digest cannot be replayed as
  the new `ScanResult`. Saved DNS input files are unchanged.

## [0.13.0] - 2026-12-25

### Added

- Use `qureddy scan dns` to inspect saved DNS records or query a
  [configured local mail zone](docs/reference/cli/dns.md#local-mail-dns).
  Email policy and inbox reports now collect MX and applicable SMTP TLSA
  records from that same loopback service.
- Verify direct positive DNS answers with a pinned zone key. The report
  distinguishes signature checks from delegation-chain validation.
  General mail policy lookups still use TXT records only.

### Fixed

- [PR #1757](https://github.com/BreachSAFE/qureddy/pull/1757) keeps incomplete
  SMTP route evidence unassessed, separates provider and delivery scores,
  and links DMARC reports to their own authorizations.
- Use the same recipient MX and TLSA evidence for DANE points and CSV.
  Reject saved signature times that contradict the observation timestamp.
- Cancelling bundle publication restores the previous run. QuReddy checks the
  previous manifest before retiring an unselected certificate or report
  ([#1522](https://github.com/BreachSAFE/qureddy/issues/1522)).
- Output bundles now include the selected PDF or HTML and its digest. Failed
  conversions preserve the previous bundle (#1522).
- The email report checker compares SARIF, OCSF and JSONL assessments with the
  canonical saved delivery (#1654).

## [0.12.1] - 2026-12-25

### Added

- Explore [offline examples](tests/artifacts/README.md) in the Docker image
  under `/tests/artifacts`. Try a signed message, two ARC seals, mail profiles
  and a certificate chain. Compare nine reports from one recorded delivery.
- Run `scripts/package-examples.sh` with a local image to package the examples
  and two fresh, validated runs. See the [Docker guide](docs/getting-started/docker.md).
- Follow the [email security masterclass](docs/masterclasses/email-security.md)
  from a verified message to its cryptographic inventory.

### Fixed

- Keep the primary email grade and a separate DNS policy grade consistent
  in the scan summary, CBOM, HTML and PDF. CSV retains measured contributions
  in its existing 140 columns. Scoring weights remain unchanged.
- Show the correct example paths in CLI help for Docker and source checkouts.

## [0.12.0] - 2026-12-25

### Added

- `qureddy scan email example.org` and `qureddy scan example.org` now check
  published mail policy via DNS when no message or profile is supplied.
  [Issue #1658](https://github.com/BreachSAFE/qureddy/issues/1658) tracks
  live policy support. File input and `--offline` remain local.
- Domain and inbox checks now look up the [default BIMI assertion](docs/reference/email-profiles.md)
  and can retrieve one public HTTPS logo for static SVG Tiny PS checks.
  Branding does not affect QuScore.
- DKIM findings identify prohibited RSA-SHA1 and short RSA keys separately.
  DMARC monitoring and testing raise a medium warning. Reports distinguish
  aggregate and failure destinations.
- `qureddy scan email example.org --inbox imaps://mail.example.org:993`
  collects one matching original from a dedicated inbox, retrieves DKIM
  and ARC keys through DNS and reports the message alongside the domain
  policy. [MailHog and IMAPS setup](docs/reference/email-profiles.md#collect-an-original-from-a-test-inbox).
- [Email QuScore v2](docs/reports/quscore-methods.md#4-email) separates publisher controls,
  message signing, transport and provider measurements. Confirmed zero points
  now produce a numeric result. Unverified declarations remain provisional.
- Email policy and signature checks can use a loopback DNS server for
  configured `.test` domains. See the [local DNS setup](docs/reference/email-profiles.md#collect-an-original-from-a-test-inbox).
- Saved messages now report deprecated MD5 declarations in signed MIME and
  summarize relay protocol claims separately from measured SMTP transport.
- Standalone email files report unusable authors, NULs in headers, malformed
  DKIM signatures, overlong header lines and binary content indicators.
  An examined unsigned message raises a medium finding. Saved Null MX
  policies mark inbound delivery controls as inapplicable.
- [Email profiles](docs/reference/email-profiles.md) select saved evidence
  by domain. Review individual delivery grades, recorded mail policies,
  Microsoft receiver exports and offline ARC verification in
  [PR #1655](https://github.com/BreachSAFE/qureddy/pull/1655).
  [Issue #1638](https://github.com/BreachSAFE/qureddy/issues/1638) tracks
  how QuScore distinguishes message, transport and provider evidence.
- Export findings with `--format sarif` for SARIF 2.1.0 or `--format ocsf`
  for OCSF 1.6.0 (#1630).

### Fixed

- Let the container’s non-root user read the bundled email samples (#1635).
- Keep piped messages bound to mailboxes containing a slash, even when a file
  has the same name. Use `./` to select that file explicitly (#1619).
- Validate reporting mailboxes and the full TLS reporting URI before reducing
  HTTPS destinations to their public origins. Invalid destinations leave
  existing reports untouched (#1580).
- Keep a saved message’s DKIM results visible alongside the SMTP hop, including
  mixed outcomes, unsigned mail and unexamined messages (#1641, #1642).
- Check the signing method and key together when determining DKIM body
  coverage, including when two signatures share a key (#1640).
- Recognize registered FFDHE groups and supported elliptic curve names
  consistently in saved SMTP session evidence (#1611).
- Reject mismatched evidence, importer identities and summary fields in the
  offline email report checks. Name the damaged report when JSONL metadata
  or coverage is malformed (#1593).

## [0.11.7] - 2026-12-24

### Added

- Read a saved delivery, Google Postmaster export, `.eml` file or piped mail
  with `scan email` or `--email`. Use `--dkim-key` with a saved TXT response
  for an offline RSA-SHA256 check. Headers alone remain unverified.

### Fixed

- Keep piped messages bound to the requested domain even when a file has the
  same name. Preserve the original output on input or conversion errors.
- Distinguish DKIM verdicts, SMTP outcomes and Postmaster compliance changes
  in finding identities, Prisma CSV and Nuclei exports. Earlier imports can
  have different hashes. Email CSV now uses the domain asset for
  `Cloud Account Id` and keeps the execution identifier in `scan_id`.
- Keep single deliveries ungraded. Reject inconsistent email HTML and PDF
  headers before writing reports. PDF checks require Poppler’s `pdftotext`.

## [0.11.6] - 2026-12-24

### Added

- Issue #113: `--format csv` outputs Prisma CSPM CSV for ArcherySec import with
  QuScore, rule_id, CWE, and readiness embedded in the Description suffix.

## [0.11.5] - 2026-12-24

### Fixed

- Issue #1464: timed-out legacy protocol sweeps no longer produce false-positive
  "not offered" hardening findings. NOT_TESTABLE evidence remains correct.
- Issue #1457: CHANGELOG now includes 0.11.x release sections.

### Changed

- Issue #1554: scanner failure result construction consolidated into shared
  `build_failure_result()` builder.
- Issue #1553: CLI module consolidation (duplicated patterns extracted).

## [0.11.4] - 2026-12-24

### Fixed

- Issue #1518: SSH scanner reuses offered KEX evidence for weak finding instead
  of creating duplicate evidence records.

## [0.11.3] - 2026-12-24

### Changed

- Issue #1551, #1552: Rich output includes QuScore factor breakdown table for
  TLS and certificate scans.
- Issue #1550: PDF output uses atomic writes, validates output, supports BytesIO.

## [0.11.2] - 2026-12-23

### Fixed

- Issue #1516, #1548: SSH QuScore includes PQ hybrid KEX without NIST level.
- Issue #1545: SSH failure results include timing metadata.
- Issue #1514: unrecognized KEX produces UNKNOWN verdict, not classical-only.

## [0.11.1] - 2026-12-22

### Fixed

- Issue #1510: QuScore enabled for certificate-only scans.
- Issue #1512: TLS alert 10 (unexpected_message) treated as PQ group decline.
- Issue #1519: TLS 1.2 fallback when default ClientHello returns no certs.
- Issue #1525: atomic output preserves previous reports on failure.
- Issue #1531: SSH unrecognized KEX produces UNKNOWN verdict.
- Issue #1532: QuScore requires method field for discriminated union validation.

### Changed

- Issue #1511: SSH help clarifies KEXINIT-only scans cannot confirm PQ negotiation.

## [0.11.0] - 2026-12-21

### Added

- PDF and HTML output formats via `--format pdf` and `--format html`.
- Executive PDF reports via breachsafe-pdf binary.
- SSH QuScore scoring.

## [0.10.3] - 2026-12-20

### Changed

- Python 3.15 is the minimum for development, builds and CI. CI uses 3.15.3.
  The package audit now checks the installed wheel's own dependency directory
  and fails if it finds no audited dependencies.
- The five parser checks use Hypothesis on Python 3.15. The previous Atheris
  dependency had no compatible wheel. The new checks report examples tested
  and do not measure edge coverage.

## [0.10.2] - 2026-12-20

### Changed

- TLS reports distinguish direct and upgraded connections. Key exchange
  summaries show the primary handshake, best offer and lowest observed level.
- Offline certificate scans preserve certificates across a PEM bundle.
- IKE algorithm components are scoped to the observed protocol version.

### Fixed

- QuScore reserves A+ for a qualifying TLS 1.3 negotiation, an observed
  leaf certificate on the same endpoint and completed legacy protocol checks.
  Reports preserve the raw total and explain any cap.
- The certificate request can reuse a confirmed TLS group when a default
  connection cannot retrieve the leaf. This restores certificate evidence
  for servers that accept only ML-KEM-1024.
- Unsupported scans omit the TLS grade. Untested cipher suites earn no
  clean-cipher bonus. IDEA-CBC-SHA uses the same classification as the scanner.
- The version bump now updates the scanner row in Rich output and keeps
  container defaults in sync with the package.

### Added

- The [NIST category reference](docs/reports/quscore-methods.md#nist-categories-and-quscore)
  shows how two different TLS configurations produce the same summary.
- Run `just test-quscore` to replay the grade controls and write a JUnit report.

## [0.10.1] - 2026-12-20

### Fixed

- Rich, JSON and CBOM examples now match the 0.10.1 scanner version.

## [0.9.39] - 2026-12-20

### Added

- Inspect local PEM and DER certificates or directories with `qureddy scan cert`.
- Run `qureddy capabilities` to check the local OpenSSL runtime and supported
  groups without connecting to a target.

### Changed

- The container and local scan smoke script now use CPython 3.15.3. The Python
  package still supports 3.14.
- Image scans honor `QUREDDY_BLOCK_INTERNAL_TARGETS` before invoking Theia.
- IKE scans preserve failure details during subprocess shutdown.

### Known issue

- [#1433](https://github.com/BreachSAFE/qureddy/issues/1433) tracks a reported
  mismatch between finding scan IDs in `scan.jsonl` and the ID in `scan.json`.

## [0.9.38] - 2026-12-20

### Added

- Add NIST OSS-readiness evidence boundaries, bounded TLS 1.3 ciphersuite
  coverage, and CycloneDX 1.7 CBOM projection for TLS observations.
- Add CI secret/PII scanning and dependency updates for the GitHub Actions
  toolchain.

### Changed

- Make GHCR the canonical container registry and gate Docker Hub publication
  behind an explicit opt-in mirror setting.
- Preserve truthful offered-versus-negotiated SSH evidence and canonical
  identities across JSON, JSONL, Nuclei, and CBOM outputs.

## [0.9.37] - 2026-12-19

### Fixed

- Keep legacy TLS cipher fallback probes bounded and concurrent: up to five
  candidates run at once within a 120-second lane budget, with partial results
  retained and incomplete coverage reported honestly.
- Preserve IKE tool diagnostics and keep the diagnostic regression test portable
  across POSIX and Windows runners.

## [0.9.36] - 2026-12-19

### Changed

- The public `rich` format now uses the Rich4 terminal renderer; `rich4` remains
  a compatibility alias and `rich-do-not-use` preserves the previous renderer
  for rollback.
- Rich output compacts noisy offered and unavailable evidence by default while
  retaining full rows at `-vv` and `-vvv` verbosity.
- Added `--v`, `--vv`, and `--vvv` aliases alongside the existing verbosity
  flags.

### Fixed

- Kept STARTTLS identity fields consistent as `starttls_mode` across output
  rendering and documentation.

## [0.9.35] - 2026-12-12

### Fixed

- Make the Rich cryptographic inventory compact, runtime-aware, and high signal.
- Move the inventory before the verdict and remove misleading zero-suite counts.

## [0.9.34] - 2026-12-12

### Fixed

- Report actual OpenSSL runtime versions in TLS findings.
- Recover weak-cipher findings when a legacy OpenSSL broad cipher sweep fails
  client-side and individual compatibility probes are required.
- Keep verified macOS OpenSSL 1.0.2u runtimes in the Qureddy source tree and
  build the Linux container runtimes from pinned upstream source.

## [0.9.33] - 2026-12-08

### Fixed

- Relicense to PolyForm-Noncommercial-1.0.0 for stricter noncommercial protections.
- Update all SPDX headers and license metadata for REUSE.toml compliance.

## [0.9.32] - 2026-10-24

### Fixed

- Keep Markdown output free of diagnostic logs and give scan and CBOM
  projections stable dotted v3 identities, explicit empty values, JSON-safe
  scalar rendering, and safe field paths for untrusted text.
- Publish `--output-dir` bundles atomically with a hashed `manifest.json`,
  rollback on write failure, exit code 70 for publication failures, and no
  stale certificate artifact from a previous run.
- Make manual release dispatch build-only, require the signing verification job
  before TestPyPI publication, and run CI on every push to `main`.

## [0.9.31] - 2026-09-13

### Added

- Add `qureddy scan dir PATH` and `qureddy scan image NAME:TAG` for artifact
  discovery through the bundled, bounded Theia adapter. Each command emits
  Theia's validated CycloneDX CBOM unchanged and keeps diagnostics on stderr.
  The underlying adapter and container bundle landed in [PR #1026](https://github.com/BreachSAFE/qureddy/pull/1026).

## [0.9.30] - 2026-09-12

### Added

- Add the wallet scanner for public Bitcoin, Litecoin, and Ethereum addresses, using bounded
  indexer requests and the existing JSON, JSONL, Rich, and CycloneDX CBOM output contracts.
- Record wallet chain/address type, observed ledger data, public-key material, HTTP transcripts,
  and explicit unknown states without accepting or storing private keys.

## [0.9.24] - 2026-09-10

### Fixed

- Emit native CycloneDX 1.7 elliptic-curve and certificate relationship fields
  while preserving the pinned serializer compatibility aliases ([PR #962](https://github.com/BreachSAFE/qureddy/pull/962)).

## [0.9.23] - 2026-09-09

### Fixed

- Emit observed TLS named groups in CycloneDX 1.7 `tlsGroups` while retaining
  TLS legacy cipher suites in their protocol graph ([PR #899](https://github.com/BreachSAFE/qureddy/pull/899)).

## [0.9.22] - 2026-09-08

### Fixed

- Add cross-format output conformance validation for Rich, JSON, JSONL, and
  CycloneDX CBOM artifacts.
- Preserve SSH protocol, linked algorithm evidence, and CWE context in the
  Rich findings table.

## [0.9.21] - 2026-09-08

### Fixed

- Preserve separate deprecated-protocol and weak-cipher findings, including
  runtime attribution, instead of allowing the renderer to erase one fact
  ([issue #888](https://github.com/BreachSAFE/qureddy/issues/888),
  [PR #892](https://github.com/BreachSAFE/qureddy/pull/892)).

## [0.9.20] - 2026-09-07

### Fixed

- Point CLI and Rich output links at the canonical GitHub repository.
- Remove empty provenance rows from human Rich output while retaining machine
  provenance fields.
- Show the certificate subject in the Rich NIST quantum-category table.
- Add an authorized dual-runtime TLS Rich smoke matrix with visible QuReddy and
  OpenSSL versions, including explicit legacy-protocol BadSSL targets.
- Make the smoke runner safe on macOS Bash 3.2 and keep Rich output as its
  default presentation.

## [0.9.19] - 2026-09-07

### Fixed

- Make NIST PQC categories authoritative and add source-backed classical security
  levels to CBOM algorithm properties.
- Preserve observed IKE evidence by honoring an explicit ephemeral source-port
  request instead of rewriting it to privileged UDP/500 ([issue #856](https://github.com/BreachSAFE/qureddy/issues/856), [PR #857](https://github.com/BreachSAFE/qureddy/pull/857)).

## [0.9.18] - 2026-09-07

### Fixed

- Preserve the requested STARTTLS profile in canonical scan targets and every
  machine-readable output surface, including CBOM metadata ([issue #782](https://github.com/BreachSAFE/qureddy/issues/782), [PR #854](https://github.com/BreachSAFE/qureddy/pull/854)).

## [0.9.17] - 2026-09-07

### Changed

- Harden the TLS capability regression test so a host-installed legacy OpenSSL
  cannot perform an unintended live probe and alter the readiness assertion
  ([PR #850](https://github.com/BreachSAFE/qureddy/pull/850)).

## [0.9.16] - 2026-09-07

### Fixed

- Correct CBOM classical-strength ratings for RC4-64-MD5, arcfour256, and
  TLS_RSA_EXPORT1024_WITH_RC4_56_SHA, and stop fabricating a strength for
  ENCR_3IDEA ([issue #825](https://github.com/BreachSAFE/qureddy/issues/825),
  [PR #825](https://github.com/BreachSAFE/qureddy/pull/825)).
- Preserve a TLS hybrid-probe failure when a separate classical-control probe
  succeeds, preventing a timeout from becoming a fabricated cryptographic
  verdict ([issue #836](https://github.com/BreachSAFE/qureddy/issues/836),
  [PR #847](https://github.com/BreachSAFE/qureddy/pull/847)).

## [0.9.15] - 2026-09-07

### Fixed

- Preserve observed but unrated cipher suites in CBOM output with an explicit
  `unknown` primitive and without a guessed classical strength
  ([issue #821](https://github.com/BreachSAFE/qureddy/issues/821),
  [PR #826](https://github.com/BreachSAFE/qureddy/pull/826)).

- Preserve live TLS protocol version and negotiated cipher-suite fields by parsing
  OpenSSL's explicit `-brief` transcript, including status lines emitted on stderr
  ([issue #830](https://github.com/BreachSAFE/qureddy/issues/830),
  [PR #845](https://github.com/BreachSAFE/qureddy/pull/845)).

## [0.9.13] - 2026-09-06

### Changed

- Require the container smoke gate to verify both OpenSSL 3.5.8/PQC capability and
  the intentional OpenSSL 1.0.2u legacy probing capability ([PR #819](https://github.com/BreachSAFE/qureddy/pull/819)).

## [0.9.12] - 2026-09-06

### Fixed

- Report broken MD5 and deprecated SHA-1 certificate issuer signatures as actionable
  findings, and surface expired TLS certificates from the captured certificate evidence
  ([issue #789](https://github.com/BreachSAFE/qureddy/issues/789),
  [PR #813](https://github.com/BreachSAFE/qureddy/pull/813)).

## [0.9.11] - 2026-09-06

### Changed

- The container no longer compiles OpenSSL. Both the 3.5.8 build and the legacy 1.0.2u
  build now come from the pinned toolchain image
  `ghcr.io/paul007ex/breachsafe-container:3.14-openssl3.5`, which carries them and
  publishes them once per version bump. Two from-source stages left the Dockerfile
  ([PR #802](https://github.com/BreachSAFE/qureddy/pull/802)). A build-time check asserts
  the arriving OpenSSL versions match what the image labels claim, and that
  `X25519MLKEM768` is present, so a series tag cannot ship a version the labels contradict.
- CI runs the expensive gates only when a change is not documentation-only, using a
  `changes` job with per-job conditions rather than a workflow-level `paths-ignore`, which
  would have left required checks unreported and blocked every documentation pull request.
  Container builds now reuse a registry layer cache
  ([PR #803](https://github.com/BreachSAFE/qureddy/pull/803)).

### Added

- Report IKEv1 Aggressive Mode PSK-hash exposure without including the values in scan output
  ([issue #763](https://github.com/BreachSAFE/qureddy/issues/763)).

## [0.9.10] - 2026-09-06

### Fixed

- Normalize OpenSSL's `mldsa44`, `mldsa65`, and `mldsa87` TLS handshake names to their
  canonical FIPS 204 spellings, preventing classical misclassification and duplicate CBOM
  algorithm assets ([issue #793](https://github.com/BreachSAFE/qureddy/issues/793),
  [PR #794](https://github.com/BreachSAFE/qureddy/pull/794)).
- Record each CBOM occurrence `location` as the scanned target and preserve the scanner
  module in the `source` provenance field, so inventory viewers no longer present an
  implementation module as the asset location
  ([viewer issue #31](https://github.com/BreachSAFE/breachsafe-cbom-kit-viewer/issues/31)).
- Suppress CycloneDX serializer debug chatter from verbose scan logs while preserving JSON
  wrapping for other third-party standard-library log records.
- Skip the opt-in IKE acceptance suite when no authorized responder answers, instead of
  failing the whole quality gate on a missing lab precondition. Tool presence no longer
  stands in for a responder: loopback reflection off an unbound UDP/500 was passing the
  suite before the unbound-header check landed. Set `QUREDDY_IKE_LAB_REQUIRED=1` on a
  provisioned lab to turn the skip back into a failure
  ([issue #740](https://github.com/BreachSAFE/qureddy/issues/740)).

### Added

- `scan tls --starttls` routes OpenSSL-supported application protocols through the existing TLS evidence pipeline.
- Legacy OpenSSL compatibility lane: an isolated legacy runtime probes ciphers the pinned
  OpenSSL 3.5 build refuses to offer, and reports `local_openssl_missing` when that runtime
  is absent rather than reading clean
  ([PR #792](https://github.com/BreachSAFE/qureddy/pull/792)).

## [0.9.9] - 2026-09-04

### Fixed

- Track the current OpenSSL 3.5 LTS security patch in reproducible container and CI builds.
- Include the isolated legacy OpenSSL helper in the release image for explicit legacy evidence collection.
- Reject `ike-scan` handshakes with an all-zero responder cookie or SPI as unbound
  evidence, preventing loopback self-reflection from producing false IKE transform and
  identity findings
  ([issue #766](https://github.com/BreachSAFE/qureddy/issues/766)).

## [0.9.8] - 2026-09-02

### Fixed

- Detect OpenSSL-supported pure ML-KEM TLS endpoints as quantum-safe instead of
  collapsing them into the same unknown result as an unreachable target
  ([issue #521](https://github.com/BreachSAFE/qureddy/issues/521)).
- Report pure-PQ key exchange with an observed classical fallback as HNDL-protected but
  defeasible, with consistent executive wording, instead of over-claiming unconditional
  protection
  ([issue #530](https://github.com/BreachSAFE/qureddy/issues/530)).
- Preserve weak TLS cipher exposure as an independent semantic signal so hygiene, reason
  codes, and CISO summaries agree with the per-cipher CBOM classification
  ([issue #705](https://github.com/BreachSAFE/qureddy/issues/705)).
- Deduplicate exact component verdict properties in CBOM output while preserving distinct
  rule identifiers and conflicting values for diagnosis
  ([issue #714](https://github.com/BreachSAFE/qureddy/issues/714)).
- Keep silent IKE probes within the requested retry budget so a completed scan reports
  `no_response` with unknown readiness instead of being killed and mislabeled as a probe
  timeout ([issue #738](https://github.com/BreachSAFE/qureddy/issues/738)).
- Bundle pinned stock `ike-scan` in the standard container image so the advertised
  `qureddy scan ike` command works without mutating the published artifact. The image
  preserves the package license notice and continues to run as an unprivileged user
  ([issue #739](https://github.com/BreachSAFE/qureddy/issues/739)).

## [0.9.7] - 2026-09-02

### Added

- Add the immutable, protocol-neutral crypto catalog runtime foundation for future TLS,
  SSH, and IKE registry consumers. The compiler rejects ambiguous identifiers and
  unresolved provenance, preserves unknown observations without invented ratings, and
  records a reproducible catalog receipt. This release does not yet change scanner output
  or ship built-in catalog data
  ([issue #731](https://github.com/BreachSAFE/qureddy/issues/731),
  [PR #734](https://github.com/BreachSAFE/qureddy/pull/734)).

## [0.9.6] - 2026-09-02

### Added

- Add `qureddy scan ike` as a lower-trust discovery backend over the optional stock
  `ike-scan` executable. One canonical result now feeds Rich, JSON, JSONL, and CycloneDX
  CBOM output. The backend reports Historic IKEv1, weak transforms, classical key exchange,
  explicit NOTIFY responses, and Aggressive Mode identity exposure without claiming
  authenticated tunnel or Child-SA posture
  ([issue #633](https://github.com/BreachSAFE/qureddy/issues/633),
  [PR #729](https://github.com/BreachSAFE/qureddy/pull/729)).

### Fixed

- Preserve IKEv1 space-form AES key lengths and IKEv2 underscore NOTIFY names, emit a
  separate quantum-vulnerable finding for classical KE methods, and avoid duplicate UDP/500
  evidence when the same mode answers through NAT-T on UDP/4500
  ([issue #713](https://github.com/BreachSAFE/qureddy/issues/713),
  [issue #715](https://github.com/BreachSAFE/qureddy/issues/715),
  [issue #716](https://github.com/BreachSAFE/qureddy/issues/716),
  [PR #729](https://github.com/BreachSAFE/qureddy/pull/729)).
- Use the protocol-required UDP source port defaults (500 direct and 4500 NAT-T) so
  gateways do not disappear behind ephemeral source ports, and terminate the full
  external-tool process tree when a timeout or output bound is reached
  ([issue #719](https://github.com/BreachSAFE/qureddy/issues/719),
  [issue #720](https://github.com/BreachSAFE/qureddy/issues/720)).
- Preserve canonical scan status in the JSONL summary and retain IKE integrity suffixes such as
  `HMAC_MD5_96` so prohibited-transform findings include the exact observed algorithm
  ([issue #723](https://github.com/BreachSAFE/qureddy/issues/723),
  [issue #724](https://github.com/BreachSAFE/qureddy/issues/724)).
- Preserve `unknown` hygiene when TLS coverage fails instead of reporting a false clean
  result, while retaining actionable status for observed legacy protocols
  ([issue #672](https://github.com/BreachSAFE/qureddy/issues/672),
  [PR #696](https://github.com/BreachSAFE/qureddy/pull/696)).
- Keep `--json-logs` valid JSON Lines when third-party libraries emit records through
  standard-library logging ([issue #670](https://github.com/BreachSAFE/qureddy/issues/670),
  [PR #695](https://github.com/BreachSAFE/qureddy/pull/695)).
- Restore the source checkout in the release-only container manifest job so signature
  verification and multi-registry publication can complete
  ([issue #667](https://github.com/BreachSAFE/qureddy/issues/667),
  [PR #668](https://github.com/BreachSAFE/qureddy/pull/668)).
- Keep negotiated or observed post-quantum protection in the top-level readiness verdict
  while reporting deprecated protocols and weak algorithms on the independent hygiene axis
  ([issue #663](https://github.com/BreachSAFE/qureddy/issues/663),
  [PR #677](https://github.com/BreachSAFE/qureddy/pull/677)).

## [0.9.5] - 2026-09-02

### Fixed

- Retry Docker Hub signature verification after staging a manifest, while preserving
  fail-closed issuer and identity checks, so registry propagation delay does not fail an
  otherwise valid release ([issue #659](https://github.com/BreachSAFE/qureddy/issues/659),
  [PR #660](https://github.com/BreachSAFE/qureddy/pull/660)).
- Label an SSH key exchange as post-quantum hybrid in Rich output only when the canonical
  classifier confirms a hybrid algorithm
  ([issue #534](https://github.com/BreachSAFE/qureddy/issues/534),
  [PR #661](https://github.com/BreachSAFE/qureddy/pull/661)).
- Preserve bracketed IPv6 targets, including zone identifiers, in the Rich verdict title
  ([issue #495](https://github.com/BreachSAFE/qureddy/issues/495),
  [PR #662](https://github.com/BreachSAFE/qureddy/pull/662)).
- Omit the unsupported RSA-4096 `classicalSecurityLevel` from CBOM instead of attributing
  an interpolated 152-bit value to NIST SP 800-57 Table 2
  ([issue #531](https://github.com/BreachSAFE/qureddy/issues/531),
  [PR #664](https://github.com/BreachSAFE/qureddy/pull/664)).
- Document the distinct verbosity levels accurately: `-vv` emits debug subprocess
  boundaries, while `-vvv` adds exact commands to Rich output and internal-error tracebacks
  ([issue #498](https://github.com/BreachSAFE/qureddy/issues/498),
  [PR #665](https://github.com/BreachSAFE/qureddy/pull/665)).

## [0.9.4] - 2026-09-02

### Added

- Emit typed leaf-certificate subject, issuer, validity, serial, signature, and
  public-key facts in JSON certificate evidence
  ([issue #640](https://github.com/BreachSAFE/qureddy/issues/640),
  [PR #655](https://github.com/BreachSAFE/qureddy/pull/655)).
- Record the observed TLS ephemeral public-key size in JSON and as native CycloneDX
  related cryptographic material ([issue #638](https://github.com/BreachSAFE/qureddy/issues/638),
  [PR #654](https://github.com/BreachSAFE/qureddy/pull/654)).

### Fixed

- Preserve the live TLS CertificateVerify signature and hash in JSON and emit the
  signature as a distinct CBOM algorithm observation
  ([issue #637](https://github.com/BreachSAFE/qureddy/issues/637),
  [PR #654](https://github.com/BreachSAFE/qureddy/pull/654)).

## [0.9.3] - 2026-09-01

### Fixed

- Stage, independently sign, and verify the Docker Hub manifest digest before moving
  the version and `latest` tags, replacing the deprecated cross-registry `cosign copy`
  path that left the mirror unsigned and failed the release workflow
  ([issue #538](https://github.com/BreachSAFE/qureddy/issues/538),
  [PR #651](https://github.com/BreachSAFE/qureddy/pull/651)).

## [0.9.2] - 2026-09-01

### Added

- Add an authorization-first guided scan example for TLS and SSH targets
  ([PR #548](https://github.com/BreachSAFE/qureddy/pull/548)).

### Fixed

- Populate exact TLS negotiation, legacy-cipher, and certificate-signature identity and
  protocol-neutral classification in native JSON and JSONL evidence and findings, matching
  the core classification used by CBOM output
  ([issue #648](https://github.com/BreachSAFE/qureddy/issues/648),
  [PR #649](https://github.com/BreachSAFE/qureddy/pull/649)).
- Emit exact SSH algorithm identity and core-owned classification on named
  native-JSON evidence, and populate the representative algorithm on the
  classical-alternative finding ([issue #645](https://github.com/BreachSAFE/qureddy/issues/645),
  [PR #647](https://github.com/BreachSAFE/qureddy/pull/647)).
- Populate key-exchange `primitive`, parameter-set, and NIST quantum security
  classifications in native JSON and JSONL findings from the same protocol-neutral
  classifier used by CBOM output ([issue #639](https://github.com/BreachSAFE/qureddy/issues/639),
  [PR #644](https://github.com/BreachSAFE/qureddy/pull/644)).
- Require canonical finding-type and readiness-state pairs before evidence can affect
  endpoint HNDL posture, preventing structurally invalid observations from producing a
  global posture ([issue #598](https://github.com/BreachSAFE/qureddy/issues/598),
  [PR #614](https://github.com/BreachSAFE/qureddy/pull/614)).
- Normalize explicit, inferred, and mixed-case IKE protocol values before HNDL
  classification so equivalent observations cannot produce conflicting posture states
  ([PR #622](https://github.com/BreachSAFE/qureddy/pull/622)).

## [0.9.1] - 2026-08-31

### Changed

- Promote the signed multi-architecture container manifest to Docker Hub without rebuilding;
  verify the Docker Hub digest and copy its signature, attestations, and SBOM references.
- Keep GHCR as the canonical image registry and Docker Hub as a distribution mirror.

## [0.9.0.10] - 2026-08-30

### Fixed

- Anchor post-quantum algorithm matching in `core/pqc.py` so a name that merely contains
  `mlkem`, `ml-kem`, `sntrup`, or `kyber` is no longer classified as post-quantum. An SSH
  server chooses its own KEXINIT algorithm names, so a fabricated name such as
  `xkyber999x25519-sha256` inverted the verdict from `at_risk` to `protected` on an endpoint
  with no post-quantum capability. A token must now start a name component, and a KEM token
  must be followed by its parameter set. Affects `is_pq_kem`, `pq_kem_category`, and
  `has_classical_half`, and therefore both the TLS and SSH verdict paths (#532).

## [0.9.0.9] - 2026-08-26

### Fixed

- Use `breachsafe.io` consistently as the public branding domain.

## [0.9.0.8] - 2026-08-26

### Changed

- Dependabot now monitors digest-pinned Docker base images weekly (#504).

## [0.9.0.7] - 2026-08-26

### Fixed

- Stage the multi-architecture container manifest, sign and verify its digest,
  then promote only the verified digest to the version and `latest` tags (#512).

## [0.9.0.6] - 2026-08-26

### Fixed

- Use Buildx's direct digest template when signing the published multi-arch image.

## [0.9.0.5] - 2026-08-26

### Fixed

- Corrected GHCR manifest digest extraction so the container signing step consumes the published digest format returned by Buildx.

## [0.9.0.4] - 2026-08-26

### Fixed

- Published GHCR image digests are now signed and verified with keyless Cosign in the manifest job.

## [0.9.0.3] - 2026-08-25

### Fixed

- The release-signing verification job now installs the pinned Cosign version used
  by the build job and fails closed when cryptographic verification cannot run.
  This closes #502.
- Corrected two Python 3.14 exception handlers so the duplicate-code CI parser
  accepts the source on every runner.

## [0.9.0.2] - 2026-08-25

### Changed

- Removed personal-owner links and wording from public documentation and
  integration guidance. The pinned golden CI workflow remains unchanged until
  its repository is transferred to the BreachSAFE organization.

## [0.9.0.1] - 2026-08-24

### Fixed

- Corrected the dependency-to-import mapping for `cyclonedx-python-lib` so the
  enforced `deptry` gate recognizes the package's `cyclonedx` Python module.

## [0.9.0.0] - 2026-08-24

### Changed

- Consolidated the public release metadata and integration documentation for
  the EnXemble consumer, OpenSSL runtime, and CycloneDX CBOM output contract.
