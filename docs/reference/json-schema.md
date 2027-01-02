# JSON and JSONL output reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

TLS, SSH, IKE, certificate, wallet, DNS and email scans use
`--format json` for the `qureddy.scan.v2` document. Each scanner supplies
its own evidence and coverage. See the [finding registry](#finding-registry)
for rule guidance, weakness mappings and exported identifiers.

## Contents

1. [Document contract](#1-document-contract)
2. [Top-level fields](#2-top-level-fields)
3. [Scan metadata](#3-scan-metadata)
   - [Build provenance](#build-provenance)
4. [Target](#4-target)
5. [Dependencies](#5-dependencies)
   - [Coverage receipts](#51-coverage-receipts)
6. [Assets](#6-assets)
7. [Evidence](#7-evidence)
8. [Probe result](#8-probe-result)
9. [Findings](#9-findings)
   - [Finding registry](#finding-registry)
10. [Summary](#10-summary)
11. [Enumerated values](#11-enumerated-values)
12. [SSH example](#12-ssh-example)
13. [JSONL projection](#13-jsonl-projection)
14. [Stability rules](#14-stability-rules)
15. [Related documentation](#15-related-documentation)

## 1. Document contract

With `--format json` alone, QuReddy writes one UTF-8 JSON document and
a trailing newline to standard output. It omits `coverage` when there
are no receipts. The top-level fields follow this order.

```text
schema_version, scan, target, dependencies, coverage, assets, evidence, findings, summary
```

Check the [exit code](cli/diagnostics.md#process-status) even when JSON parses. A
failed scan can emit a complete report. Errors before scanning can leave
standard output empty.

Reload the document with `ScanResult.model_validate_json`. Read nested
fields by name. TLS 1.3 suite probes live in `evidence` and appear as
separate rows in the [JSONL projection](#13-jsonl-projection).

## 2. Top-level fields

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | string | Always `qureddy.scan.v2` |
| `scan` | object | Run identity, timing, producer, and status |
| `target` | object | Report subject, including endpoints, domains and saved messages |
| `dependencies` | array | Local collector dependencies; empty for SSH |
| `coverage` | optional array | [Coverage receipts](#51-coverage-receipts) for each collector, runtime and scope |
| `assets` | array | Assets that own observations and findings |
| `evidence` | array | Observations and failed observation attempts |
| `findings` | array | Rule interpretations linked to evidence |
| `summary` | object | Rolled-up readiness and failure state |

[![Match each evidence ID in a finding to an evidence record. Resolve asset IDs on the finding and each observation independently. Use the finding hash to compare conclusions across runs.](../diagrams/reference/json-links.svg)](../diagrams/reference/json-links.svg)

In the [saved Cloudflare PQ test report](../samples/tls/pq.cloudflareresearch.com.json),
find the rule `tls.classical.negotiated_x25519`. Follow its `evidence_ids`
to the observation with `probe_role` set to `classical_control`. The
same evidence ID appears in `summary.quscore.factors[].source` for
`Standalone X25519 accepted`. Both records describe one connection.

## 3. Scan metadata

| Field | Type | Meaning |
| --- | --- | --- |
| `scan_id` | string | Per-run identifier |
| `started_at` | RFC 3339 date-time string | UTC start time |
| `completed_at` | RFC 3339 date-time string | UTC completion time |
| `scanner_name` | string | Scanner name, including `tls`, `ssh`, `ike`, `dns` and `email` |
| `scanner_version` | string | Installed QuReddy version |
| `status` | string | `completed`, the top-level failure category or an [IKE outcome](failure-categories.md#1-category-table) of `no_response`, `rejected` or `notified` |
| `transport_mode` | optional string | For TLS and explicit SMTP endpoints, `direct` or the selected upgrade mode, such as `smtp` |
| `starttls_mode` | optional string | Selected STARTTLS mode, omitted for direct TLS |
| `total_attempts` | integer | Number of scanner probe attempts represented |
| `duration_ms` | optional non-negative integer | TLS wall time from scan start to completion, in milliseconds |
| `provenance` | optional object | [Build provenance](#build-provenance) supplied by the scanner environment |

TLS counts group and TLS 1.3 suite attempts, including retries, one certificate
fetch and one sweep per attempted runtime and legacy protocol. Individual
cipher rows do not add attempts. Skipped work contributes zero. The first
certificate observation records the fetch duration once for the entire
chain, including when no certificate was available.

### Build provenance

When present, [`scan.provenance`](../../src/qureddy/core/probe_models.py)
describes the scanner build. The [metadata builder](../../src/qureddy/scanners/common/metadata.py)
reads these values from the environment. It does not inspect Git or
verify the running image.

| Field | Type | Source |
| --- | --- | --- |
| `distribution` | string | `QUREDDY_DISTRIBUTION`. If unset, `container` when a digest is available and `unknown` otherwise. |
| `source_revision` | string or null | `QUREDDY_SOURCE_REVISION` or `BUILD_COMMIT` |
| `source_dirty` | boolean or null | `QUREDDY_SOURCE_DIRTY`. Unset gives `null`, a case-insensitive `true` gives `true` and any other supplied value gives `false`. |
| `container_digest` | string or null | `QUREDDY_CONTAINER_DIGEST` or `IMAGE_DIGEST` |

The [saved JSON report](../../tests/artifacts/reports/delivery.json) records
`source_dirty: false` and `container_digest: null`. Its [CBOM](../../tests/artifacts/reports/delivery.cdx.json)
retains the string `"false"` and omits the digest. See the
[run-level properties](cbom.md#run-level-provenance) for the corresponding names.

## 4. Target

A mail domain uses `email://qureddy.test`. An unbound message uses
`email:message:<run-id>`. Both exclude mailbox names and input paths.
A saved SMTP session belongs to evidence.

An [explicit SMTP server](cli/smtp.md#smtp-server-targets) keeps `target.scheme`
equal to `email` and records the requested endpoint in `target.locator`.
For `smtp://host:587`, both `scan` and `summary` use `transport_mode: smtp`
and `starttls_mode: smtp`. For `smtps://host:465`, both use
`transport_mode: direct` and omit `starttls_mode`. These fields describe
the requested mode, even when a connection fails. Check the SMTP coverage
and negotiated evidence to establish whether the session succeeded.

The [DNS report model](../concepts/dns-evidence.md) uses an internal
identifier such as `qureddy:dns:qureddy.test` for both a
[live domain](cli/dns.md#mail-domain-dns) and a [saved snapshot](cli/dns.md#saved-dns-snapshots).
For `scan cert`, `original_input` and `host` carry the resolved source path.
The locator identifies the file or directory with `cert://`. Port and SNI
are null. The endpoint defaults below apply only to connection targets.

| Field | Type | TLS | SSH | IKE |
| --- | --- | --- | --- | --- |
| `original_input` | string | Raw command argument | Raw command argument | Raw command argument |
| `host` | string | Normalized hostname or IP | Normalized hostname or IP | Normalized hostname or IP |
| `port` | integer `1..65535` | Default `443` | Default `22` | Default `500` |
| `sni` | string or null | Hostname, override, or null for an IP | null | null |
| `starttls_mode` | optional string | Upgrade mode, absent for direct TLS | absent | absent |
| `scheme` | string | `tls` | `ssh` | `ike` |
| `locator` | string | Canonical `tls://host:port` | Canonical `ssh://host:port` | Canonical `ike://host:port` |

## 5. Dependencies

TLS records the primary OpenSSL runtime and the legacy helper when applicable.
Certificate imports record the local executable without inspecting TLS groups.
Live IKE discovery records `ike-scan` and the external tools that contributed
to the scan. The scanner name distinguishes the IKE OpenSSL adapter from
the local OpenSSL runtime used for certificate imports. Offline strongSwan
review and SSH emit an empty array.

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string | `openssl`, `openssl-legacy`, `ike-scan` or `swanctl` |
| `path` | string or null | Resolved local executable |
| `version` | string or null | Local tool version when available |
| `supports_tls13_groups` | optional boolean | Whether group inspection returned a nonempty list. Omitted if unmeasured. |
| `supports_x25519mlkem768` | optional boolean | Whether the required group appeared in the list. Omitted if unmeasured. |
| `failure_category` | string or null | Local capability failure |

These fields describe the scanner host. Only OpenSSL records can carry the
two TLS capability fields.

### 5.1 Coverage receipts

`coverage` is separate from `scan.status`: a scan can be `completed` while one
collector lane is partial or failed. Each receipt identifies the collector,
runtime, and scope that produced the state. `not_run` means the lane was not
scheduled, for example because the compatibility runtime was unavailable or
the caller skipped it. A `not_offered` evidence record is only emitted for a
completed probe; it must not be inferred from `failed` or `not_run` coverage.

| Field | Type | Meaning |
| --- | --- | --- |
| `collector` | string | Stable collector lane name |
| `runtime` | string or null | Runtime used for the lane |
| `scope` | string | Protocol, probe, or runtime scope |
| `state` | enum | `complete`, `partial`, `failed`, or `not_run` |
| `reason` | string or null | Stable reason such as `probe_timeout_after_observations` |
| `failure_category` | string or null | Failure for this collector and scope, independent of the scan summary |
| `duration_ms` | optional non-negative integer | Elapsed time for an attempted legacy TLS sweep, including partial and failed sweeps |

The protocol evidence and its coverage receipt carry the same measurement.
The native JSONL summary includes coverage, elapsed time and attempt count.
Runtime lanes overlap, so adding their durations can exceed scan wall time.

## 6. Assets

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Logical asset identifier referenced by observations and findings |
| `identity_hash` | optional string | Full SHA-256 of the [asset identity](../architecture/scan-identity.md) |
| `asset_type` | string | Examples include `tls.endpoint`, `ssh.endpoint`, `ike.endpoint`, `dns.domain` and `email.domain` |
| `locator` | string | Canonical asset locator. Wallets identify the account, for example `btc:mainnet:<address>` or `eth:<address>`. The provider remains in `target.locator`. |
| `display_name` | string | Asset display name, including the account for wallets |
| `protocol` | string | Protocol, including `tls`, `ssh`, `ike` and `email` |
| `protocol_version` | string or null | Observed version when assigned at asset level |
| `algorithm` | string or null | Algorithm name when assigned at asset level |
| `primitive` | string or null | Primitive classification when known |
| `parameter_set_identifier` | string or null | Standard parameter identifier when known |
| `key_size` | integer or null | Key size when observed |
| `negotiated_group` | string or null | Negotiated group when assigned at asset level |
| `bom_ref` | string or null | Cross-format reference when assigned |
| `oid` | string or null | Object identifier when observed |
| `nist_quantum_security_level` | integer `0..5` or null | Security level when established |
| `protocol_identifiers` | optional array of objects | Protocol version and requested STARTTLS mode when present. Each [identifier](crypto-registry.md#2-read-a-protocol-identifier) has `namespace`, `value` and `case_sensitive`. |

Null means that the scan did not establish the value at this model location.
It is not a favorable or unfavorable result.

## 7. Evidence

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Identifier for this occurrence of an observation |
| `identity_hash` | optional string | Full SHA-256 of the evidence identity. Repeated occurrences can share this hash. |
| `asset_id` | string | Reference to `assets[].id` |
| `evidence_type` | string | Producer-defined evidence class |
| `email` | optional object | DKIM signature, delivery context, MTA-STS retrieval or saved Postmaster report |
| `dns` | optional object | Owner, record type, response state, reported DNSSEC status, observation time, source and optional TTL. Positive answers include `rrset_sha256`. Failed lookups may include numeric `ede_codes`. Raw record values and resolver error text are excluded. |
| `dns.source` | string | Observation source. Live validation uses `loopback-pinned-dnskey` or `loopback-validating-resolver`. A [saved snapshot](cli/dns.md#saved-dns-snapshots) cannot establish live trust. |
| `dns.ds_queries`, `dns.dnskey_queries` | optional arrays | Names queried for DS and DNSKEY records during validation |
| `dns.keys[]`, `dns.delegations[]` | optional arrays | [Public key fingerprints and delegation digests](dns-observations.md#public-observation-fields) published in the answer |
| `dns.delete_signal` | optional boolean | Present and true for a recognized CDS or CDNSKEY deletion request. Such an answer omits both inventory arrays. |
| `dns.details[]` | optional array | RRSIG metadata for the signed records, including the [validity window at capture time](dns-observations.md#signature-replay) |
| `dns.unsigned_delegation`, `dns.optout_span` | optional strings | Name covered by proof of an unsigned delegation or an Opt-Out span. Only one can appear. |
| `dns.publication` | optional object | Direct TXT or MX decision with `control` and `state`. For selected routes, `route_digests` contains the sorted SHA-256 digests of expected SMTP TLSA owner names. |
| `dns.caa` | optional object | Direct issuer names in `issue` and `issuewild`, reporting schemes in `iodef_schemes`, and flags for malformed or unknown critical properties. An empty issuer array denies all issuers for that property. Omission means the property was absent. |
| `dns.tlsa[]` | optional array | Each association has integer `usage`, `selector` and `matching_type` plus a lowercase hexadecimal `association_digest`. Type 1 has 64 digits (SHA-256), type 2 has 128 (SHA-512). |
| `dns.tlsa_malformed` | optional boolean | Present and true when a positive TLSA answer contains a malformed association. A usable association in the same answer still takes precedence. |
| `observation_type` | enum | How the fact was obtained |
| `source` | string | Producer or observation source |
| `runtime` | string or null | Collector runtime associated with the observation |
| `protocol` | string | Observed protocol. DNS evidence uses `dns` even on an email asset. |
| `protocol_version` | string or null | Observed protocol version |
| `protocol_identifiers` | optional array of objects | Namespaced protocol, suite, group, transform or STARTTLS identifiers |
| `cipher_suite` | string or null | Observed cipher suite |
| `algorithm` | string or null | Exact algorithm name for a named observation |
| `oid` | string or null | Object identifier for a recognized algorithm |
| `classical_security_level` | optional integer | Classical security strength in bits when established |
| `classification_status` | optional enum | [Metadata resolution](crypto-registry.md#3-interpret-classification-status) for this observation |
| `primitive` | string or null | Primitive classification when known |
| `parameter_set_identifier` | string or null | Standard parameter identifier when known |
| `nist_quantum_security_level` | integer `0..5` or null | Security level when established |
| `negotiated_group` | string or null | Group reported by the protocol collector. Always null for SSH KEXINIT offers. |
| `handshake_signature` | string or null | Live TLS CertificateVerify signature algorithm |
| `handshake_hash` | string or null | Hash reported for the live TLS CertificateVerify signature |
| `key_bits` | positive integer or null | Key size for the observation. Certificate signature records use verified signer bits only. |
| `public_key`, `public_key_format` | strings or null | Observed public key in hexadecimal and its encoding |
| `server_software`, `server_version` | strings or null | Product and version from an SSH server banner |
| `certificate` | object or absent | Parsed certificate facts for observed `tls.cert.signature` evidence |
| `tls_reference_name` | string or absent | SNI override or target host checked against the presented leaf certificate |
| `tls_name_matches` | boolean or absent | DNS or IP subject alternative name matched (`true`), mismatched (`false`), or undetermined (absent). Common names are ignored. |
| `tls_chain_error` | integer or absent | OpenSSL server certificate verification with the scanner's trust store. Zero means verified, a positive number identifies a verification failure, and absence means undetermined. |
| `probe_role` | string or null | `hybrid_readiness`, `classical_control`, `hybrid_coverage`, `pure_pq_coverage` or `ciphersuite_coverage` for TLS probes |
| `expected_group` | string or null | Group requested by a TLS probe |
| `ike_exchange_mode` | enum or absent | `ikev1_main`, `ikev1_aggressive`, or `ikev2` |
| `transport` | enum or absent | IKE wire transport, currently `udp` or `nat_t` |
| `probe_state` | enum or absent | IKE canonical state: `negotiated`, `offered`, `not_offered`, `not_testable`, or `failed` |
| `attempt_number` | positive integer or absent | One-based local probe attempt |
| `return_code` | integer or absent | Local probe process return code |
| `duration_ms` | non-negative integer or absent | Local probe duration |
| `probe_identity` | string or absent | Path-free collector/mode/transport identity |
| `ike_notify_code` | integer `0..65535` or absent | Numeric notification type on an `ike.notify` row when reported |
| `ike_vendor_id_lengths` | optional array of 1–32 integers | Body lengths of 1–256 octets on `ike.mode.responded`, in order including duplicates. The array size is the retained payload count. See [retention limits](../architecture/data-model.md#proposed-decision-for-ike-vendor-id-retention). |
| `ike_group_id` | integer `0..65535` or absent | Exact IKE transform identifier when reported by the tool |
| `probe_result` | object or null | Local probe invocation record |
| `failure_category` | string or null | Failure that prevented or qualified observation |
| `confidence` | enum | `high`, `medium`, or `low` |
| `notes` | array of strings | Bounded human-readable annotations |

Named SSH KEX, host-key, cipher, and MAC evidence populates `algorithm`.
An SSH KEXINIT offer has `observation_type: "offered"`. The evidence and
linked findings leave `negotiated_group` null because the scanner stops
before the peers select an exchange.

Recognized algorithms also populate the classification fields. Classical
signatures and key exchange use NIST level `0`; symmetric ciphers and MACs
leave that field null because the PQC category does not apply. Unknown names
retain their exact identity and leave classification fields null.

Named IKE encryption, integrity, PRF, and key-exchange evidence also populates
`algorithm`. The typed IKE fields preserve exchange mode, transport, parser
state, attempt, return code, duration, and a path-free probe identity. The
optional `ike_group_id` preserves the numeric IKE transform identifier without
introducing an IKE-only output model. It is absent from TLS, SSH, and IKE
records where the tool did not report an identifier. Stock
`ike-scan` observations are lower-trust discovery evidence: they do not prove
peer authentication, IKE_AUTH completion, Child-SA creation, or an installed SA.

For a [matching installed session](../scans/ike.md#21-read-an-installed-session),
an `ike.session.installed` record holds `ike_installed` with `ike_proposal`,
`esp_proposal` and optional `packets_in` and `packets_out`. The JSONL summary
lists these records in `ike_installed` alongside `ike_probes`.
Discovery alone determines the live scan's `status` and `total_attempts`.

With [`--strongswan-log`](../scans/ike.md#81-review-strongswan-sessions-offline),
each mode record includes `ike_session`. Its `ike_proposal`, `esp_proposal` and
`peer_authentication` fields preserve the selected values. The `log_sha256`
field identifies the supplied bytes. Input order sets `attempt_number`.
`probe_result`, process timing and exit code are null. JSONL includes the
same session in `ike_probes`. CBOM metadata uses the exchange prefix to
keep each session’s two policies together.

The JSONL bundle summary preserves the same failed-collection context in
`ike_probes` and reports each dependency as `available` or `failed` in
`ike_dependency_status`. Strict Nuclei JSONL remains finding-only and does not
invent a scan summary when no finding exists.

The `certificate` object describes a TLS or wallet provider chain member,
the leaf from a verified SMTP connection or a certificate read by `scan cert`.
Each parsed certificate has its own evidence record. The issuer signature
and subject public key occupy separate fields.

| Field | Type | Meaning |
| --- | --- | --- |
| `subject` | string | Certificate subject distinguished name. An empty distinguished name stays empty. |
| `san_identity` | optional string | First populated entry in a critical subject alternative name extension when the subject is empty, for example `DNS:example.org`. Rich and CycloneDX use it as a display label. |
| `issuer` | string | Issuer distinguished name |
| `not_valid_before` | RFC 3339 string or null | Validity start; null when OpenSSL text is unparseable |
| `not_valid_after` | RFC 3339 string or null | Validity end; null when OpenSSL text is unparseable |
| `serial_number` | string | Certificate serial number |
| `pem` | optional string | One validated public X.509 certificate, with LF line breaks |
| `sha256_fingerprint` | optional string | Lowercase SHA-256 of the certificate DER |
| `public_key_sha256` | optional string | Lowercase SHA-256 of the DER SubjectPublicKeyInfo |
| `authority_key_identifier` | optional string | Issuer key identifier from the extension, when present |
| `source_id` | optional string | File and PEM block identifier for offline CBOM references |
| `signature_algorithm` | string | Issuer signature algorithm over the certificate |
| `public_key_algorithm` | string or null | Subject public key algorithm |
| `public_key_bits` | positive integer or null | Subject public key size |
| `is_self_signed` | boolean or null | Verified self-signature state; null means the check was unavailable |
| `is_post_quantum_signature` | boolean | Whether the issuer signature is a recognized PQ signature |

The CBOM renderer reads the same certificate details from a live result or
saved JSON. For files, `source_id` contains the first 16 lowercase hex
characters of SHA-256 over the UTF-8 source path. PEM blocks after the first
append `-block-N` using the zero-based index. The exporter rejects offline
certificates without this field. Use the evidence ID for the occurrence,
the fingerprint for certificate identity and the public key digest for key reuse.
The [CBOM](cbom.md#12-certificate-fields) uses the same source ID. The original
file target and scanner notes may disclose paths. Review them before sharing.

Reload the original JSON with `ScanResult.model_validate_json`. Public PEMs
travel with the observations. Replay checks their identity without opening
the source or reading a sidecar. Private keys, extra blocks and conflicting
identity fields are rejected. JSONL, SARIF, OCSF and Nuclei associate public
certificates with finding evidence IDs via `certificate_pem_by_evidence`.
JSONL escapes the line breaks. Rich and Markdown preserve them. The executive
HTML and its PDF show certificate details and evidence IDs without the PEM body.
Replay checks the recorded name against the leaf SAN and retains the original
chain result. It does not consult the reader's trust store.

## 8. Probe result

`probe_result` is present for local subprocess evidence, including OpenSSL and
stock `ike-scan` probes.

| Field | Type | Meaning |
| --- | --- | --- |
| `command` | object | Executable, argument array, timeout, and redaction flag |
| `return_code` | integer | Local process exit code |
| `stdout_sha256` | string | Digest of standard output after applicable redaction |
| `stderr_sha256` | string | Digest of standard error after applicable redaction |
| `ike_main_offers` | array of strings or absent | Complete sender proposals for an independently verified IKEv1 Main Mode exchange, one alternative per entry |
| `stdout_excerpt` | string | Bounded diagnostic excerpt |
| `stderr_excerpt` | string | Bounded diagnostic excerpt |
| `duration_ms` | integer | Observed process duration |
| `attempt_number` | integer | One-based attempt number |
| `failure_category` | string or null | Classified process failure |

`command` contains:

| Field | Type | Meaning |
| --- | --- | --- |
| `executable` | string | Resolved local probe executable path |
| `args` | array of strings | Argument vector without the executable |
| `timeout_seconds` | integer | Probe timeout |
| `redacted` | boolean | Whether sensitive arguments were removed |

For `ike-scan`, QuReddy replaces each `VID=` field and its trailing
annotation with `VID=[redacted]` in both streams before computing digests
or cutting excerpts. This also applies to failed probes. The parser's
internal input field is excluded from serialized JSON.

## 9. Findings

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Identifier for this occurrence of a conclusion |
| `asset_id` | string | Reference to `assets[].id` |
| `evidence_ids` | non-empty array | References to supporting evidence |
| `rule_id` | string | Stable rule identifier |
| `finding_type` | string | Finding class |
| `finding_hash` | string | Stable [identity of the conclusion](../architecture/scan-identity.md) |
| `certificate_validation` | optional string | SMTP peer verdict of `pass`, `fail` or `unchecked`. Absent when unreported. |
| `dmarc_request` | optional string | Effective publisher request after test mode. |
| `dmarc_alternatives` | optional pair | Different effective requests for an existing and a nonexistent author domain, in that order. |
| `dkim` | optional object | Signing domain, selector, key fingerprint, verdict and method policy |
| `postmaster` | optional object | Supplied compliance states and standalone verdicts. Daily measurements stay in evidence |
| `title` | string | Short interpretation |
| `description` | string | Observed behavior and its consequence |
| `remediation` | optional string | Recommended action for the finding |
| `references` | optional array of strings | Scanner and registry citations in order, with duplicate URLs removed |
| `cwe_ids` | optional array of strings | Weakness identifiers mapped to this rule |
| `cvss_score` | number or null | Supplied or mapped severity score from 0 to 10 |
| `cvss_metrics` | string or null | CVSS vector when available |
| `severity` | enum | `critical`, `high`, `medium`, `low`, or `info` |
| `readiness` | enum | Readiness interpretation |
| `confidence` | enum | `high`, `medium`, or `low` |
| `algorithm` | string or null | Interpreted algorithm |
| `runtime` | string or null | Collector runtime associated with the finding |
| `classical_security_level` | optional integer | Classical security strength in bits when established |
| `classification_status` | optional enum | [Metadata resolution](crypto-registry.md#3-interpret-classification-status) for this finding |
| `primitive` | string or null | Interpreted primitive |
| `parameter_set_identifier` | string or null | Parameter identifier |
| `key_size` | integer or null | Key size |
| `protocol` | string | Protocol, including `tls`, `ssh`, `ike` and `email` |
| `protocol_version` | string or null | Protocol version |
| `negotiated_group` | string or null | Group linked to the finding |
| `bom_ref` | string or null | Cross-format reference |
| `oid` | string or null | Object identifier |
| `protocol_identifiers` | optional array of objects | Distinct identifiers from all supporting evidence |
| `nist_quantum_security_level` | integer `0..5` or null | Established security level |
| `ike_exchange_mode` | enum or absent | One unanimous IKE exchange mode |
| `ike_exchange_modes` | array of enums | All IKE modes supporting a multi-mode finding |
| `transport` | enum or absent | Unanimous IKE transport |
| `probe_state` | enum or absent | Unanimous IKE parser/collector state |
| `attempt_number` | positive integer or absent | Unanimous local probe attempt |
| `return_code` | integer or absent | Unanimous local probe return code |
| `duration_ms` | non-negative integer or absent | Unanimous probe duration |
| `probe_identity` | string or absent | Unanimous path-free probe identity |

Key-exchange findings populate `primitive`, `parameter_set_identifier`, and
`nist_quantum_security_level` from QuReddy's protocol-neutral classifier when
the negotiated or representative offered group is recognized. Classical key
agreement and key transport use level `0`. Finalized NIST-standardized
post-quantum KEM parameter sets use their assigned NIST category. Recognized
legacy or non-NIST KEMs remain identifiable but use `null`; an unknown group
also remains null instead of receiving a fabricated classification.

### Finding registry

The [shipped finding registry](../../src/qureddy/data/registry.json) has
two lookup tables. `rules` uses the finding’s `rule_id`. A rule can
reference a weakness in `cwe`, which provides its name and any configured
CVSS defaults. A finding with an explicit score keeps it. Missing CVSS
data is unknown. Check `coverage[]` for the outcome of each recorded check.

QuReddy preserves the scanner’s measurements and merges citations from the
registry. One rule can describe several outcomes. For example,
`email.smtp.session` distinguishes encrypted delivery, plaintext delivery,
a failed STARTTLS upgrade, unavailable STARTTLS and an unknown outcome.
A saved finding with a `finding_hash` keeps its original wording on reload.

DNSSEC findings use [IANA's signing rules](https://www.iana.org/assignments/dns-sec-alg-numbers/)
and [delegation digest registry](https://www.iana.org/assignments/ds-rr-types/).
An obsolete signature method maps to CWE-327. Weak RSA signature hashes
and SHA-1 delegation digests map to CWE-328. These rules set
`inherit_cwe_cvss` to `false` to leave the vulnerability score unset.
A resolver's validation failure alone identifies no weakness class.

**Read the mapping.** The registry maps 25 rules to eight distinct CWEs.
Each row lists one example and the number of rules that map to that
weakness. A single scan can match a rule many times.

| Weakness | Example rule | Mapped rules |
| --- | --- | ---: |
| [CWE-200 · Sensitive information exposure](https://cwe.mitre.org/data/definitions/200.html) | `ike.v1.aggressive.identity_exposed` | 1 |
| [CWE-298 · Certificate expiration validation](https://cwe.mitre.org/data/definitions/298.html) | `tls.cert.not_yet_valid` | 1 |
| [CWE-326 · Inadequate encryption strength](https://cwe.mitre.org/data/definitions/326.html) | `tls.cert.weak_key` | 2 |
| [CWE-327 · Broken or risky cryptographic algorithm](https://cwe.mitre.org/data/definitions/327.html) | `dns.dnssec.obsolete_signature` | 9 |
| [CWE-328 · Weak hash](https://cwe.mitre.org/data/definitions/328.html) | `dns.dnssec.weak_signature_hash` | 3 |
| [CWE-330 · Insufficient randomness](https://cwe.mitre.org/data/definitions/330.html) | `wallet.nonce.reuse` | 2 |
| [CWE-757 · Less secure algorithm selected during negotiation](https://cwe.mitre.org/data/definitions/757.html) | `tls.legacy.protocol_offered` | 4 |
| [CWE-1240 · Risky implementation of a cryptographic primitive](https://cwe.mitre.org/data/definitions/1240.html) | `wallet.key.published` | 3 |

**Trace an exported finding.** Match the JSON `finding_hash` to the Nuclei
`matcher-name` within one run. Follow `evidence_ids` back to `evidence[]`
in `scan.json` to check what the scanner observed.

| `scan.json` finding | Nuclei event | Interpretation |
| --- | --- | --- |
| `title` | `info.name` | Finding name |
| `description` | `info.description` | Context and impact. Email events also include evidence IDs when available |
| `remediation` | `info.remediation` | Mitigation |
| `references` | `info.reference` | Supporting sources |
| `severity` | `info.severity` | Finding severity |
| `cwe_ids` | `info.classification.cwe-id` | Weakness classification |
| `cvss_score`, `cvss_metrics` | `info.classification.cvss-score`, `info.classification.cvss-metrics` | Optional severity score and vector |

For the [recorded BadSSL import](../../README.md#63-defectdojo-vulnerability-management),
the scanner identified the accepted cipher and the protocol. The rule
`tls.transport.weak` supplied CWE-327 and guidance. DefectDojo displayed
the extracted values under **Results** and the six combined links under
**References**. A CWE identifies a weakness class. A specific product
vulnerability requires independent evidence.

## 10. Summary

| Field | Type | Meaning |
| --- | --- | --- |
| `target` | string | Canonical target locator |
| `finding_count` | integer | Number of findings |
| `truncated` | optional boolean | For a measured Bitcoin or Litecoin transaction page, `true` means the address summary reports more transactions than the page contains. JSON and the JSONL `scan_summary` omit this field when the page is unavailable or inapplicable. |
| `highest_severity` | enum or null | Highest finding severity |
| `readiness` | enum | Rolled-up readiness |
| `transport_mode`, `starttls_mode` | optional strings | Same TLS transport fields as `scan`, independent of the port |
| `nist_levels` | optional object | Key exchange categories by measurement basis |
| `nist_quantum_security_levels` | array of integers `0..5` or null | Sorted, distinct [levels](../reports/quscore-methods.md#nist-categories-and-quscore) from key exchange, certificate signatures, SSH host keys and wallet signatures. `null` if none is known |
| `nist_quantum_security_level_max` | integer `0..5` or null | Largest entry in the list, or `null` for an unknown list. It can come from any included algorithm |
| `failure_category` | string or null | Canonical top-level failure reason |
| `interpretation` | object or null | Evidence-derived posture interpretation |
| `quscore` | optional object | Primary assessment. Read `method` and `scope` before comparing numeric scores or letter ratings. |
| `quscore_reason` | optional string | Explains a limitation or why the scanner withheld a grade. |
| `signature_exposure` | optional array | Signing methods linked to their original evidence, independent of exchange protection and grade |

Each entry contains `evidence_id`, `role`, `algorithm`, optional `key_bits`,
`basis`, `status` and a human-readable `description`. Use `status` for the
algorithm class (`classical`, `post_quantum` or `unknown`). Use `basis` to
distinguish a local verification (`verified`) from a saved result (`reported`),
an observation (`observed`), an offer (`offered`), a header or record
(`declared`) or a scheme inferred from an address (`inferred`).
Read `role` for the use of the algorithm. Supported values are `tls_handshake`,
`certificate_issuer`, `indexer_certificate_issuer`, `ssh_host_key`,
`wallet_signing_scheme`, `dnssec_rrsig`, `dkim`, `arc_seal` and `arc_message`.
An absent array means the scan supplied no applicable signing method.

JSONL carries the array on `scan_summary`. SARIF uses the run property
`qureddy:signature_exposure`. CycloneDX stores the array as JSON in
`qureddy:scan.signature_exposure` and replaces evidence IDs with stable
references such as `evidence/0000`. The Rich table combines repeated
observations only when role, algorithm, key size, basis and status agree.

For TLS, `summary.quscore.method` is `quscore-tls-v2`. Its scope is
`session` for the primary negotiation, `tls_probe` for an alternate
negotiation or `tls_offer` for a legacy suite observation.
Read `raw_score` before applying `ceiling` and `score` after it.
Read signed point contributions from `factors[]`. Each transport factor
cites a single common evidence ID. The endpoint leaf has its own source.
Each [confirmed exposure category](../reports/quscore-methods.md#what-costs-points)
contributes at most one deduction. An existing negative factor for that
category carries the deduction. Otherwise an `exposure` factor cites the
supporting observation. Read every `exposure` entry in `factors[]`.
For a scored hybrid or post-quantum path, a successful separate classical
TLS 1.3 negotiation contributes one −30 exposure with that observation's
ID. A graded result has a ceiling of 689 when this exposure is confirmed.
The [TLS grade bands](../reports/quscore.md#2-how-do-i-read-my-grade) include B+.
An unresolved leaf leaves `rating` null with a numeric transport subtotal
and `status: provisional`. A cap that reduces a graded score sets
`status: limited`. Other graded TLS paths use `status: assessed`.
Finding exports include this score only when the finding cites the
transport evidence that earned it.
The JSONL `scan_summary` record carries the same `quscore` object, including
the rating and the factors that contributed to the score.

For [SSH](../scans/ssh.md#4-read-the-verdict), method `ssh-offers-v1`
and scope `offered` describe the algorithms advertised by one server.
Use each factor’s `source`, when present, to find its `evidence[].id`.
A hybrid offer can earn points while readiness stays `unknown`.

[IKE exposure](../reports/quscore-methods.md#7-ike-exposure) uses method
`ike-exposure-v2` and scope `ike_exposure`. The single factor cites the
decisive reply, transform or session in `source`. Finding exports include
the grade only when both `rule_id` and the evidence ID match.
A rejection can produce **600 C** while `readiness` stays `unknown`.
Silence or failed collection alone leaves `quscore` absent.
Wallet inventory also omits `quscore`.

For DNS, `summary.quscore` has method `dns-policy-v2` and scope `dns`.
The `outcome` selects a [registry message](../../src/qureddy/data/registry.json).
The `headline` summarizes routing, sender policy or a coverage gap. The
`reason` combines the observation, provisional score context and any remediation.

When DNSSEC and DANE earn full credit and coverage is complete, the
following outcomes apply in order.

| `summary.quscore.outcome` | Evidence |
| --- | --- |
| `spf_broad_pass` | The domain TXT observation has `dns.publication.state` equal to `broad_pass`. |
| `dmarc_missing` | The direct DMARC owner has no policy. An ancestor policy may apply. |
| `dane_complete` | Each selected route has a usable authenticated TLSA association. A live certificate match requires separate SMTP evidence. |

The Medium finding `dns.spf.broad_pass` cites the domain TXT evidence ID.
It also appears when another outcome takes priority, including in a
[saved snapshot](../scans/dns.md#reproduce-a-catch-all-spf-finding).

| JSON field | CycloneDX metadata property | Nuclei event metadata |
| --- | --- | --- |
| `outcome` | `qureddy:scan.dns_outcome` | `qureddy:dns_outcome` |
| `headline` | `qureddy:scan.headline` | `qureddy:headline` |
| `reason` | `qureddy:scan.quscore_reason` | `qureddy:quscore_reason` |

An insecure MX yields one **Low** finding, `dns.policy.insecure_mx`, with the MX
evidence ID. DNSSEC and DANE can both lose points for that same delegation.
A DNSSEC gap elsewhere yields **Low**, and incomplete DANE publication on
authenticated routes yields **Info**. QuReddy reports the primary policy gap
once and retains every control in the score breakdown. Nuclei emits one event
per finding. A scan with no findings produces an empty JSONL file.

Each factor's `source` matches an `evidence[].id`. Its `points` count toward
`units` out of a `budget` of 600. When `gaps` is empty, `status` is `assessed`.
With at least one measured control and one gap, `status` is `provisional`,
`score` and `raw_score` contain the earned score, and `rating` is null.
When applicable, `completion_max` shows the result if all open controls earn
full credit. CycloneDX carries it in `qureddy:scan.quscore_completion_max`.
With zero measured controls, `status` is `insufficient` and the score is null. See [standalone DNS scoring](../reports/quscore-methods.md#6-standalone-dns) for
the effect of live and imported evidence on the grade.

For [offline certificates](../reports/quscore-methods.md#5-offline-certificates),
`summary.quscore.method` is `certificate-v2` and `scope` is `certificate`.
`purpose` describes the subject key. The four factor categories are
`subject_key`, `issuer_signature`, `key_usage` and `validity`. Each measured
factor cites its evidence ID. Inspect `evidence[].certificate` for
`input_kind`, `public_key_oid`, `signature_hash`, `usage_readable`, `key_usage`,
`extended_key_usage` and any basic constraints. When `usage_readable` is true,
an omitted usage extension means it was absent.

Read `raw_score` before the `ceiling`, then `score` and `rating` after it.
`status` is `assessed`, `limited`, `adverse` or `insufficient`. Insufficient
assessments have null numeric scores and rating. A directory or bundle
cannot inherit an individual grade. See `summary.quscore_reason` for limits.
CSV keeps the 140-column layout and includes purpose, ceiling and measured
contributions in the Description tags. CBOM uses `qureddy:scan.quscore_*`
metadata properties alongside `qureddy:scan.quscore` when graded.

For email, `nist_quantum_security_levels` describes the observed inventory.
One saved session cannot establish the domain's best offer or floor.

| Email summary field | How to read it |
| --- | --- |
| `quscore` | Primary assessment. Use `scope`, `method` and `status` to interpret `score` and `rating`. |
| `policy_score` | Separate assessment of published controls when the primary assessment covers other evidence. |
| `delivery_scores` | Assessments keyed by delivery context evidence ID for batches or a single delivery when another subject is primary. |
| `quscore_reason` | Explanation when the report cannot assign a grade or needs to qualify it. |

For a verified SMTP connection, follow `summary.interpretation.evidence_refs`
to `evidence[].id`. The `tls.negotiation` entry describes the session. When
available, `tls.cert.signature` identifies its leaf. The issuer entry in
`summary.signature_exposure[].evidence_id` cites that leaf.
`summary.quscore.certificate_signature` names the issuer's algorithm.
`handshake_signature` stays `unreported` on this path. In native JSONL, read
`interpretation.evidence_refs` on the final `scan_summary` record.

A saved EHLO response can advertise STARTTLS without a subsequent handshake.
When published controls earn the primary grade, that session remains in
`delivery_scores` with `scope: transport`, `status: insufficient` and a null
score and rating. The SMTP finding points to its own evidence ID. When a
single measured session earns the primary grade, the publisher assessment
moves to `policy_score`. Neither subject borrows points from the other.

An unresolved policy check appears in `policy_gaps` on the corresponding
[assessment](../reports/quscore-methods.md#4-email). When a numeric policy subtotal has any
unresolved control, `rating` is `null` and `status` is `provisional`.
The limitation explains the possible range, even within one rating band. For domain checks, look up the gap in
`findings[].finding_type` and follow `evidence_ids` to the affected observations.
For a saved route, follow the delivery finding to its own `email.route` or
`email.policy`. A failed fetch on one route leaves the domain assessment
unchanged. Flat finding metadata uses `quscore_policy_gaps` for the
comma-separated codes when gaps exist.
A message keeps its own assessment even when policy is provisional.

A saved association marked `email.route.tlsa_unavailable` concerns the
specific peer. A DNS publication gap uses `email.dane.unassessed`.
For inherited DMARC, the assessment keeps `dmarc_alternatives` only when
unknown author existence leaves two different effective requests.

A Critical DNSSEC finding supplies the email interpretation's
`recommended_action` and contributes its finding type to `reason_codes`.
This preserves whether the failure came from a local check, a reported
verdict or a resolver diagnostic.

For a selected DMARC policy, `findings[].evidence_ids` lists the publisher
TXT answer first. The remaining references identify questions consulted
during [policy discovery](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10.1)
and any author existence checks used for `np`. If parsing stops at a
malformed record, that owner comes first. Preserve reference order.
Aggregate and failure reporting destinations each have their own trace.
Both start with the policy publisher, including for inherited policies.

For a missing [SMTP DANE association](https://www.rfc-editor.org/rfc/rfc7672#section-2.2),
the factor source and CSV `evidence_id` point to a secure negative TLSA
response. If several routes qualify, the first owner in lexical order
supplies that reference. The full list retains the other routes. A failed
lookup alone leaves the assessment unresolved and contributes no factor.
A bogus or malformed MX or TLSA answer yields a zero-point factor linked
to that answer. Adding a healthy backup route preserves the same source.

For DANE, `dns.rrset_sha256` fingerprints the whole answer. Only
[typed TLSA digests](https://www.rfc-editor.org/rfc/rfc6698.html#section-2.1)
can support publication points on replay. Raw certificate and key bytes
are excluded. Reimporting a positive answer with these extra fields can
change its evidence ID. Resolve links within the same report.

The `qureddy.scan.v2` field `summary.nist_levels` separates three
measurements. The JSONL summary carries the same object.

| Field | Evidence used | Example |
| --- | --- | --- |
| `negotiated` | Classified exchange from the primary TLS `hybrid_readiness` probe or a single verified live SMTP connection to the target | 3 |
| `best_offered` | Highest classified exchange observed across successful probes and offers | 5 |
| `floor` | Lowest such category, including any successful `classical_control` | 0 |

In this example the primary handshake reached category 3. The endpoint also
supported a category 5 alternative and a classical exchange. Zero records
a known classical category. A missing object means no usable classification
was established. An SSH offer alone leaves `negotiated` null. These fields
describe observed capability and do not establish certification or prove
that an attacker could force a downgrade.

For live SMTP, `best_offered` and `floor` stay null. The negotiated group can
have category 3 while the certificate issuer signature has level 0. Both
appear in the inventory. If the local certificate parser is unavailable,
the verified exchange keeps its own category. Saved SMTP receipts contribute
to inventory only. Nuclei puts `qureddy:nist_levels_negotiated` on the live
session event and keeps each finding's own `qureddy:nist_quantum_security_level`.

`summary.interpretation` contains the legacy `effective` readiness plus two
independent risk windows:

| Field | Values | Meaning |
| --- | --- | --- |
| `hndl_exposure` | `protected`, `protected_defeasible`, `at_risk`, `unknown` | Harvest-now-decrypt-later exposure |
| `hygiene_status` | `ok`, `action_needed`, `weak`, `unknown` | Present-day protocol and primitive hygiene |

The existing `effective` field remains unchanged for compatibility. The two
additional fields prevent a present-day hygiene finding from hiding a
post-quantum negotiation, or vice versa.

The `display` object is the CISO-facing wording for the same evidence. It is
derived by QuReddy and is safe to show directly in dashboards; consumers that
need stable filtering should continue to use the enum fields above.

| Field | Meaning |
| --- | --- |
| `display.overall_status` | Plain-language rollup, such as `Hybrid PQC protection with hardening required` |
| `display.quantum_protection` | What PQC key-exchange evidence was observed |
| `display.future_quantum_risk` | HNDL/downgrade interpretation in plain language |
| `display.current_hygiene` | Present-day protocol hardening interpretation |
| `display.evaluation` | Evidence-backed, protocol-neutral CISO evaluation object |
| `display.evaluation.summary` | Plain-language endpoint assessment |
| `display.evaluation.hndl_risk` | Explicit future Harvest-Now, Decrypt-Later risk statement |
| `display.evaluation.protection` | Observed post-quantum protection level |
| `display.evaluation.hardening` | Present-day hardening conclusion |
| `display.evaluation.recommended_action` | Evidence-backed next action |
| `display.evaluation.observed_facts` | Flat list of algorithms and certificate facts observed by the adapter |

For TLS, `recommended_action` and `display.evaluation.recommended_action` carry
the same decision. A hybrid or pure post-quantum handshake alone leaves
`axes.downgrade_resistance` unknown. A rejected classical control covers only
the tested group. An accepted classical group or a confirmed legacy cipher
takes precedence over that rejection. A classical signature can require a
signing upgrade independently of `axes.protocol_hygiene`.

## 11. Enumerated values

`observation_type`:

```text
negotiated
offered
observed
inferred
not_offered
not_testable
no_response
```

`readiness`:

```text
quantum_vulnerable
classically_weak
transitional_hybrid
quantum_safe
unknown
not_applicable
```

Failure values are listed in the
[failure category reference](failure-categories.md).

## 12. SSH example

Follow `ev-example` from the advertised key exchange to the finding.
This example uses fixed IDs and timestamps. The hybrid has no assigned
NIST category, and there is no host key offer. The
[SSH grading requirements](../reports/quscore-methods.md#3-ssh-offers) remain unmet.

```json
{
  "schema_version": "qureddy.scan.v2",
  "scan": {
    "scan_id": "scan-example",
    "started_at": "2026-07-27T00:00:00Z",
    "completed_at": "2026-07-27T00:00:01Z",
    "scanner_name": "ssh",
    "scanner_version": "<installed-version>",
    "status": "completed",
    "total_attempts": 1
  },
  "target": {
    "original_input": "ssh.example",
    "host": "ssh.example",
    "port": 22,
    "sni": null,
    "scheme": "ssh",
    "locator": "ssh://ssh.example:22"
  },
  "dependencies": [],
  "assets": [
    {
      "id": "asset-example",
      "asset_type": "ssh.endpoint",
      "locator": "ssh://ssh.example:22",
      "display_name": "ssh.example:22",
      "protocol": "ssh",
      "protocol_version": null,
      "algorithm": null,
      "primitive": null,
      "parameter_set_identifier": null,
      "key_size": null,
      "negotiated_group": null,
      "bom_ref": null,
      "oid": null,
      "nist_quantum_security_level": null
    }
  ],
  "evidence": [
    {
      "id": "ev-example",
      "asset_id": "asset-example",
      "evidence_type": "ssh.kex",
      "observation_type": "offered",
      "source": "qureddy.scanners.ssh.probe",
      "protocol": "ssh",
      "protocol_version": "2.0",
      "cipher_suite": null,
      "algorithm": "sntrup761x25519-sha512@openssh.com",
      "primitive": "kem",
      "parameter_set_identifier": "sntrup761",
      "nist_quantum_security_level": null,
      "negotiated_group": null,
      "probe_role": null,
      "expected_group": null,
      "probe_result": null,
      "failure_category": null,
      "confidence": "high",
      "notes": [
        "PQ hybrid KEX offered: sntrup761x25519-sha512@openssh.com"
      ]
    }
  ],
  "findings": [
    {
      "id": "finding-example",
      "asset_id": "asset-example",
      "evidence_ids": [
        "ev-example"
      ],
      "rule_id": "ssh.kex.hybrid_offered",
      "finding_type": "ssh.kex.hybrid_offered",
      "title": "SSH offers post-quantum hybrid key exchange (sntrup761x25519-sha512@openssh.com)",
      "description": "The server advertised a hybrid group. The selected exchange is unknown.",
      "severity": "info",
      "readiness": "unknown",
      "confidence": "high",
      "algorithm": "sntrup761x25519-sha512@openssh.com",
      "primitive": "kem",
      "parameter_set_identifier": "sntrup761",
      "key_size": null,
      "protocol": "ssh",
      "protocol_version": null,
      "negotiated_group": null,
      "bom_ref": null,
      "oid": null,
      "nist_quantum_security_level": null
    }
  ],
  "summary": {
    "target": "ssh://ssh.example:22",
    "finding_count": 1,
    "highest_severity": "info",
    "readiness": "unknown",
    "nist_quantum_security_levels": null,
    "failure_category": null
  }
}
```

## 13. JSONL projection

`--format jsonl` emits one compact record per finding, followed by any
`tls13_ciphersuite` rows and a final `scan_summary` object. Each suite row
identifies the explicit attempt in `evidence_id`. A generic handshake failure
gives `state: "inconclusive"` and `observation_type: "not_testable"`. When
another handshake negotiated that suite on the same asset and runtime,
`negotiated_evidence_id` links to the successful observation in `scan.json`.

The scan can finish with `status: "completed"` while the
`tls.tls13_ciphersuite_sweep` coverage receipt reports `partial` for a mix of
successful and inconclusive attempts or `failed` when all handshakes fail.
The summary repeats TLS `transport_mode` and preserves
a null `starttls_mode` for direct TLS. Check `status` and `failure_category`
for collection errors. IKE summaries include typed probe and dependency rows.

`--format nuclei` emits one Nuclei `ResultEvent` per finding. It places
the same finding hash in `matcher-name` and `meta["qureddy:finding_hash"]`.
If the Nuclei file is empty, check `finding_count` and `status` in the
native JSONL summary from the same run.

For the [SSH example](#12-ssh-example), the JSONL finding carries the
offered name in `info.metadata.algorithm` and sets
`info.metadata.negotiated_group` to null. Its `info.metadata.evidence_ids`
link to the offer in the JSON document.

Use `--format json` for the full report, including evidence behind the
finding IDs, or `--format cbom` for the cryptographic inventory.

## 14. Stability rules

Version 2 replaces the six TLS point subtotals with signed entries in
`summary.quscore.factors` and publishes the ceiling, scope and status.
The strict reader requires the current document version.

Breaking changes require a new `schema_version`. Version 2 may add optional
nested fields. Consumers must:

- select fields by name;
- accept additional nested fields;
- tolerate null optional values;
- resolve `asset_id` and `evidence_ids` instead of assuming array position;
- use the process exit code for scan completion;
- preserve `unknown` and `not_testable`.

Group reports from one execution by `scan.scan_id`. A new run gets a new
`qr-scan-` identifier and timestamps, even with `--deterministic`. That
flag affects [CBOM rendering](cbom.md#13-reproducibility).

Use `asset_id` and `evidence_ids` to follow links within a report. Across
runs, compare the [identity hashes](../architecture/scan-identity.md)
on assets and evidence and the `finding_hash` on conclusions. Keep each
occurrence when a hash repeats.

## 15. Related documentation

- [CLI reference](cli.md)
- [Failure categories](failure-categories.md)
- [Exit codes](cli/diagnostics.md#process-status)
- [CBOM output](cbom.md)
- [Machine output in CI](../reports/ci.md)
