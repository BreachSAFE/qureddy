# QuReddy application deep dive

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Contributors](README.md)

[![Maintainer reference](https://img.shields.io/badge/QuReddy-maintainer%20reference-8250df?style=flat-square)](https://github.com/BreachSAFE/qureddy)

Why can two reports for the same mail server have different grades?
`scan tls` with `--starttls smtp` measures endpoint capabilities.
`scan email` with a server and port checks one SMTP connection.
The distinction starts in the command parser and follows the evidence
all the way to the exported finding.

## Contents

1. [Scope and source of truth](#1-scope-and-source-of-truth)
2. [Repository map](#2-repository-map)
3. [Runtime call graph](#3-runtime-call-graph)
4. [Canonical data model](#4-canonical-data-model)
5. [Collection contracts and registry](#5-collection-contracts-and-registry)
6. [TLS pipeline](#6-tls-pipeline)
7. [SSH and IKE pipelines](#7-ssh-and-ike-pipelines)
8. [Evaluation and policy](#8-evaluation-and-policy)
   - [Certificate capture and replay](#certificate-capture-and-replay)
   - [Wallet inventory](#wallet-inventory)
   - [DNSSEC and DANE](#dnssec-and-dane)
   - [Email routing and score scopes](#email-routing-and-score-scopes)
9. [Output projections](#9-output-projections)
10. [Errors, logging, retries, and exit codes](#10-errors-logging-retries-and-exit-codes)

## 1. Scope and source of truth

Seven commands assemble a [`ScanResult`](../../src/qureddy/core/models.py).
For a discrepancy in a bundle, compare the report with `scan.json` first.
HTML and PDF also depend on `scan.cdx.json`. The two artifact commands return
a CycloneDX cryptography bill of materials (CBOM) from Theia directly.

See the [CLI reference](../reference/cli.md) for arguments, the
[JSON contract](../reference/json-schema.md) for serialized records and
[QuScore](../quscore.md) for grading rules.

## 2. Repository map

[`pyproject.toml`](../../pyproject.toml) installs `qureddy.cli:main`.
Importing [`cli/__init__.py`](../../src/qureddy/cli/__init__.py) registers
the commands on Typer's `scan_app`. Follow a handler to its first decision.

| `qureddy scan` | Command handler | Where to look next |
| --- | --- | --- |
| `tls` | [`scan_tls`](../../src/qureddy/cli/scan.py) | [`_run_tls_scan`](../../src/qureddy/scanners/tls/scanner.py) checks OpenSSL capabilities |
| `ssh` | [`scan_ssh_cmd`](../../src/qureddy/cli/ssh.py) | [`read_kexinit_offer`](../../src/qureddy/scanners/ssh/probe.py) reads the server's proposals |
| `ike` | [`scan_ike_cmd`](../../src/qureddy/cli/ike.py) | [`_probe_plan`](../../src/qureddy/scanners/ike/scanner.py) chooses transports and modes |
| `cert` | [`scan_cert_cmd`](../../src/qureddy/cli/cert.py) | [`scan_certificates`](../../src/qureddy/scanners/cert/scanner.py) parses local files |
| `wallet` | [`scan_wallet_cmd`](../../src/qureddy/cli/wallet.py) | [`scan_wallet`](../../src/qureddy/scanners/wallet/scanner.py) dispatches by chain |
| `dns` | [`scan_dns_cmd`](../../src/qureddy/cli/dns.py) | [`check_dns` and `import_dns`](../../src/qureddy/scanners/dns/report.py) separate live and saved records |
| `email` | [`scan_email_cmd`](../../src/qureddy/cli/email.py) | [`smtp_target` and `resolve_input`](../../src/qureddy/scanners/email/detect.py) identify the source |
| `dir` | [`scan_directory`](../../src/qureddy/cli/artifact.py) | [`_validate_directory_reference`](../../src/qureddy/scanners/artifact/adapter.py) checks a local path |
| `image` | [`scan_image`](../../src/qureddy/cli/artifact.py) | [`_validate_image_reference`](../../src/qureddy/scanners/artifact/adapter.py) checks an OCI reference |

## 3. Runtime call graph

[`_RootGroup.parse_args`](../../src/qureddy/cli/main.py) routes a domain,
web origin or `.eml` immediately after `scan` to `scan email`. For example,
`qureddy scan example.org` and `qureddy --email example.org` reach the same parser.

```mermaid
flowchart TD
    accTitle: Which commands reach the report renderers
    accDescr: TLS, IKE and wallet use the shared executor. SSH, certificates, DNS and email build results through command-specific paths. Directory and image scans return Theia CBOM bytes directly.
    shared["TLS, IKE, wallet"] --> run["_execute_scan"]
    run --> report["ScanResult"]:::focus
    other["SSH, cert, DNS, email"] --> report
    report --> render["_render"]:::result
    files["Directory or image"] --> theia["cbomkit-theia"]
    theia --> bytes["Theia CBOM"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

[`_execute_scan`](../../src/qureddy/cli/_execute.py) calls `scanner.scan` and
returns a result and exit code. SSH handles exceptions in `_run_ssh_probe`.
All seven handlers pass their result to [`_render`](../../src/qureddy/cli/_render.py).

For `dir` and `image`, [`_scan_artifact`](../../src/qureddy/cli/artifact.py)
calls [`CbomkitTheiaAdapter.run`](../../src/qureddy/scanners/artifact/adapter.py).
The adapter checks the returned JSON for a CycloneDX document. `--output`
writes `CollectionResult.artifact_cbom` byte for byte. Standard output adds
a trailing newline if needed. These commands bypass scoring and bundling.

## 4. Canonical data model

Use `scan.json` to reconstruct a finding and check what the collector measured.

1. `Finding.asset_id` identifies the assessed asset. One domain target can
   own several delivery assets.
2. `Finding.evidence_ids` links the conclusion to its `Evidence` records.
   [`Finding.primary_evidence`](../../src/qureddy/core/models.py) selects the
   main observation. A DNS lookup can support a signature on a child delivery.
3. [Coverage receipts](../../src/qureddy/core/coverage.py) record which
   checks ran. A skipped check and a clean check can both yield zero findings.

[`canonicalize_inventory`](../../src/qureddy/core/ids.py) resolves crypto
metadata, assigns stable identities and rewrites temporary evidence links.
Repeated occurrences keep distinct IDs. `scan_id` identifies one execution,
while `finding_hash` identifies a conclusion across runs.
[`build_index`](../../src/qureddy/output/index.py) rejects duplicate IDs
and dangling links when building the renderer's lookup tables.

## 5. Collection contracts and registry

- **Which collector can run?** TLS, SSH and IKE call
  [`CollectorRegistry.select_scanner`](../../src/qureddy/core/registry.py).
  It matches a [`ScanSource`](../../src/qureddy/core/contracts.py) against
  capabilities and tool policy in registration order, then checks that the
  selected collector implements `ScanCollector`. Wallet creates `WalletScanner` directly.
- **Which guidance belongs to a finding?** [`guidance_fields`](../../src/qureddy/core/rules.py)
  looks up `rule_id` in [`data/registry.json`](../../src/qureddy/data/registry.json).
  It merges citations and, for eligible findings, descriptions and remediation.
  DNS and email keep their own wording. The finding model uses the same
  registry for CWE and CVSS mappings.

TLS rule conditions live in [`core/policy.py`](../../src/qureddy/core/policy.py).
The [proposed crypto registry](../reference/crypto-registry.md) is a design document.

## 6. TLS pipeline

[`build_s_client_args`](../../src/qureddy/scanners/tls/connection.py) prepares
OpenSSL for direct TLS or a [`--starttls` upgrade](../reference/starttls-profiles.md).
[`ScanTarget.transport_fields`](../../src/qureddy/core/target_models.py)
records `scan.transport_mode` as `direct` or the upgrade name. With
`--starttls smtp` both `transport_mode` and `starttls_mode` are `smtp`.
The SNI name can differ from the connection host.

[`_run_tls_scan`](../../src/qureddy/scanners/tls/scanner.py) checks local
runtimes, collects [hybrid, pure post-quantum and classical control probes](../../src/qureddy/scanners/tls/_collection.py)
and classifies the results. The control needs a handshake failure to support
a rejection finding. A connection timeout alone cannot establish rejection.

[`collect_optional_axes`](../../src/qureddy/scanners/tls/_optional_axes.py)
adds protocol and cipher sweeps, individual TLS 1.3 suite observations and
the presented certificate chain. STARTTLS leaves the direct TLS selector
unavailable because OpenSSL owns the upgraded socket. Check coverage for
`native_selector_requires_direct_tls` or a skipped legacy helper before
attributing a missing cipher measurement to the server.

## 7. SSH and IKE pipelines

### SSH

[`read_kexinit_offer`](../../src/qureddy/scanners/ssh/probe.py) parses the
banner and KEXINIT lists before login. An [`offered` score](../../src/qureddy/core/ssh_score.py)
requires classified key exchange and host key offers from one server.
The server's list alone cannot establish what a client negotiated.

### IKE

[`IKEScanner`](../../src/qureddy/scanners/ike/scanner.py) calls
[`IkeScanAdapter`](../../src/qureddy/scanners/ike/adapter.py) for IKEv1 Main,
IKEv1 Aggressive and IKEv2. With `--nat-t`, each mode tries UDP 4500 first.
A response skips that mode's fallback to a different target port. Responder
observations alone cannot establish an authenticated tunnel, so IKE is ungraded.

## 8. Evaluation and policy

[`scan_readiness`](../../src/qureddy/scanners/common/rollup.py) prioritizes
a positive post-quantum finding backed by negotiated or observed evidence.
With offers alone, a classical weakness takes precedence. Severity remains
independent. A TLS endpoint grade requires a measured version and cipher suite.

[`validate_assessment`](../../src/qureddy/core/score_policy.py) checks the
method and scope against the scanner and recomputes certificate, DNS and
email assessments from linked evidence during result validation.

### Certificate capture and replay

`scan cert` reads local PEM or DER and preserves each certificate, even a
valid block after a malformed one. TLS records the server's presented chain
with wire positions. Neither source alone proves a trusted path.

On capture and replay, [`CertificateDetails`](../../src/qureddy/core/certificate.py)
passes each public PEM to [`certificate_fields`](../../src/qureddy/core/certificate_identity.py).
The validator requires one public `CERTIFICATE` block per observation,
derives its fingerprint and, when available, the public key digest.
Conflicting identity fields fail validation. Only a verified self-signature
lets QuReddy attribute the subject's key size to the signer.

[`score_certificate`](../../src/qureddy/core/certificate_score.py) needs
exactly one successful observation from a single file. It assesses subject
key, issuer signature, usage and validity at `scan.started_at`. An unresolved
factor, multiple observations or directory input leaves the grade empty.

### Wallet inventory

[`_parse_wallet_target`](../../src/qureddy/cli/wallet.py) validates the public
address and chain locally. The [indexer](../../src/qureddy/scanners/wallet/indexer.py)
receives the Bitcoin or Litecoin address. [Ethereum](../../src/qureddy/scanners/wallet/ethereum.py)
uses JSON-RPC. The provider's TLS certificate is separate from the
[wallet identity](../../src/qureddy/core/asset_identity.py). Wallet scans are ungraded.

### DNSSEC and DANE

[`mail_records`](../../src/qureddy/scanners/common/dns_routes.py) collects
direct policy TXT records, CAA, MX and up to eight SMTP TLSA questions.
[`dns_evidence`](../../src/qureddy/scanners/common/dns_evidence.py) retains
the question, response state and derived facts while excluding raw TXT values.

- The system resolver leaves trust indeterminate. A configured test zone
  can [verify a direct positive answer](../../src/qureddy/scanners/common/dns_verify.py)
  against a pinned DNSKEY.
- A [configured validator](../../src/qureddy/scanners/common/dns_validator.py)
  uses authenticated DNS over TLS. [`_trust`](../../src/qureddy/scanners/common/dns_query.py)
  accepts the AD bit on a complete, matching reply. If AD is clear, `insecure`
  requires proof of unsigned delegation or NSEC3 Opt-Out. Local chain
  validation remains `not_run`.

[`assess_dns`](../../src/qureddy/core/dns_score.py) requires measurable SPF,
DMARC, MTA-STS indicator, TLS-RPT, CAA, DNSSEC and DANE controls for a grade.
Full DANE credit requires secure MX selection and usable authenticated TLSA
records at `_25._tcp.<mx>` for every selected route. Missing routes leave a
gap. Null MX makes SMTP DANE inapplicable. Publication alone cannot establish
a certificate match with an SMTP peer.

A [snapshot import](../architecture/dns-evidence.md) can succeed even if
every saved lookup failed. Saved claims cannot earn DNSSEC or DANE credit.

### Email routing and score scopes

[`_import_input`](../../src/qureddy/cli/email.py) selects a source for the
[email report builder](../../src/qureddy/scanners/email/report.py). A domain
alone follows this path when live collection is allowed.

```mermaid
flowchart TD
    accTitle: Source selection for a bare email domain
    accDescr: With no message file or pipe, an explicit inbox takes priority. Otherwise QuReddy checks the configured local directory, then the configured inbox, then live publisher policy.
    domain["Bare domain"]:::focus --> explicit{"Explicit inbox?"}
    explicit -->|Yes| inbox["Read inbox"]:::result
    explicit -->|No| local{"Local profile?"}
    local -->|Yes| saved["Read domain file"]:::result
    local -->|No| configured{"Configured inbox?"}
    configured -->|Yes| inbox
    configured -->|No| policy["Check publisher"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

`--inbox` selects [MailHog or IMAPS](../../src/qureddy/scanners/email/inbox.py).
`QUREDDY_EMAIL_DIR` and `QUREDDY_EMAIL_INBOX` supply the [configured sources](../reference/email-profiles.md).
[Publisher checks](../../src/qureddy/scanners/email/publisher.py) can add
HTTPS evidence for MTA-STS and BIMI without opening SMTP. Inbox checks
also support [DKIM and ARC key lookups](../../src/qureddy/scanners/email/signing_dns.py).

A file or pipe bypasses bare-domain routing. Stdin and `.eml` supply original
messages. A named JSON file can supply a verifier receipt. `--offline` requires
explicit local input and bypasses configured sources. A saved `--dkim-key`
allows local signature verification.

[`connect_smtp`](../../src/qureddy/scanners/email/submission.py) uses
implicit TLS for `HOST:465` and STARTTLS for other bare ports. An explicit
`smtp://` (STARTTLS) or `smtps://` (implicit TLS) overrides the port rule.
The client verifies the peer, sends EHLO after TLS and records the session
and leaf from one connection. It never logs in, sends mail or retries in plaintext.

[`delivery_scope`](../../src/qureddy/core/email_scope.py) can assess a
`message` or `transport` separately. Complete SMTP measurements plus a
message digest establish `delivery` scope. DKIM signatures must match the
asset, digest and author domain. Receiver or Postmaster evidence can support
a `provider` score. Published DNS controls have `policy` scope.
[`email_scores`](../../src/qureddy/core/email_score.py) keeps companion
publisher and delivery scores when needed. In exports, use
`result.quscore_for(finding)` to select the assessment linked to each finding.

## 9. Output projections

[`select_output`](../../src/qureddy/cli/_options.py) routes repeated `--format`
flags with `-o DIRECTORY` to selected files. `--output-dir` includes standard
reports, requested extras and a manifest.

- [`_render_projection_files`](../../src/qureddy/cli/_render.py) writes
  `scan.json`, `scan.jsonl`, `scan.csv`, `scan.md` and full-detail `scan.rich.txt`.
  [JSONL](../../src/qureddy/output/jsonl.py) emits findings, applicable TLS 1.3
  suite rows and a final summary. `--format nuclei` emits findings only.
  SARIF and OCSF are also opt-in.
- [`build_cbom_payload`](../../src/qureddy/output/cbom.py) supplies both
  `scan.cdx.json` and `cbom.md`. Requested HTML and PDF reports pass the same
  bundled CBOM bytes to [`breachsafe-pdf`](../../src/qureddy/output/document.py).
  [Email checks](../../src/qureddy/output/email_document.py) compare the
  converted report's identity, grade and scope with the result.
- [`certificate_artifacts`](../../src/qureddy/output/certificate_files.py)
  adds `certificate.pem` and `evidence.csv` only when public PEM is present.
  Both preserve repeated occurrences and TLS wire order. Join the CSV to
  `scan.json` by evidence ID because a fingerprint can repeat.

[`publish_bundle`](../../src/qureddy/cli/_bundle.py) writes `manifest.json`
last with the size and SHA-256 digest of each artifact.

## 10. Errors, logging, retries, and exit codes

[`_result_exit_code`](../../src/qureddy/cli/_execute.py) can return success
when optional TLS measurements are missing. DNS and email render a failure
report before [exiting with code 2](../reference/exit-codes.md) for a summary failure.

TLS [retries](../../src/qureddy/core/retry.py) apply to selected failure categories.
`--timeout` bounds each probe. `--log` keeps TLS diagnostics in a separate file.
