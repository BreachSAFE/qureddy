# QuReddy application deep dive

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](README.md)

[![Maintainer reference](https://img.shields.io/badge/QuReddy-maintainer%20reference-8250df?style=flat-square)](https://github.com/BreachSAFE/qureddy)

A TLS scan can produce both a weak-cipher finding and a cryptographic
inventory from the same exchange. The scanner records what the server
accepted. The shared core links observations to assets and findings, and
the CLI passes the resulting `ScanResult` to the report writers.
Directory and container image scans follow a separate inventory path.

Start with the [system architecture](architecture.md) for the runtime boundaries.
Use the [command table](#command-handlers-and-packages) to find a handler or
[trace the BadSSL finding](#6-tls-pipeline) to see which code supplies
each field. For a hands-on exercise, [compare reports from one certificate scan](../masterclasses/architecture.md#5-compare-the-same-finding).

## Contents

1. [Scope and source of truth](#1-scope-and-source-of-truth)
2. [Scan capabilities and report flow](#2-scan-capabilities-and-report-flow)
   - [Command handlers and packages](#command-handlers-and-packages)
3. [Runtime call graph](#3-runtime-call-graph)
4. [Canonical data model](#4-canonical-data-model)
5. [Collection contracts and registry](#5-collection-contracts-and-registry)
6. [TLS pipeline](#6-tls-pipeline)
7. [SSH and IKE pipelines](#7-ssh-and-ike-pipelines)
   - [SSH](#ssh)
   - [IKE](#ike)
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
[QuScore scoring rules](../quscore-methods.md).

## 2. Scan capabilities and report flow

Start with the service or asset you want to assess. Follow the scan to
its evidence, QuScore and available reports. Directory and image
inventories go straight to CycloneDX.

[TLS](#6-tls-pipeline) ·
[SSH and IKE](#7-ssh-and-ike-pipelines) ·
[Scoring](#8-evaluation-and-policy) ·
[Reports](#9-output-projections)

[![The map shows TLS scores for BadSSL, Cloudflare’s PQ test endpoint and the PQC lab. Seven native scanners produce a ScanResult with evidence, findings and 11 report formats. Theia produces a CycloneDX CBOM directly for directories and container images.](../diagrams/architecture/scanner-service-map.svg)](../diagrams/architecture/scanner-service-map.svg)

[Open the full-size map](../diagrams/architecture/scanner-service-map.svg)

### Command handlers and packages

[Match an input to its collector](architecture.md#scan-types-and-scoring-scope)
before following the calls below. Paths start at [`src/qureddy/`](../../src/qureddy/).

The [import contract in `pyproject.toml`](../../pyproject.toml) sets
`cli > output > scanners > core`. A package can import any layer below it.
For example, [Rich4](../../src/qureddy/output/rich4/render.py) imports
`SEVERITY_ORDER` from [`scanners/common/rollup.py`](../../src/qureddy/scanners/common/rollup.py).
Scanners cannot import Rich4. The CLI owns the call to the renderer.

The installed entry point is [`qureddy.cli:main`](../../src/qureddy/cli/main.py).
Importing [`cli/__init__.py`](../../src/qureddy/cli/__init__.py) registers
the commands on Typer's `scan_app`. Follow each handler to the code that collects evidence.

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

TLS, IKE and wallet use [`_execute_scan`](../../src/qureddy/cli/_execute.py).
It calls `scanner.scan` and returns a result and exit code. For TLS,
[`NativeTLSCollector`](../../src/qureddy/collectors/native.py) forwards the
parsed target and timeout to [`TLSScanner.scan`](../../src/qureddy/scanners/tls/scanner.py).
SSH handles exceptions in [`_run_ssh_probe`](../../src/qureddy/cli/ssh.py).
Certificate, DNS and email handlers call their own report builders.
All seven handlers pass the result to [`_render`](../../src/qureddy/cli/_render.py).

For `dir` and `image`, [`_scan_artifact`](../../src/qureddy/cli/artifact.py)
calls [`CbomkitTheiaAdapter.run`](../../src/qureddy/scanners/artifact/adapter.py).
The adapter checks the returned JSON for a CycloneDX document. `--output`
writes `CollectionResult.artifact_cbom` byte for byte. Standard output adds
a trailing newline if needed. These commands bypass scoring and bundling.

<details>
<summary>Trace the calls between packages in Mermaid</summary>

```mermaid
flowchart TD
    accTitle: QuReddy packages and the two report paths
    accDescr: The CLI routes native scans to scanners. Shared core code supplies identities and registry guidance. Scanners return a ScanResult to the CLI for rendering. Directory and image commands write Theia's CBOM directly.
    CLI["cli/main.py<br/>Route the command"]:::focus
    CLI -->|Native scan| Scan["scanners/<br/>Collect and assess evidence"]
    Data["data/registry.json"] --> Rules["core/rules.py<br/>Merge guidance"]
    Rules -->|Rule metadata| Result["core/models.py<br/>ScanResult"]:::focus
    IDs["core/ids.py"] -->|Assign IDs and link evidence| Result
    Scan -->|Assemble| Result
    Result -->|Return to CLI| Render["cli/_render.py<br/>Dispatch requested formats"]
    Render -->|Same result| Reports["output/<br/>Render each report"]:::result
    CLI --> Dir["scan dir"]
    CLI --> Image["scan image"]
    Dir --> Adapter["scanners/artifact/adapter.py<br/>Run Theia"]
    Image --> Adapter
    Adapter -->|artifact_cbom| Inventory["cli/artifact.py<br/>Write the CBOM"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 4. Canonical data model

Use `scan.json` to reconstruct a finding and check what the collector measured.

1. `Finding.asset_id` identifies the assessed asset. A scan of one domain can
   include several delivery assets.
2. `Finding.evidence_ids` links the conclusion to its `Evidence` records.
   [`Finding.primary_evidence`](../../src/qureddy/core/models.py) selects the
   main observation. A DNS lookup can support a signature on a child delivery.
3. For a missing observation, find the collector and scope in
   [`coverage[]`](../../src/qureddy/core/coverage.py). If `state` is
   `partial`, `failed` or `not_run`, check `reason` and `failure_category`.

[`canonicalize_inventory`](../../src/qureddy/core/ids.py) resolves crypto
metadata, assigns stable identities and rewrites temporary evidence links.
Repeated occurrences keep distinct IDs. `scan_id` identifies one execution,
while `finding_hash` identifies a conclusion across runs. The order of
assembly depends on when the scanner has enough evidence to assess it.

| Path | When identifiers become stable |
| --- | --- |
| [TLS](../../src/qureddy/scanners/tls/scanner.py) and [email](../../src/qureddy/scanners/email/report.py) | The scanners canonicalize the inventory before computing the final summary. A factor can cite its source directly. |
| [Certificate file](../../src/qureddy/scanners/cert/scanner.py) | The scanner builds a summary first. `canonicalize_scan_result` uses the old-to-new ID map to update finding links and summary references. |

On reload, [`ScanResult._validate_assessment`](../../src/qureddy/core/models.py)
checks the scanner, scoring method, scope and recorded signature exposure.
[`validate_assessment`](../../src/qureddy/core/score_policy.py) recomputes
certificate, DNS and email assessments where applicable. The
[source build used in the PostgreSQL lab](../quscore-methods.md#8-archived-scoring)
also checks recorded TLS scores against their evidence and reconstructs
SSH scores from the server’s offers and linked findings.

[`build_index`](../../src/qureddy/output/index.py) rejects duplicate IDs
and dangling links when building renderer lookup tables. A valid link
can still point to the wrong subject. Compare the linked observation
with the finding's claim.

## 5. Collection contracts and registry

- **Which collector can run?** TLS, SSH and IKE call
  [`CollectorRegistry.select_scanner`](../../src/qureddy/core/registry.py).
  It matches a [`ScanSource`](../../src/qureddy/core/contracts.py) against
  capabilities and tool policy in registration order, then checks that the
  selected collector implements `ScanCollector`. Wallet creates `WalletScanner` directly.
- **Which guidance belongs to a finding?** [`guidance_fields`](../../src/qureddy/core/rules.py)
  looks up `rule_id` in [`data/registry.json`](../../src/qureddy/data/registry.json).
  Registered rules merge unique citations in scanner-first order. A DNS
  or email rule, a DNS or email asset, or a finding that already has a
  hash keeps its existing wording. This includes a `tls.cert.*` finding
  on an SMTP asset. Other new findings also merge distinct description
  and remediation sentences. `Finding` derives CWE IDs from the rule
  and fills missing CVSS from the first mapped CWE when available.

[`core/policy.py`](../../src/qureddy/core/policy.py) classifies TLS key
exchange probes. The [legacy cipher rules](#6-tls-pipeline) run separately.
The [registry guide](../reference/crypto-registry.md) separates guidance,
algorithm metadata and eligibility for a grade.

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

The [recorded BadSSL example](../masterclasses/architecture.md#4-follow-a-badssl-finding)
shows why a finding and an inventory component can cite different evidence.

1. [`collect_legacy_lane`](../../src/qureddy/scanners/tls/_collection.py)
   records the TLS 1.0 sweep as `tls.legacy.protocol` and each accepted suite
   as a separate `tls.legacy.cipher` observation.
2. [`weak_ciphers`](../../src/qureddy/core/ciphers.py) recognizes
   `DES-CBC3-SHA` as 3DES. [`_weak_cipher_findings`](../../src/qureddy/scanners/tls/_legacy_findings.py)
   sets `algorithm` to the observed name and `rule_id` to `tls.transport.weak`.
   The finding links to the protocol sweep through `evidence_ids`. The
   [registry](#5-collection-contracts-and-registry) supplies `CWE-327`
   and remediation guidance.
3. The [CSV writer](../../src/qureddy/output/csv_fields.py) takes `algorithm`
   from the finding and `cipher_suite` from its primary evidence. The sweep
   has no single suite, so that cell stays empty. The [CBOM builder](../../src/qureddy/output/cbom_legacy.py)
   reads the individual cipher observations to inventory the accepted suites.

## 7. SSH and IKE pipelines

Both scanners stop before authentication. SSH returns a list of algorithms
the server offers. Each IKE reply describes what happened to one proposal.
[Compare the two exchanges](../images/ssh-ike.svg).

### SSH

For `qureddy scan ssh github.com:22 --format rich`, follow the offer from
the socket to the terminal.

[![The SSH handler selects a collector. The probe reads KEXINIT before login. The scanner classifies offers and builds a summary. The CLI renders ScanResult with Rich.](../diagrams/architecture/ssh-rich.svg)](../diagrams/architecture/ssh-rich.svg)

1. **Dispatch.** [`scan_ssh_cmd`](../../src/qureddy/cli/ssh.py) passes the
   selected [`NativeSSHCollector`](../../src/qureddy/collectors/native.py)
   to `_run_ssh_probe`. The collector forwards the target and timeout to
   [`SSHScanner.scan`](../../src/qureddy/scanners/ssh/scanner.py).
2. **Collect.** `_scan_ssh` reads the server offer once. It records key
   exchanges, host keys, ciphers, MACs and compression algorithms.
3. **Return.** `_build_ssh_success_result` assembles the findings, evidence
   and summary. [`_render_one`](../../src/qureddy/cli/_render.py) maps
   `--format rich` to `render_rich4` and sends the report to the selected stream.

[`read_kexinit_offer`](../../src/qureddy/scanners/ssh/probe.py) parses the
banner and KEXINIT lists before login. An [`offered` score](../../src/qureddy/core/ssh_score.py)
requires successful, classified key exchange and host key offers from one
server. The source build excludes failed and inferred records.
At least one `ssh.kex` record must have a value for
`nist_quantum_security_level`. Zero means classified with no NIST
category. An absent value cannot establish that baseline. A recognized
hybrid without a level can still earn credit alongside a classified
exchange. The [SSH point table](../quscore-methods.md#3-ssh-offers)
shows how the best exchange and the weakest fallback affect the grade.

### IKE

[`IKEScanner`](../../src/qureddy/scanners/ike/scanner.py) calls
[`IkeScanAdapter`](../../src/qureddy/scanners/ike/adapter.py) for IKEv1 Main,
IKEv1 Aggressive and IKEv2. With `--nat-t`, each mode tries UDP 4500 first.
A response skips that mode's fallback to a different target port. Responder
observations alone cannot establish an authenticated tunnel. Confirmed
IKEv1 support scores 300 (F) for protocol exposure.
Compare [SSH offers with IKE replies](../masterclasses/architecture.md#ssh-offers-and-ike-replies)
or [trace three rejections to one finding](../masterclasses/ike.md#2-reconstruct-a-rejection).

## 8. Evaluation and policy

[`build_scan_summary`](../../src/qureddy/scanners/common/posture.py) assigns
readiness from the interpretation, ranks finding severity separately and
calls `scan_quscore` for the applicable assessment. Read each field in context.

| Field | How to interpret it |
| --- | --- |
| `summary.readiness` | The [default rollup](../../src/qureddy/scanners/common/rollup.py) prioritizes observed or negotiated post-quantum evidence. With offers alone, a classical weakness takes precedence. Unresolved PQ measurements can leave readiness unknown. |
| `summary.highest_severity` | The highest severity among the findings. A hybrid negotiation can coexist with a severe finding about another enabled protocol. |
| `summary.quscore` | A grade for its stated scope. TLS needs a measured version and cipher suite. [Email](../../src/qureddy/scanners/email/posture.py) can have a grade with readiness `unknown`. [DNS](../../src/qureddy/scanners/dns/report.py) uses `not_applicable` for readiness. |

To explain a TLS score, start with `summary.quscore.factors`. Resolve each
nonempty `source` against `evidence[].id`. The source build checks these references
and points when reloading the result. For an aggregate penalty, use
`protocols_offered` and `weak_ciphers_found` to identify the affected
versions and families. The [BadSSL breakdown](../quscore.md#badssl-398-f)
shows how the factors add up to **398 (F)**.

### Certificate capture and replay

`scan cert` reads local PEM or DER and preserves each certificate, even a
valid block after a malformed one. TLS records the server's presented chain
with wire positions. Neither source alone proves a trusted path.

On capture and replay, [`CertificateDetails`](../../src/qureddy/core/certificate.py)
passes each public PEM to [`certificate_fields`](../../src/qureddy/core/certificate_identity.py).
The validator requires one public `CERTIFICATE` block per observation,
derives its fingerprint and, when available, the public key digest.
Conflicting identity fields fail validation. For a single offline certificate,
only a verified self-signature establishes that the subject key signed it.

For a TLS assessment, the source build verifies RSA and ECDSA leaf
signatures against the captured chain. An unknown issuer key size earns
[zero TLS certificate points](../quscore-methods.md#leaf-issuer-signature-max-90). A supported
signature with the same limitation can earn [40 points offline](../quscore-methods.md#where-the-points-come-from).

[`score_certificate`](../../src/qureddy/core/certificate_score.py) needs
exactly one successful observation from a single file. It assesses subject
key, issuer signature, usage and validity at `scan.started_at`. An unresolved
factor, multiple observations or directory input leaves the grade empty.

### Wallet inventory

[`_parse_wallet_target`](../../src/qureddy/cli/wallet.py) validates the public
address and chain locally. The [indexer](../../src/qureddy/scanners/wallet/indexer.py)
receives the Bitcoin or Litecoin address. [Ethereum](../../src/qureddy/scanners/wallet/ethereum.py)
uses JSON-RPC. The [provider TLS probe](../../src/qureddy/scanners/wallet/transport.py)
opens a separate connection to the primary provider. The [account](../../src/qureddy/core/asset_identity.py)
remains the single asset, even after an indexer fallback. See
[certificate and wallet identities](../masterclasses/architecture.md#certificate-and-wallet-identities).
Wallet scans are ungraded.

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

A [snapshot import](dns-evidence.md) can succeed even if
every saved lookup failed. Saved claims cannot earn DNSSEC or DANE credit.

### Email routing and score scopes

[`_import_input`](../../src/qureddy/cli/email.py) selects a source for the
[email report builder](../../src/qureddy/scanners/email/report.py). For a bare domain with live checks
enabled, QuReddy uses the first configured source in the order below.
If a local profile is configured, [a missing or ambiguous domain file](../../src/qureddy/scanners/email/profile.py)
stops the scan before it contacts an inbox or checks publisher policy.

[![Bare domain source order. An explicit inbox takes priority, then a local directory, then a configured inbox. Without a configured source QuReddy checks publisher policy.](../diagrams/scanners/email-source-selection.svg)](../diagrams/scanners/email-source-selection.svg)

<details>
<summary>Follow each branch of the email source decision</summary>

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

</details>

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
publisher and delivery scores when needed.

For a finding row, [`quscore_metadata_for`](../../src/qureddy/core/models.py)
calls `quscore_for(finding)`. It selects the relevant subject. A DNS
resolver failure in an email report carries no email grade, even when
the publisher policy earned one. Copying `summary.quscore` into every
[CSV row](../../src/qureddy/output/csv_prisma.py) would misattribute that score.

## 9. Output projections

Use the [report diagram](../images/report-outputs.svg) to identify the writer.
For a specific finding, [compare IDs in the output files](../explanation/architecture.md#which-fields-survive-each-export)
before investigating how a downstream tool imported them.

[`select_output`](../../src/qureddy/cli/_options.py) chooses a destination.
A single format normally writes to stdout. For HTML and PDF,
[`report_name`](../../src/qureddy/cli/_bundle.py) uses the host, port and
UTC completion time for endpoint scans and the `report` stem for other scans.
Use `-o FILE` to choose a filename. Repeated `--format` flags write
named files in the current directory or in `-o DIRECTORY`. A single
format with an existing directory also selects file mode. `--output-dir`
adds the standard reports and a manifest. It cannot be combined with `-o`.

- [`_render_projection_files`](../../src/qureddy/cli/_render.py) writes
  `scan.json`, `scan.jsonl`, `scan.csv`, `scan.md` and full-detail `scan.rich.txt`.
  [JSONL](../../src/qureddy/output/jsonl.py) emits findings, applicable TLS 1.3
  suite rows and a final summary. `--format nuclei` emits findings only.
  SARIF and OCSF are also opt-in.
- [`build_cbom_payload`](../../src/qureddy/output/cbom.py) supplies both
  `scan.cdx.json` and `cbom.md`. Requested HTML and PDF reports pass the same
  bundled CBOM bytes to [`breachsafe-pdf`](../../src/qureddy/output/document.py).
  A standalone document request builds the CBOM in memory. The
  [email checks](../../src/qureddy/output/email_document.py) compare the
  rendered header’s identity, grade and scope with the result. For PDF,
  the check reads the first page with `pdftotext`.
- [`certificate_artifacts`](../../src/qureddy/output/certificate_files.py)
  adds `certificate.pem` and `evidence.csv` only when public PEM is present.
  Both preserve repeated occurrences and TLS wire order. Join the CSV to
  `scan.json` by evidence ID because a fingerprint can repeat.

[`publish_bundle`](../../src/qureddy/cli/_bundle.py) writes `manifest.json`
last with the size and SHA-256 digest of each artifact. It stages the
files first and attempts rollback if a replacement fails. A valid manifest
establishes which bytes were published. To check the exported fields,
[compare projections from the same run](../masterclasses/architecture.md#5-compare-the-same-finding).

## 10. Errors, logging, retries, and exit codes

The [exit code](../reference/exit-codes.md#2-the-codes) tells the caller
whether the command succeeded. To decide whether the evidence is sufficient
for a policy check, inspect the result separately.

| Exit | Where to look | Example |
| --- | --- | --- |
| `0` | [`_result_exit_code`](../../src/qureddy/cli/_execute.py) and `coverage[]` | An optional TLS measurement timed out. Other observations still support a finding. |
| `2` | [`_run_ssh_probe`](../../src/qureddy/cli/ssh.py) and `summary.failure_category` | On `SSHProbeError`, Rich exits after a diagnostic. JSON also carries a failure document. DNS and email render a report for a summary failure. |
| `3` | [Local dependencies](../reference/exit-codes.md#1-applicability-by-scanner) | The runner cannot use the required OpenSSL or `ike-scan` executable. |
| `4` | [CLI options](../reference/cli.md) | The caller requested retries without selecting which failures to retry. |
| `70` | [Report rendering](../../src/qureddy/cli/_render.py) and [publication](../../src/qureddy/cli/_bundle.py) | The scan produced a result but the writer failed to publish the bundle. |

TLS [retries](../../src/qureddy/core/retry.py) apply to the failure
categories selected with `--retry-on`. The `--timeout` limit applies to
each probe. Use `--log` to keep TLS diagnostics separate from the report
and [capture the exit status](../reference/exit-codes.md#4-worked-examples)
before running another command.
