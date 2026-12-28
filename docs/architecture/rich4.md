# Rich4 output architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](../explanation/architecture.md)

Rich4 turns a [`ScanResult`](../../src/qureddy/core/models.py) into an
80-column terminal report. TLS, SSH, IKE, certificate, wallet, DNS and email
scans share this renderer. Directory and image scans return Theia's CBOM
directly.

## Contents

1. [Purpose](#purpose)
2. [Canonical boundary](#canonical-boundary)
3. [Sections](#sections)
   - [DNS and email](#dns-and-email)
   - [Certificate order](#certificate-order)
4. [Identity and verbosity](#identity-and-verbosity)
5. [Warnings and failures](#warnings-and-failures)
6. [Module boundary](#module-boundary)
7. [Bundle and validation](#bundle-and-validation)

## Purpose

Use Rich4 to read the assessment, check which collectors ran and trace a
finding to its evidence. Use [native JSON](../reference/json-schema.md)
for automation and replay. Even at `-vvv`, Rich4 selects fields for display.
For the complete `summary.interpretation.reason_codes` list or the captured
probe excerpts, read `scan.json`.

## Canonical boundary

[`render_rich4`](../../src/qureddy/output/rich4/render.py) calls
[`build_index`](../../src/qureddy/output/index.py) before printing the header.
Each asset, evidence and finding index requires unique IDs. Each observation
must reference an asset, and each finding must reference an asset and
existing evidence.

```mermaid
flowchart TD
    accTitle: Checks before Rich4 prints a report
    accDescr: Duplicate identifiers or unresolved asset and evidence links stop the renderer before the header. Valid references allow the report to use the stored assessment.
    result["ScanResult"]:::focus --> unique{"Unique IDs per index?"}
    unique -->|No| stop["Stop before header"]
    unique -->|Yes| links{"References resolve?"}
    links -->|No| stop
    links -->|Yes| report["Render report"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

Rich4 reads the [posture interpretation](../explanation/posture-status-model.md#5-output-contract)
and scoped scores from `summary`. It can group observations and sort
findings without rerunning a collector or recalculating a grade.

## Sections

1. **Scan identity** shows the execution, target and assets. A domain target
   has no port even if a saved message records an SMTP connection.
2. **Assessment** shows QuScore or its limitation, readiness and highest
   severity. Signature methods, score factors and key observations appear
   when the result supplies them.
3. **Collectors** shows coverage and failure reasons. Subject-specific tables
   follow for DNS, mail and wallets. Rich4 groups cryptographic observations
   by state, then shows TLS 1.3 suite measurements and certificate details
   when available.
4. **Findings** lists selected rows by descending severity, then by ID.
   The compact email table includes the corresponding PEM heading when
   a finding references a public certificate.
5. **Traceability** counts the entire result. At `-vvv` the optional
   **Interpretation** comes first, followed by traceability, evidence and
   finding details and any recorded commands.
6. **Errors** appears for captured probe failures. **Run** gives status,
   timing, dependencies and build provenance. Public PEM blocks come last.

### DNS and email

The **DNS observations** table separates response state from reported
DNSSEC status. **TLSA publication** shows association fields and a digest
prefix. A published digest alone cannot establish a match with an SMTP peer.
The DNS assessment reports direct publication and coverage. DNS reports
with zero findings omit the findings section. If a severity filter hides
all DNS findings, the heading still reports the original count.

**SMTP connection** shows the recorded transport, peer and certificate
check for a session without a message. A recorded message can have
**Message and delivery context**, DKIM evidence and separate delivery
scores. A publisher grade appears as **Policy QuScore** when it accompanies
another assessment. Imported Postmaster data has its own table.

For DNS and email, only records with an algorithm, cipher suite or
negotiated group enter the generic cryptography tables. Domain policy
alone cannot populate the **Negotiated** rows.

### Certificate order

[`certificate_panel`](../../src/qureddy/output/rich4/tables.py) displays a
presented TLS chain in reverse wire order, retaining the original indices.
For a leaf and one intermediate, `Certificate chain[1]` precedes
`Certificate chain[0]`. [`Root observed`](../../src/qureddy/scanners/tls/_presented_chain.py)
means the last presented member was a self-signed CA. It does not establish trust.

For unchained inputs the panel describes the first certificate. At every
verbosity the appendix prints each available public PEM and its full
evidence ID in capture order, including repeated certificates. For TLS the
leaf comes first when available. Use the evidence ID to find the same
occurrence in `scan.json` and the bundle's `evidence.csv`.

## Identity and verbosity

| Level | What changes in the report |
| --- | --- |
| Default | Full scan and asset IDs, shortened long IDs in comparison tables. Negotiated and observed records appear individually. IKE shows individual responses. Other states usually show counts by runtime and protocol. |
| `-v` | Adds available factor sources for certificate, DNS and email assessments. |
| `-vv` | Expands the grouped cryptographic observations into rows. |
| `-vvv` | Adds full traceability IDs, evidence details, selected finding details, dependency paths and distinct probe commands. DNS shows source, observation time and full TLSA digests. Email expands skipped import and Postmaster scopes. |

Where supported, `--min-severity` filters the findings table and the
`-vvv` finding details in a standalone or selected Rich report. It leaves
the assessment, traceability totals, evidence and machine reports intact.
`NO_COLOR` disables color.

## Warnings and failures

- [`select_output`](../../src/qureddy/cli/_options.py) defaults to `rich4`
  for DNS and email and `rich` for the other five report commands. Both
  call Rich4. A single `rich` report to stdout or `-o FILE` emits an alias
  warning on stderr, including when `rich` was the default. Use `--format rich4`
  to skip it. Directory selections and standard bundles avoid this warning.
- A skipped or unavailable legacy OpenSSL runtime leaves compatibility
  cipher coverage incomplete. The [CLI](../../src/qureddy/cli/_execute.py)
  can warn on stderr. Rich4 also includes the advisory in saved reports
  when the runtime receipt records that gap.
- Each row in **Errors** requires a failed `probe_result`. A [failed SMTP connection](../../src/qureddy/scanners/email/report.py)
  appears in **Collectors** without an Errors table. An [SSH probe exception](../../src/qureddy/cli/ssh.py)
  ends a standalone Rich request before rendering. Both can return
  [exit code 2](../reference/exit-codes.md).

## Module boundary

| Change | Source |
| --- | --- |
| Section order, filters, PEM appendix | [`render.py`](../../src/qureddy/output/rich4/render.py) |
| Grades, observations and signature risk | [`assessment.py`](../../src/qureddy/output/rich4/assessment.py), [`signature.py`](../../src/qureddy/output/rich4/signature.py) |
| Evidence, certificates, findings and styling | [`tables.py`](../../src/qureddy/output/rich4/tables.py), [`styles.py`](../../src/qureddy/output/rich4/styles.py) |
| DNS, sessions, messages and email findings | [`domain.py`](../../src/qureddy/output/rich4/domain.py), [`email.py`](../../src/qureddy/output/rich4/email.py), [`email_domain.py`](../../src/qureddy/output/rich4/email_domain.py) |
| Compact IDs and PEM headings | [`rich4/index.py`](../../src/qureddy/output/rich4/index.py) |
| Distinct invocations and captured failures | [`commands.py`](../../src/qureddy/output/rich4/commands.py), [`errors.py`](../../src/qureddy/output/rich4/errors.py) |

## Bundle and validation

[`_render_projection_files`](../../src/qureddy/cli/_render.py) always writes
`scan.rich.txt` at `-vvv` with all findings for `--output-dir`. A directory
selected with `-o` keeps the requested verbosity and filter. See the
[CLI destinations](../reference/cli.md#10-output-formats) and the
[filename decision](rich4-cutover-adr.md).

The [bundle validator](../../scripts/validate_output_bundle.py) compares
required sections, scanner identity and finding values with `scan.json`.
[Score checks](../../scripts/validate_score_rich.py) compare visible grades
in their own rows, including separate delivery assessments.
