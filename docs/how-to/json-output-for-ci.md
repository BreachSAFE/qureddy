# Capture machine-readable output for CI

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

Save the scan report and check the process exit code first. Then decide
whether the evidence meets your pipeline's policy. A scan can exit `0`
with high-severity findings or too little evidence to assign a grade.

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Capture a result](#2-capture-a-result)
3. [Branch on the exit code](#3-branch-on-the-exit-code)
4. [Read fields with jq](#4-read-fields-with-jq)
5. [Scan several targets](#5-scan-several-targets)
6. [Aggregate results](#6-aggregate-results)
7. [Separate diagnostics](#7-separate-diagnostics)
8. [Handle failed scans](#8-handle-failed-scans)
9. [Nuclei-compatible JSONL](#9-nuclei-compatible-jsonl)
10. [Schema stability](#10-schema-stability)
11. [Related documentation](#11-related-documentation)

## 1. Prerequisites

Use Bash, a running Docker engine and `jq` on the host.
Start in a fresh, writable job directory. Docker needs registry access
to pull `latest`. The scans use files inside the image with networking
disabled. See [your first scan](../tutorials/your-first-scan.md) for setup.

## 2. Capture a result

Run sections 2 through 4 in the same Bash shell. This example checks one
public certificate. The [native JSON report](../reference/json-schema.md)
goes to `scan.json`. Docker and QuReddy write diagnostics to `scan.log`.

```bash
set -eu
status=0
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan cert /tests/artifacts/certs/ml_dsa_87.pem --format json \
  > scan.json 2> scan.log || status=$?
```

The sample exits `0`. Capturing the status immediately keeps a failed scan
visible even when the runner uses `set -e`. For JSON and a CycloneDX
inventory from one scan, [save an evidence bundle](../../README.md#71-generate-a-complete-evidence-package)
and use its `scan.json`.

## 3. Branch on the exit code

Stop before evaluating findings if Docker or QuReddy failed. Configure
the job to retain both files on failure.

```bash
if [ "$status" -ne 0 ]; then
  printf 'Scan exited %s. Check scan.log and scan.json.\n' "$status" >&2
  exit "$status"
fi
```

Use the [exit code table](../reference/exit-codes.md#2-the-codes) to
identify the next action. A report can exist after a failed scan.

[![Preserve a failed command status. After a successful scan, require one complete report, an assessed certificate grade and only permitted finding severities.](../diagrams/guides/certificate-ci-policy.svg)](../diagrams/guides/certificate-ci-policy.svg)

<details>
<summary>Decide whether a certificate report passes the example CI policy</summary>

```mermaid
flowchart TD
    accTitle: Decide whether a certificate report passes the example CI policy
    accDescr: Preserve a failed command status. After a successful scan, require one complete report, an assessed certificate grade and only permitted finding severities.
    Exit{"Command exited 0?"}:::focus
    Exit -->|No| Preserve["Return the command status"]
    Exit -->|Yes| Report{"One completed report?"}
    Report -->|No| Block["Fail the policy check"]
    Report -->|Yes| Grade{"Certificate grade assessed?"}
    Grade -->|No| Block
    Grade -->|Yes| Findings{"All severities allowed?"}
    Findings -->|No| Block
    Findings -->|Yes| Pass["Pass the policy check"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 4. Read fields with jq

Check what QuReddy assessed and which rules produced findings.

```bash
jq '{target: .target.locator, status: .scan.status,
     assessment: (.summary.quscore | {scope, status, score, rating}),
     reason: .summary.quscore_reason,
     findings: [.findings[] | {rule_id, severity}]}' scan.json
```

The sample scored **850 (A+)** for the ML-DSA-87 certificate. Its status
is `assessed` and both findings are informational. The grade covers the
[certificate](../quscore-methods.md#5-offline-certificates) at scan time. A live
service needs its own TLS assessment.

This example policy requires one completed report with an assessed
certificate grade and accepts only informational, low and medium findings.
Use it as the final check in the job. Adjust the accepted severities to
your policy.

```bash
jq -se '
  length == 1 and (.[0] |
    .schema_version == "qureddy.scan.v2" and
    .scan.scanner_name == "cert" and .scan.status == "completed" and
    .summary.failure_category == null and
    .summary.quscore.scope == "certificate" and
    .summary.quscore.status == "assessed" and
    (.summary.quscore.score | type == "number") and
    (.findings | type == "array") and
    .summary.finding_count == (.findings | length) and
    all(.findings[]; .severity | IN("info", "low", "medium"))
  )
' scan.json
```

`jq` prints `true` and exits `0` for this sample. When the policy rejects
a report, `jq` prints `false` and exits `1`. Treat any nonzero result as a failed check. The filter
also rejects empty input, multiple reports and malformed JSON.

## 5. Scan several targets

To exercise both outcomes, run this separate job in a fresh directory.
Keep each report beside its own log. Stop on a command failure so the
next step cannot summarize an incomplete batch as successful.

```bash
set -eu
mkdir scans
for name in ml_dsa_87 two_cert_chain; do
  docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
    scan cert "/tests/artifacts/certs/$name.pem" --format json \
    > "scans/$name.json" 2> "scans/$name.log"
done
```

## 6. Aggregate results

Both commands exit `0`. Compare the grade status and high or critical
findings side by side.

```bash
jq -s 'map({
  target: .target.locator,
  status: .scan.status,
  grade: .summary.quscore.status,
  score: .summary.quscore.score,
  reason: .summary.quscore_reason,
  review: [.findings[] | select(.severity == "high" or .severity == "critical")
            | .rule_id]
})' scans/*.json
```

The chain has high-severity findings, including `tls.cert.expired`.
Its grade status is `insufficient` and its score is `null` because
[certificate grading](../quscore-methods.md#5-offline-certificates) requires a
single certificate. Keep the findings and supply one certificate per
file for individual grades. The [example policy](#4-read-fields-with-jq)
returns `false` for `scans/two_cert_chain.json`.

## 7. Separate diagnostics

Keep stdout and stderr separate. Even a successful run can include Docker
pull messages on stderr. Add `-v` to the scan command for diagnostics.
The certificate scanner also accepts `--json-logs`, but Docker messages
can still make the combined log unsuitable for a JSON parser.

## 8. Handle failed scans

If the scan wrote a report, inspect the failure and incomplete checks.
The query returns `null` for `gaps` when the report omits `coverage`.
If the report is missing or unreadable, check the exit code and log.

```bash
jq -e '{status: .scan.status, failure: .summary.failure_category,
        gaps: (.coverage | if . == null then null else
          map(select(.state != "complete") | {scope, state, reason})
        end)}' scan.json
```

Use [failure categories](../reference/failure-categories.md) for diagnosis.
Check coverage even on exit `0`. For example, the
[saved email delivery](../../README.md#71-generate-a-complete-evidence-package) has a `limited`
grade for one delivery, a `not_run` SMTP certificate check and `unknown`
domain readiness. A delivery grade cannot establish domain readiness.

## 9. Nuclei-compatible JSONL

Use `--format nuclei` for a consumer such as
[DefectDojo](../../README.md#63-defectdojo-vulnerability-management) that expects one
Nuclei `ResultEvent` per finding.

```bash
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline --format nuclei \
  > findings.jsonl 2> findings.log
```

The saved delivery produces two events. Match
`meta["qureddy:finding_hash"]` to `findings[].finding_hash` in the native
report. Use [native JSONL](../reference/json-schema.md#13-jsonl-projection)
when the consumer needs the scan summary as well.

## 10. Schema stability

Check `schema_version` before applying a rule. Read fields by name,
allow additional fields and preserve null scores as missing evidence.
See the [stability rules](../reference/json-schema.md#14-stability-rules).

## 11. Related documentation

- [Sample output](sample-output.md)
- [JSON output schema](../reference/json-schema.md)
- [Exit codes](../reference/exit-codes.md)
- [Failure categories](../reference/failure-categories.md)
- [Documentation index](../README.md)
