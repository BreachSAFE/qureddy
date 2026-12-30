# Compare scans after a configuration change

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reports](README.md)

A PostgreSQL server gained **85 points** after the administrator enabled
hybrid key exchange. A separate probe still negotiated `X25519` alone.
[Compare the three saved reports](#3-compare-three-postgresql-configurations) to see which
configuration required every client to use ML-KEM.

## Contents

1. [Match the inputs](#1-match-the-inputs)
2. [Check the evidence](#2-check-the-evidence)
3. [Compare three PostgreSQL configurations](#3-compare-three-postgresql-configurations)

## 1. Match the inputs

[Choose the scan](../scans/README.md) that measures the control you changed.
For example, an SMTP policy record describes what the domain publishes.
A [verified SMTP connection](../reference/cli/smtp.md#smtp-server-targets)
shows what a particular gateway negotiated.

For a TLS change, repeat the scan against the same authorized host, port,
SNI name and connection mode. Keep the collector settings fixed. Save
each run in a [separate output directory](../reference/cli/output.md)
and record its [exit code](../reference/cli/diagnostics.md#process-status).

[![Repeat the scan against the same listener and check probe coverage before comparing the results.](../diagrams/guides/compare-tls.svg)](../diagrams/guides/compare-tls.svg)

## 2. Check the evidence

| Compare in `scan.json` | What to check |
| --- | --- |
| [Asset and run IDs](../architecture/scan-identity.md) | Match the asset across runs. Use `scan.scan_id` to keep each run’s exports together. |
| `coverage[]` | Compare each runtime’s coverage. A timeout can leave a [partial sweep](../concepts/legacy-openssl.md#coverage-and-limits) with valid observations for suites the server already accepted. |
| [Findings and observations](trace-a-finding.md) | Follow `findings[].evidence_ids` within each run. Compare the observed group, protocol or certificate. |
| `summary.quscore` | Compare scores under the same scope and method. Check which factors changed and whether any deductions still apply. |

## 3. Compare three PostgreSQL configurations

The three [archived assessments](quscore-methods.md#8-archived-scoring)
used the same listener, `--starttls postgres` and ML-DSA-87 certificate.
Only the server’s [`ssl_groups` setting](../reference/starttls-profiles.md#32-postgresql-comparison) changed.

| Saved CBOM | `ssl_groups` | Exchange points | Lowest observed category | Archived QuScore |
| --- | --- | ---: | ---: | ---: |
| [Classical](../samples/tls/postgres-before.cdx.json) | `X25519:prime256v1` | 40 | 0 | **710 B** |
| [Hybrid enabled](../samples/tls/postgres-after.cdx.json) | `X25519MLKEM768:X25519:prime256v1` | 125 | 0 | **795 A** |
| [ML-KEM only](../samples/tls/postgres-pure.cdx.json) | `MLKEM1024` | 180 | 5 | **850 A+** |

The hybrid handshake used a [category 3 component](quscore-methods.md#nist-categories-and-quscore).
The floor stayed at 0 because the listener still allowed a classical
exchange. The third configuration required clients to support ML-KEM-1024.

Run this query from the repository root. Each row shows the target,
upgrade mode, scoring method, credited group, exchange points, floor,
total and [coverage by state](cbom.md#5-evidence-limits).

```sh
jq -r '
  def prop($name): .metadata.properties[] | select(.name == $name) | .value;
  [prop("qureddy:scan.coverage") | fromjson | .state] as $states |
  (prop("qureddy:scan.quscore_factors") | fromjson | .factors[] |
    select(.category == "pq_kex")) as $exchange |
  [prop("qureddy:target.locator"), prop("qureddy:target.starttls_mode"),
   prop("qureddy:scan.quscore_method"), $exchange.factor, $exchange.points,
   prop("qureddy:scan.nist.floor"), prop("qureddy:scan.quscore"),
   ($states | group_by(.) | map("\(length) \(.[0])") | join(", "))] | @tsv
' docs/samples/tls/postgres-before.cdx.json \
  docs/samples/tls/postgres-after.cdx.json \
  docs/samples/tls/postgres-pure.cdx.json
```

All three runs show **4 complete, 2 not_run**. The primary OpenSSL
runtime completed all four protocol sweeps. The legacy helper lacked
PostgreSQL STARTTLS support, and the native probe required direct TLS.

Each run earned 670 points before key exchange. The base contributed 300,
TLS 1.3 added 140, AES-256-GCM added 110 and the issuer signature added 90.
The archived method also awarded [30 points for rejecting older TLS versions](quscore-methods.md#clean-legacy-bonus-max-30).
The [current TLS method](quscore-methods.md#2-tls-and-starttls) uses those
checks for grade eligibility and tops out at 820.
