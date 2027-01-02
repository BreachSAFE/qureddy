<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# How to scan a TLS endpoint

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Scans](README.md)

Use `qureddy scan tls` to check which versions, key exchanges and
cipher suites a listener accepts. Each scan makes several connections.
Choose the connection mode for that port and replace each example host
with a service you are authorized to test.

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Scan a direct TLS endpoint](#2-scan-a-direct-tls-endpoint)
3. [Scan a STARTTLS endpoint](#3-scan-a-starttls-endpoint)
4. [Machine output](#4-machine-output)
5. [Read the verdict](#5-read-the-verdict)
6. [Troubleshoot](#6-troubleshoot)
7. [Custom SNI](#7-custom-sni)
8. [Related documentation](#8-related-documentation)

## 1. Prerequisites

[Install QuReddy](../getting-started/install.md) and [select a supported OpenSSL build](../getting-started/install.md#7-select-openssl-for-tls).
Check the local executable before contacting a target.

```sh
qureddy --version
qureddy capabilities
```

Confirm that the selected OpenSSL supports `X25519MLKEM768`. Set
`QUREDDY_OPENSSL` to the absolute executable path if the wrong build
is selected. A [capability check](../reference/cli/capabilities.md)
only reports what the local installation can test.

## 2. Scan a direct TLS endpoint

Use direct TLS when the server expects a TLS handshake immediately.
HTTPS defaults to port 443. Specify the port for another listener,
such as IMAP over TLS on 993.

```sh
qureddy scan tls www.example.org
qureddy scan tls mail.example.org:993
```

Read each terminal report separately. QuReddy tests TLS 1.3 hybrid
groups, pure ML-KEM groups and a classical X25519 control. It probes
cipher suites separately, checks older TLS versions and records the
certificates the server presents. Certificate inventory does not
establish chain trust.

For each TLS 1.3 suite, QuReddy reuses a key exchange that succeeded on
the same endpoint and OpenSSL runtime. If the group probes found none,
OpenSSL offers its default groups. The server can then select a different
group, such as P-256.

Read `inconclusive` as the outcome of one attempt. For example, a server
can negotiate `TLS_AES_256_GCM_SHA384` with `MLKEM1024` and return alert
40 on a different offer. [RFC 9846 §6.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-6.2)
defines that alert as a failure to agree on security parameters. It leaves
the cause open. The suite table links the successful handshake under
`Negotiated in`. QuScore keeps its original evidence reference.

## 3. Scan a STARTTLS endpoint

Use the cleartext port and the application's upgrade protocol. To check
the IMAP service on port 143, request the IMAP upgrade before TLS.

```sh
qureddy scan tls mail.example.org:143 --starttls imap
```

[![On the usual IMAPS port, TLS starts immediately. On the cleartext IMAP port, choose the IMAP STARTTLS profile and check that the server accepts the upgrade before examining TLS.](../diagrams/scanners/imap-starttls.svg)](../diagrams/scanners/imap-starttls.svg)

`scan.starttls_mode` records the requested upgrade. Check for a
negotiated TLS session in `evidence[]` before concluding it worked.
The [STARTTLS catalog](../reference/starttls-profiles.md#3-profile-catalog)
lists all 14 modes. Some [cipher checks require direct TLS](../reference/starttls-profiles.md#5-failure-and-coverage-states).

For SMTP, use `scan tls` with `--starttls smtp` to examine TLS options.
To check one connection with peer verification, follow the
[SMTP walkthrough](../masterclasses/email-security.md#check-a-live-smtp-connection).

## 4. Machine output

To compare reports from the same scan, write a [bundle](../reference/cli/output.md)
to a fresh directory. Save the exit status before inspecting the files.

```sh
qureddy scan tls mail.example.org:143 --starttls imap --output-dir reports/imap
```

Check `manifest.json` for the published files. Use `scan.json` for
evidence and `scan.cdx.json` for the cryptographic inventory.
For a single JSON document on stdout, run the following separately.
It starts a new scan and sends diagnostics to stderr.

```sh
qureddy scan tls www.example.org --format json > tls.json 2> tls.log
```

## 5. Read the verdict

Open `reports/imap/scan.json` from the bundle. A completed scan can
still have missing checks. Read the fields in this order.

| Field | What to check |
| --- | --- |
| `scan.status`, `summary.failure_category` | Check for a collection error even if some probes succeeded. |
| `coverage[]` | Inspect the scope, state and reason for each incomplete or skipped check. |
| `evidence[]` | Compare `probe_role` and `expected_group` with `observation_type` and `negotiated_group`. A requested group alone establishes no peer support. |
| `summary.interpretation.display.evaluation.hardening` | Check which TLS versions to disable. If the server accepted TLS 1.1 and rejected TLS 1.0, the instruction names only TLS 1.1. A separate hybrid key exchange recommendation stays in `recommended_action`. |
| `summary.quscore` | Read the [scope, status and factors](../reports/quscore-methods.md#scoring-pillars). A provisional transport subtotal leaves the certificate assessment open. |
| `summary.readiness` and `summary.highest_severity` | A successful hybrid exchange can coexist with a critical finding. Review each finding separately. |
| `summary.interpretation.hndl_exposure` | Check whether a classical fallback was also observed. |

In PDF and HTML reports, **CWE exposure** leads the row when findings cite
weaknesses. For example, `CWE-327 ×12` means 12 findings cite CWE-327.
Use the evidence IDs in **Findings** to trace them to individual probes.

**TLS offered** lists the TLS versions observed in the CBOM, newest first.
For example, `1.3, 1.2, 1.0` leaves the status of TLS 1.1 open until you
check coverage for an explicit rejection or an incomplete probe.
**Unconfirmed** means the CBOM contains no observed TLS version.

The **Score based on** box identifies the source of the **BreachSAFE Score**.
The line below the boxes identifies the session, probe or offer and its
evidence ID. The [score breakdown](../reports/quscore-methods.md#scoring-pillars)
shows which observations changed the grade.

Try this on the [saved Cloudflare PQ test report](../samples/tls/pq.cloudflareresearch.com.json)
from the repository root with `jq`. To check your IMAP scan, change the
filename to `reports/imap/scan.json`.

```sh
jq -r '.evidence[] |
  select(.probe_role == "hybrid_readiness" or .probe_role == "classical_control") |
  [.probe_role, .expected_group, .observation_type, .negotiated_group,
   .failure_category] | @tsv' docs/samples/tls/pq.cloudflareresearch.com.json
```

| Probe | Requested | Recorded outcome |
| --- | --- | --- |
| `hybrid_readiness` | `X25519MLKEM768` | Negotiated `X25519MLKEM768` |
| `classical_control` | `X25519` | Negotiated `X25519` on a separate connection |

The listener accepted both. The report labels that combination
[`transitional_hybrid` and `protected_defeasible`](../concepts/posture-status-model.md#3-many-to-many-examples).
The classical fallback cost [30 points](../reports/quscore.md#4-what-do-the-reports-show).
Check the client’s session log to learn which exchange protected a
specific transfer. If the control timed out, repeat it before concluding
that the server requires hybrid exchange.

For STARTTLS, [compare three configurations of the same PostgreSQL listener](../reports/compare-scans.md#3-compare-three-postgresql-configurations).

## 6. Troubleshoot

For [exit 2](../reference/cli/diagnostics.md#process-status), check the host, port,
connection mode and [failure category](../reference/failure-categories.md).
For exit `3`, repeat the local capability check. For exit `4`, check the
target syntax, options and output path. Use `-vv` for diagnostic logs on
stderr. The [timeout](../reference/cli/tls.md) applies to
each probe, so the entire scan can take longer.

## 7. Custom SNI

To reach a virtual host on a specific listener, supply its DNS name as
Server Name Indication (SNI). The connection still goes to the IP address.

```sh
qureddy scan tls 192.0.2.10:443 --sni www.example.org
```

[Check the requested name and response](tls-sni.md) separately.
The command line alone cannot establish which virtual host replied.

## 8. Related documentation

- [Understanding TLS security in an era of accelerating cryptographic threats](../masterclasses/tls-security.md) · [Verify hybrid enforcement in production](../masterclasses/tls-security.md#7-establishing-assurance-across-the-infrastructure)
- [Compare evidence across scans](../reports/compare-scans.md)
- [Read JSON in CI](../reports/ci.md)
- [Generate a CBOM](../reports/cbom.md)
- [CLI reference](../reference/cli/tls.md)
