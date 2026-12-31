<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Endpoint scanner implementation

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

A TLS server can negotiate a hybrid exchange on one connection and
accept a classical fallback on another. SSH stops at the server’s list of offers.
An IKE rejection identifies the outcome of one proposal. Check what
each scanner collected before attributing a choice to a client.

## Contents

1. [TLS pipeline](#tls-pipeline)
2. [Legacy TLS observations](#legacy-tls-observations)
3. [TLS assessment](#tls-assessment)
4. [SSH and IKE pipelines](#ssh-and-ike-pipelines)
5. [SSH](#ssh)
6. [IKE](#ike)

## TLS pipeline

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

## Legacy TLS observations

The [recorded BadSSL example](../masterclasses/architecture.md#4-follow-a-badssl-finding)
shows why a finding and an inventory component can cite different evidence.

1. [`collect_legacy_lane`](../../src/qureddy/scanners/tls/_collection.py)
   records the TLS 1.0 sweep as `tls.legacy.protocol` and each accepted suite
   as a separate `tls.legacy.cipher` observation.
2. [`weak_ciphers`](../../src/qureddy/core/ciphers.py) recognizes
   `DES-CBC3-SHA` as 3DES. [`_weak_cipher_findings`](../../src/qureddy/scanners/tls/_legacy_findings.py)
   sets `algorithm` to the observed name and `rule_id` to `tls.transport.weak`.
   The finding links to the protocol sweep through `evidence_ids`. The
   [registry](../architecture/assessment.md#rule-guidance) supplies `CWE-327`
   and remediation guidance.
3. The [CSV writer](../../src/qureddy/output/csv_fields.py) takes `algorithm`
   from the finding and `cipher_suite` from its primary evidence. The sweep
   has no single suite, so that cell stays empty. The [CBOM builder](../../src/qureddy/output/cbom_legacy.py)
   reads the individual cipher observations to inventory the accepted suites.

## TLS assessment

Resolve each `summary.quscore.factors[].source` against `evidence[].id`.
The [replay validator](../../src/qureddy/core/score_policy.py) recalculates
the score from the observations. To see why two negotiations have opposite
effects on one score, run this query from the repository root with `jq`.

```sh
jq -r '
  INDEX(.evidence[]; .id) as $records
  | .summary.quscore.factors[]
  | $records[.source] as $row
  | select($row.probe_role != null)
  | [$row.probe_role, .factor, .points] | @tsv
' docs/samples/tls/pq.cloudflareresearch.com.json
```

The `hybrid_readiness` probe supplied `X25519MLKEM768` (+125), TLS 1.3
(+140) and AES-256-GCM (+110). The `classical_control` probe succeeded
with `X25519` alone (−30). The filter omits the issuer signature and
legacy exposures. Include those to reproduce the
[600 (C) session score](../reports/quscore.md#cloudflare-pq-test-600-c).

## SSH and IKE pipelines

Both scanners stop before authentication. SSH returns a list of algorithms
the server offers. Each IKE reply describes what happened to one proposal.
[Compare the two exchanges](../images/ssh-ike.svg).

## SSH

For `qureddy scan ssh ssh.example.org:22 --format rich`, follow the offer from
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
server. The scorer excludes failed and inferred records.
At least one `ssh.kex` record must have a value for
`nist_quantum_security_level`. Zero means classified with no NIST
category. An absent value cannot establish that baseline. A recognized
hybrid without a level can still earn credit alongside a classified
exchange. The [SSH point table](../reports/quscore-methods.md#3-ssh-offers)
shows how the best exchange and the weakest fallback affect the grade.

## IKE

[`IKEScanner`](../../src/qureddy/scanners/ike/scanner.py) calls
[`IkeScanAdapter`](../../src/qureddy/scanners/ike/adapter.py) for IKEv1 Main,
IKEv1 Aggressive and IKEv2. With `--nat-t`, each mode tries UDP 4500 first.
A reply skips that mode's fallback to a different target port.
The [IKE scorer](../../src/qureddy/core/protocol_score.py) uses the
`ike.exposure` bands in the [registry](../../src/qureddy/data/registry.json).
One factor cites the observation behind the lowest applicable
[exposure grade](../reports/quscore-methods.md#7-ike-exposure).
Compare [SSH offers with IKE replies](../masterclasses/architecture.md#ssh-offers-and-ike-replies)
or [trace three rejections to one finding](../masterclasses/ike.md#2-reconstruct-a-rejection).

[Scanner contract](../reference/scan-contract.md) · [OpenSSL runtimes](../concepts/legacy-openssl.md) · [Assessment](../architecture/assessment.md)
