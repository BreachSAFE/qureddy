# Use cases and live examples

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

Choose a scan by the question you need to answer. Then check the
coverage and evidence before deciding what changed. Run network scans
only against targets you are authorized to test.

## Contents

1. [Choose the right scan](#1-choose-the-right-scan)
2. [Read the result](#2-read-the-result)
3. [Compare two scans](#3-compare-two-scans)

## 1. Choose the right scan

| Question | Procedure | Evidence limit |
| --- | --- | --- |
| Can a web service negotiate hybrid key exchange? | [Scan TLS](scan-tls.md#2-scan-a-direct-tls-endpoint), optionally [by IP with SNI](scan-ip-with-sni.md) | Inspect the negotiated group and the separate classical control. |
| Does the service support an upgrade to TLS? | [Check STARTTLS](scan-tls.md#3-scan-a-starttls-endpoint) | A direct TLS listener on another port cannot answer this. |
| What does a mail domain publish? | [Check DNS](../reference/cli.md#mail-domain-dns) or [mail policy](scan/masterclass/email-security.md#4-check-published-policy) | Published records cannot establish the session a particular delivery used. |
| What protected a delivery? | [Read the recorded SMTP session](scan/masterclass/email-security.md#3-read-the-smtp-session) or [verify the original message](scan/masterclass/email-security.md#2-verify-a-message-and-change-one-line) | Check transport and signature evidence separately. |
| Which algorithms can an SFTP client choose? | [Read the SSH offer](scan-ssh.md#4-read-the-verdict) | Evidence ends before login and session negotiation. |
| Did a VPN gateway respond? | [Interpret the IKE probes](scan-ike.md#5-interpret-the-result) | Rejection indicates a response. Silence leaves support unknown. |
| Has a public wallet key been observed? | [Choose a provider](../reference/cli.md#6-qureddy-scan-wallet) and [check account evidence](../architecture/wallet-scanner-views.md#2-account-evidence-and-coverage) | Online lookups disclose the address. Inferred publication differs from observed key bytes. |
| Which certificates or algorithms are present? | [Inspect certificates](../reference/cli.md#offline-certificates), [a directory](../reference/cli.md#7-qureddy-scan-dir) or [an image](../reference/cli.md#8-qureddy-scan-image) | Files alone cannot establish live use. Theia returns an inventory for directories and images. |

## 2. Read the result

For a native scan, [save a bundle](../reference/cli.md#10-output-formats)
with `--output-dir` and a fresh directory. Keep the original
[exit code](../reference/exit-codes.md). Use these fields in `scan.json`
to decide what to investigate.

| Question | Result to inspect |
| --- | --- |
| Did collection finish? | Read `scan.status`, `summary.failure_category` and the process exit code together. |
| Which checks are missing? | Inspect `coverage[]` for the affected scope, state and reason. |
| What did the target accept or offer? | Follow `findings[].evidence_ids` to `evidence[].id`. Check `observation_type`, `source` and `runtime`. |
| Which traffic did the scan assess? | Compare `summary.readiness` with `summary.interpretation.hndl_exposure` when present and read the key exchange evidence. |
| What needs attention first? | Review `findings[].severity`, `rule_id`, the affected protocol and algorithm, and any `cwe_ids`. |
| Can another system consume it? | Choose [native JSON for automation](json-output-for-ci.md), a [CycloneDX inventory](generate-a-cbom.md) or [findings for import](sample-output.md#3-create-files-for-import). |

For example, the [saved delivery](../explanation/hndl.md#2-read-a-real-delivery-report)
records a protected SMTP hop and a limited delivery assessment. The
unmeasured certificate check stays open even though the scan succeeded.

## 3. Compare two scans

Keep the host, port, SNI, connection mode and collector settings the same
when checking a TLS configuration change. Save each run separately.
Compare the [asset identity and finding hashes](../architecture/scan-identity.md)
and check whether the same probes completed.

[![Repeat the same scan after changing the service. Compare probe coverage before attributing a difference in key exchange, protocols or ciphers to the change.](../diagrams/guides/compare-tls.svg)](../diagrams/guides/compare-tls.svg)

<details>
<summary>Compare endpoint evidence before and after a TLS change</summary>

```mermaid
flowchart TD
    accTitle: Compare endpoint evidence before and after a TLS change
    accDescr: Repeat the same scan after changing the service. Compare probe coverage before attributing a difference in key exchange, protocols or ciphers to the change.
    Baseline["Save the TLS baseline"]:::focus
    Baseline --> Repeat["Repeat after the change"]
    Repeat --> Coverage{"Comparable probe coverage?"}
    Coverage -->|No| Gap["Investigate missing checks"]
    Coverage -->|Yes| Kex["Compare key exchanges"]:::result
    Coverage -->|Yes| Protocol["Compare protocols and ciphers"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

If a weak cipher disappears from the findings, check the sweep that
previously detected it. A timeout leaves support unresolved. A completed
check that found no acceptance provides evidence for the tested scope.
