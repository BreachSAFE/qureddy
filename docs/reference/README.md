# Reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Choose a [command and input](cli.md), check [what it can grade](scan-scope.md)
or look up a [field in a saved report](json-schema.md). If a command
completed without a grade, start with [coverage and scope](#investigate-a-scan).

## Contents

1. [References](#references)
2. [Investigate a scan](#investigate-a-scan)

## References

[Match an algorithm to its standard](standards.md) using its role in a handshake, certificate or CycloneDX inventory.

| Question | Reference |
| --- | --- |
| Which flags and inputs are supported? | [Commands](cli.md), [STARTTLS modes](starttls-profiles.md), [mail inputs](email-profiles.md) |
| Which classes and enum values does the source define? | [Generated model catalog](model-catalog.md) |
| What can a command grade? | [Scanner scope and dependencies](scan-scope.md) |
| Which fields belong in a saved DNS capture? | [Snapshot input](cli/dns.md#saved-dns-snapshots) and [report observations](dns-observations.md) |
| What did DNS establish? | [DNSSEC and route evidence](../concepts/smtp-dane.md#reading-smtp-dane-coverage), [trusted validators](email-profiles.md#use-a-trusted-dns-validator) |
| Why is the result ungraded? | [QuScore eligibility](../reports/quscore-methods.md#when-a-grade-is-missing-or-limited), [NIST categories](../reports/quscore-methods.md#nist-categories-and-quscore), [coverage limits](scan-scope.md#coverage-limits) |
| What produced a finding? | [Evidence](json-schema.md#7-evidence), [registry guidance](json-schema.md#finding-registry), [scanner contract](scan-contract.md) |
| What survives an export? | [Output formats](cli/output.md), [CycloneDX CBOM](cbom.md), [occurrence provenance](cbom-occurrence-provenance.md) |
| What should automation check? | [Exit codes](cli/diagnostics.md#process-status), [failure categories](failure-categories.md), [host integration](host-integration.md) |
| Where is the underlying standard? | [Standards by protocol and report field](standards.md) |
| Where is a change tracked? | [Latest release](https://github.com/BreachSAFE/qureddy/releases/latest) and [open milestones](https://github.com/BreachSAFE/qureddy/milestones) |

## Investigate a scan

Record the [exit code](cli/diagnostics.md#process-status) before parsing a report.
For a native scan, distinguish the command outcome from the assessment.

- **Exit 0** means the command succeeded. Check [coverage](json-schema.md#51-coverage-receipts)
  for skipped or failed checks, then [trace each finding](json-schema.md#9-findings)
  to its evidence.
- **Nonzero exit** means the command failed. Read the diagnostics on stderr.
  If QuReddy wrote a report, check its [failure category](failure-categories.md#5-json-and-cbom-locations).

In the [saved Cloudflare PQ test report](../samples/tls/pq.cloudflareresearch.com.json),
`scan.status` is `completed`, `summary.readiness` is `transitional_hybrid`
and `summary.highest_severity` is `critical`. [Trace the two connections](../architecture/assessment.md#evidence-and-findings)
to see why one successful hybrid exchange leaves other accepted paths to review.

[Directory and image scans](cli/artifacts.md) return Theia’s CycloneDX
inventory directly. They have no native assessment fields.
