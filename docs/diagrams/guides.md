<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Illustrated guides

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [All diagrams](README.md)

Open an illustration for the full-size view or follow its guide for commands,
examples and the detailed flow.

## Contents

1. [Getting started and how-to guides](#getting-started-and-how-to-guides)
2. [Scoring and reporting](#scoring-and-reporting)
3. [Masterclasses](#masterclasses)
4. [Scanner guides](#scanner-guides)
5. [Concepts](#concepts)
6. [Reference](#reference)
7. [Engineering](#engineering)

## Getting started and how-to guides

| Illustration | Guide |
| --- | --- |
| [Choose a scan by target](guides/choose-a-scan.svg) | [QuReddy Documentation](../README.md#1-choose-a-scan) |
| [From a certificate to a live service](guides/first-live-scan.svg) | [Your first post-quantum readiness scan](../tutorials/your-first-scan.md#3-choose-a-live-check) |
| [Choose a report by task](guides/choose-a-report.svg) | [How-to guides](../how-to/README.md#choose-a-report) |
| [Run the bundled examples offline](guides/docker-offline.svg) | [Run QuReddy with Docker](../how-to/docker.md#1-pull-the-release-image) |
| [Check a CBOM before using its findings](guides/review-cbom.svg) | [How to generate a CBOM](../how-to/generate-a-cbom.md#4-validate-the-final-bytes) |
| [Verify the wheel before installation](guides/verify-wheel.svg) | [Install and troubleshoot QuReddy](../how-to/install.md#verify-a-signed-source-archive) |
| [A certificate policy for CI](guides/certificate-ci-policy.svg) | [Capture machine-readable output for CI](../how-to/json-output-for-ci.md#3-branch-on-the-exit-code) |
| [Trace a browser report to its source](guides/browser-report.svg) | [Run QuReddy with a GUI](../how-to/run-with-a-gui.md#3-check-the-evidence) |
| [Match a finding across exports](guides/finding-identifiers.svg) | [Read QuReddy sample output](../how-to/sample-output.md#trace-a-finding-across-formats) |
| [Did the TLS change take effect?](guides/compare-tls.svg) | [Use cases and live examples](../how-to/use-cases.md#3-compare-two-scans) |

## Scoring and reporting

| Illustration | Guide |
| --- | --- |
| [Reading a QuScore](reporting/read-quscore.svg) | [QuScore™ for TLS, SSH, IKEv1, email, certificates and DNS](../quscore.md#1-what-does-quscore-measure) |
| [What a CBOM finding refers to](reporting/cbom-subjects.svg) | [CBOM design and CycloneDX interoperability](../explanation/cbom-design.md#2-the-document-shape-native-cyclonedx-throughout) |
| [Two Markdown views of a scan](reporting/markdown-reports.svg) | [Markdown output architecture](../explanation/markdown-output-architecture.md#1-output-map) |
| [How TLS evidence reaches the summary](reporting/tls-assessment.svg) | [Posture status model](../explanation/posture-status-model.md#71-the-translation-path) |
| [Two negotiations, two readiness results](reporting/tls-control-probes.svg) | [Posture status model](../explanation/posture-status-model.md#74-readiness-and-severity-are-different-dimensions) |
| [What the scanner established](reporting/evidence-states.svg) | [Posture status model](../explanation/posture-status-model.md#75-evidence-state-translation) |
| [Where to send a scan result](reporting/report-consumers.svg) | [Posture status model](../explanation/posture-status-model.md#79-cross-format-contract) |

## Masterclasses

| Illustration | Guide |
| --- | --- |
| [Choose a case to investigate](masterclasses/choose-a-masterclass.svg) | [QuReddy masterclasses](../masterclasses/README.md#1-choose-a-walkthrough) |
| [One accepted suite, two evidence records](masterclasses/cipher-records.svg) | [QuReddy architecture masterclass](../masterclasses/architecture.md#one-sweep-two-kinds-of-evidence) |
| [From a TLS finding to DefectDojo](masterclasses/defectdojo-import.svg) | [QuReddy architecture masterclass](../masterclasses/architecture.md#from-nuclei-to-defectdojo) |
| [One certificate, two ways to trace it](masterclasses/certificate-relationships.svg) | [QuReddy architecture masterclass](../masterclasses/architecture.md#6-follow-the-certificate-into-cyclonedx) |
| [Which email evidence do you have?](masterclasses/email-inputs.svg) | [Email security masterclass](../how-to/scan/masterclass/email-security.md#1-choose-the-evidence) |
| [What one IKE exchange can establish](masterclasses/ike-response-limits.svg) | [IKE masterclass](../masterclasses/ike.md#1-read-the-exchange) |

## Scanner guides

| Illustration | Guide |
| --- | --- |
| [Which key verifies a saved message?](scanners/offline-dkim-key.svg) | [Email evidence profiles](../reference/email-profiles.md#select-a-domain-or-message) |
| [Read one IKE probe at a time](scanners/ike-probe.svg) | [Scan an IKE endpoint](../how-to/scan-ike.md#5-interpret-the-result) |
| [What SSH reveals before login](scanners/ssh-before-login.svg) | [How to scan an SSH / SFTP endpoint](../how-to/scan-ssh.md#2-openssl-is-not-required) |
| [When does IMAP start TLS?](scanners/imap-starttls.svg) | [How to scan a TLS endpoint](../how-to/scan-tls.md#3-scan-a-starttls-endpoint) |
| [One IP address, a named TLS service](scanners/sni-routing.svg) | [Scan an IP target with a custom SNI](../how-to/scan-ip-with-sni.md#2-verify-the-normalized-target) |

## Concepts

| Illustration | Guide |
| --- | --- |
| [Two views of endpoint evidence](explanation/readiness-and-inventory.svg) | [Explanation](../explanation/README.md#from-observation-to-decision) |
| [One delivery, two cryptographic risks](explanation/delivery-risks.svg) | [Harvest now, decrypt later](../explanation/hndl.md#2-read-a-real-delivery-report) |
| [Two scans of the same directory](explanation/directory-inventories.svg) | [Architecture](../explanation/architecture.md#1-how-a-scan-reaches-a-report) |
| [Where endpoint data enters the report](explanation/protocol-boundary.svg) | [Threat model and scope](../explanation/threat-model.md#4-target-assumptions) |
| [Inside a hybrid TLS session](explanation/hybrid-session.svg) | [Why hybrid post-quantum key exchange](../explanation/why-hybrid-pq.md#1-why-combine-two-mechanisms) |

## Reference

| Illustration | Guide |
| --- | --- |
| [Where to start with a scan result](reference/review-a-scan.svg) | [Reference](../reference/README.md#investigate-a-scan) |
| [Decode occurrence provenance](reference/occurrence-grammar.svg) | [CBOM occurrence provenance grammar](../reference/cbom-occurrence-provenance.md#1-grammar) |
| [Find the observations behind an annotation](reference/cbom-finding-join.svg) | [CycloneDX 1.7 CBOM reference](../reference/cbom.md#7-findings-evidence-and-verdicts) |
| [Where multiple formats are saved](reference/report-destinations.svg) | [CLI reference](../reference/cli.md#10-output-formats) |
| [A rule, a score factor and their sources](reference/registry-lookup.svg) | [Crypto registry reference](../reference/crypto-registry.md#1-trace-a-report-field) |
| [What to check after a command exits](reference/exit-codes.svg) | [Reference: Exit codes](../reference/exit-codes.md#3-why-these-values) |
| [When QuReddy retries a TLS probe](reference/tls-retries.svg) | [Failure category reference](../reference/failure-categories.md#4-retry-behavior) |
| [Capture a machine report from the CLI](reference/host-capture.svg) | [Host integration reference](../reference/host-integration.md#4-exit-code-contract) |
| [Resolve both asset IDs in scan.json](reference/json-links.svg) | [JSON and JSONL output reference](../reference/json-schema.md#2-top-level-fields) |
| [Why a DNS grade may be missing](reference/ungraded-dns.svg) | [Known limitations](../reference/known-limitations.md#2-dns-and-mail) |
| [Locate the first difference in a result](reference/locate-a-regression.svg) | [Project milestone reference](../reference/milestones.md#1-check-a-release) |
| [How the CLI selects a collector](reference/endpoint-dispatch.svg) | [Scanner contract](../reference/scan-contract.md#1-endpoint-commands) |
| [Which algorithm does a field describe?](reference/algorithm-roles.svg) | [Cryptography and CBOM sources](../references/README.md#1-read-an-algorithm-in-a-report) |

## Engineering

| Illustration | Guide |
| --- | --- |
| [Follow a change through review](engineering/review-paths.svg) | [QuReddy engineering](../engineering/README.md#review-a-change) |
| [Three checks on the same CBOM](engineering/cbom-conformance.svg) | [CycloneDX conformance gate](../engineering/cbom-conformance.md#cyclonedx-conformance-gate) |
| [Test three independent CLI outputs](engineering/cli-outputs.svg) | [CLI design rules](../engineering/cli-design-rules.md#3-output-and-exit-status) |
| [What belongs in this pull request?](engineering/scope-a-change.svg) | [Coding Rules — BreachSAFE QuReddy](../engineering/coding-rules.md#section-1--scope-and-discipline) |
| [What a TLS parser test should assert](engineering/target-parser.svg) | [Code examples for contributors](../engineering/examples.md#2-pytest-tests) |
| [Keep release evidence with the build](engineering/local-release.svg) | [Local release gate](../engineering/release/local-release-gate.md#2-run-the-gate) |
| [From release candidate to published files](engineering/publication-review.svg) | [Repository and release evidence](../engineering/release/oss-standards.md#2-release-evidence) |
| [Review one pull request](engineering/pull-request-review.svg) | [Review process](../engineering/review-process.md#1-review-a-change) |
