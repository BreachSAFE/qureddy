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
| [From a certificate to a live service](guides/first-live-scan.svg) | [Your first post-quantum readiness scan](../getting-started/first-scan.md#3-choose-a-live-check) |
| [Where each report gets its data](../images/report-outputs.svg) | [Choose a report](../reports/README.md#choose-a-format) |
| [Run the bundled examples offline](guides/docker-offline.svg) | [Run QuReddy with Docker](../getting-started/docker.md#1-pull-the-release-image) |
| [Check a CBOM before using its findings](guides/review-cbom.svg) | [How to generate a CBOM](../reports/cbom.md#4-validate-the-final-bytes) |
| [Verify the wheel before installation](guides/verify-wheel.svg) | [Install and troubleshoot QuReddy](../getting-started/install.md#verify-a-signed-source-archive) |
| [A certificate policy for CI](guides/certificate-ci-policy.svg) | [Capture machine-readable output for CI](../reports/ci.md#3-branch-on-the-exit-code) |
| [Match a finding across exports](guides/finding-identifiers.svg) | [Read QuReddy sample output](../reports/sample-output.md#trace-a-finding-across-formats) |
| [Did the TLS change take effect?](guides/compare-tls.svg) | [Compare scans after a configuration change](../reports/compare-scans.md#3-compare-three-postgresql-configurations) |

## Scoring and reporting

| Illustration | Guide |
| --- | --- |
| [Reading a QuScore](reporting/read-quscore.svg) | [QuScore™ for TLS, SSH, IKEv1, email, certificates and DNS](../reports/quscore.md#1-what-does-quscore-measure) |
| [What a CBOM finding refers to](reporting/cbom-subjects.svg) | [CBOM design and CycloneDX interoperability](../concepts/cbom-design.md#2-the-document-shape-native-cyclonedx-throughout) |
| [Two Markdown views of a scan](reporting/markdown-reports.svg) | [Output projections](../architecture/report-publication.md#output-projections) |
| [Two negotiations, two readiness results](reporting/tls-control-probes.svg) | [Posture status model](../concepts/posture-status-model.md#74-readiness-and-severity-are-different-dimensions) |

## Masterclasses

The [TLS security architecture paper](../masterclasses/tls-security.md)
follows a connection from the carrier network to the origin.

| TLS security | Diagram | Analysis |
| --- | --- | --- |
| Passive collection | [Harvest now, decrypt later](../images/harvest-now-decrypt-later.svg) | [Nation-state collection](../masterclasses/tls-security.md#1-nation-state-collection-and-the-exposure-window) |
| Quantum exposure | [From years to months](masterclasses/tls-exposure-window.svg) | [The December 2026 migration decisions](../masterclasses/tls-security.md#why-two-ai-labs-moved-their-migration-targets-forward) |
| Security history | [SSL, TLS and trust · 1995–2026](masterclasses/tls-failure-history.svg) | [Chronology](../masterclasses/tls-security.md#22-a-chronology-of-ssl-tls-and-trust-failures) · [Client behavior](../masterclasses/tls-security.md#24-shared-keys-and-client-behavior) · [Certificates](../masterclasses/tls-security.md#25-certificate-trust-and-https-interception) · [Signed updates](../masterclasses/tls-security.md#26-signed-software-and-build-integrity) |
| TLS termination | [Client, gateway and origin](masterclasses/tls-trust-boundaries.svg) | [Where TLS terminates](../masterclasses/tls-security.md#28-where-tls-terminates) |
| Key establishment | [A. Hybrid handshake](masterclasses/tls-handshake.svg) | [How the two secrets protect a recording](../masterclasses/tls-security.md#a-hybrid-key-exchange-protects-the-recording) |
| Threat model | [B. X25519 fallback under passive surveillance](masterclasses/tls-handshake-exposure.svg) | [The risk to recorded TLS traffic](../masterclasses/tls-security.md#4-when-tls-13-and-aes-256-are-insufficient-for-long-term-confidentiality) · [Companion analysis](../concepts/tls-threat-modern-and-future.md#23-the-classical-session-step-by-step) |
| Downgrade review | [Was the client downgraded?](masterclasses/tls-downgrade-review.svg) | [Match the client offer to approved policy](../masterclasses/tls-security.md#did-a-downgrade-occur) |
| Classical fallback | [Hybrid and classical probes](reporting/tls-control-probes.svg) | [Cloudflare Research measurements](../masterclasses/tls-security.md#cloudflare-research-and-classical-fallback) |
| Service identity | [Two signature roles in a saved session](masterclasses/tls-signature-evidence.svg) | [Client validation and server authentication](../masterclasses/tls-security.md#how-the-server-proved-its-identity) |
| QuScore evidence | [Three scores behind AES-256-GCM](masterclasses/tls-report-scores.svg) | [Score basis and deductions](../masterclasses/tls-security.md#why-three-reports-show-the-same-cipher) |
| Origin evidence | [Cache hit or missing origin group](masterclasses/tls-origin-evidence.svg) | [Request log interpretation](../masterclasses/tls-security.md#73-interpret-missing-origin-evidence) |
| Group policy | [Three clients and two Azure Front Door policies](masterclasses/tls-group-policy.svg) | [Testing beyond X25519](../masterclasses/tls-security.md#a-rejected-x25519-connection-still-leaves-a-question) |
| Migration | [Seven steps to verify a TLS migration](masterclasses/tls-migration-lifecycle.svg) | [Establishing assurance across the infrastructure](../masterclasses/tls-security.md#7-establishing-assurance-across-the-infrastructure) |

The [DNS security masterclass](../masterclasses/dns-security.md)
starts with a mail gateway change. Follow the protocol diagrams in order
or open a specific piece of evidence.

| DNS and mail security | Diagram | Lesson |
| --- | --- | --- |
| Resolution | [Follow ietf.org from root to MX](masterclasses/dns-lookup.svg) | [Follow a lookup](../masterclasses/dns-security.md#1-follow-a-dns-lookup) |
| Architecture | [Who can change the answer?](masterclasses/dns-security-boundaries.svg) | [Trust boundaries](../masterclasses/dns-security.md#locate-the-trust-boundaries) |
| DNSSEC | [Cold-cache lookup for ietf.org](masterclasses/dnssec-wire.svg) | [Read the flags](../masterclasses/dns-security.md#dnssec-on-the-wire) |
| Key rotation | [When the parent still trusts the old key](masterclasses/dnssec-rollover.svg) | [Diagnose a failed key rotation](../masterclasses/dns-security.md#diagnose-a-failed-key-rotation) |
| SMTP | [STARTTLS and the TLS handshake](masterclasses/smtp-starttls.svg) | [Follow the connection](../masterclasses/dns-security.md#follow-a-tls-handshake) |
| SMTP | [Three senders, one gateway](masterclasses/smtp-delivery-policy.svg) | [Compare delivery policies](../masterclasses/dns-security.md#compare-delivery-policies) |
| Sender identity | [Two domains, one aligned pass](masterclasses/sender-alignment.svg) | [Billing provider example](../masterclasses/dns-security.md#work-through-a-third-party-sender) |
| QuReddy | [Unbound, evidence and reports](masterclasses/dns-evidence-flow.svg) | [Trace a scan](../masterclasses/dns-security.md#how-the-resolver-feeds-the-report) |
| Cloudflare | [One route across two DNS branches](masterclasses/dns-route-branches.svg) | [7. Trace Cloudflare’s mail route](../masterclasses/dns-security.md#7-trace-cloudflares-mail-route) |
| Cloudflare | [Captured query and reply](masterclasses/dnssec-message.svg) | [Decode the wire bytes](../masterclasses/dns-security.md#decode-the-dns-messages) |
| Cloudflare | [DS, DNSKEY and MX signatures](masterclasses/dnssec-signatures.svg) | [Match the keys](../masterclasses/dns-security.md#match-each-signature-to-a-key) |
| DANE | [Published and live keys](masterclasses/dane-key-match.svg) | [Investigate a stale association](../masterclasses/dns-security.md#when-an-a-mail-route-fails-authentication) |
| DANE | [Two keys during a TLSA rollover](masterclasses/tlsa-rollover.svg) | [Rotate a gateway key](../masterclasses/dns-security.md#rotate-a-gateway-key-without-delaying-mail) |
| BadSSL | [Exact denial, Opt-Out and missing proof](masterclasses/dnssec-denial.svg) | [Follow the delegation](../masterclasses/dns-security.md#8-find-the-gap-in-the-badssl-mail-route) |
| Quantum exposure | [Route signatures, gateway identity and session keys](masterclasses/dns-quantum-evidence.svg) | [What does an A+ mean for quantum security?](../masterclasses/dns-security.md#what-does-an-a-mean-for-quantum-security) |
| DNSSEC | [One MX observation, two weaknesses](masterclasses/dnssec-findings.svg) | [Trace a weak signature to a CWE](../masterclasses/dns-security.md#trace-a-weak-signature-to-a-cwe) |
| Incident review | [Which gateway took the message?](masterclasses/dns-gateway-cutover.svg) | [Resolve the bank’s Monday incident](../masterclasses/dns-security.md#resolve-the-banks-monday-incident) |

| Illustration | Guide |
| --- | --- |
| [One accepted suite, two evidence records](masterclasses/cipher-records.svg) | [QuReddy architecture masterclass](../masterclasses/architecture.md#one-sweep-two-kinds-of-evidence) |
| [From a TLS finding to DefectDojo](masterclasses/defectdojo-import.svg) | [QuReddy architecture masterclass](../masterclasses/architecture.md#from-nuclei-to-defectdojo) |
| [One certificate, two ways to trace it](masterclasses/certificate-relationships.svg) | [QuReddy architecture masterclass](../masterclasses/architecture.md#6-follow-the-certificate-into-cyclonedx) |
| [Which email evidence do you have?](masterclasses/email-inputs.svg) | [Email security masterclass](../masterclasses/email-security.md#1-choose-the-evidence) |

## Scanner guides

| Illustration | Guide |
| --- | --- |
| [Which key verifies a saved message?](scanners/offline-dkim-key.svg) | [Email evidence profiles](../reference/email-profiles.md#select-a-domain-or-message) |
| [Read one IKE probe at a time](scanners/ike-probe.svg) | [Scan an IKE endpoint](../scans/ike.md#5-interpret-the-result) |
| [What SSH reveals before login](scanners/ssh-before-login.svg) | [How to scan an SSH / SFTP endpoint](../scans/ssh.md#2-openssl-is-not-required) |
| [When does IMAP start TLS?](scanners/imap-starttls.svg) | [How to scan a TLS endpoint](../scans/tls.md#3-scan-a-starttls-endpoint) |
| [One IP address, a named TLS service](scanners/sni-routing.svg) | [Scan an IP target with a custom SNI](../scans/tls-sni.md#2-verify-the-normalized-target) |

## Concepts

| Illustration | Guide |
| --- | --- |
| [Two views of endpoint evidence](explanation/readiness-and-inventory.svg) | [Concepts](../concepts/README.md#from-observation-to-decision) |
| [One delivery, two cryptographic risks](explanation/delivery-risks.svg) | [Harvest now, decrypt later](../concepts/hndl.md#2-read-a-real-delivery-report) |
| [Two scans of the same directory](explanation/directory-inventories.svg) | [Directory inventories](../concepts/architecture.md#1-how-a-scan-reaches-a-report) |
| [Where endpoint data enters the report](explanation/protocol-boundary.svg) | [Threat model and scope](../concepts/threat-model.md#4-target-assumptions) |
| [Inside a hybrid TLS session](explanation/hybrid-session.svg) | [Migration and acceptance criteria](../concepts/tls-threat-modern-and-future.md#16-migration-and-acceptance-criteria) |
| [Same AES cipher, different quantum exposure](explanation/tls-record-protection.svg) | [How TLS keys protect recorded traffic](../masterclasses/tls-security.md#4-when-tls-13-and-aes-256-are-insufficient-for-long-term-confidentiality) |
| [HTTPS interception in Kazakhstan](explanation/tls-interception-measurements.svg) | [What researchers measured from two locations](../concepts/tls-threat-modern-and-future.md#12-where-confidentiality-fails) |
| [One service, four connection paths](explanation/tls-client-trust.svg) | [Direct TLS, fiber collection, interception and restricted clients](../concepts/tls-threat-modern-and-future.md#12-where-confidentiality-fails) |
| [TLS interception at both endpoints](explanation/tls-interception-peers.svg) | [Certificate and ClientHello observations](../concepts/tls-threat-modern-and-future.md#12-where-confidentiality-fails) |
| [ServerHello byte comparison](explanation/tls-adversary-exposure.svg) | [Frames 7 and 31](../concepts/tls-threat-modern-and-future.md#26-read-the-serverhello-bytes) |
| [Protected record header](explanation/tls-record-boundary.svg) | [Where the visible handshake ends](../concepts/tls-threat-modern-and-future.md#where-the-visible-handshake-ends) |
| [Historical HTTPS interception measurements](explanation/tls-interception-cohorts.svg) | [How to establish the scope of exposure](../concepts/tls-threat-modern-and-future.md#14-how-to-establish-the-scope-of-exposure) |
| [Three completed handshakes and one refusal](explanation/tls-policy-frames.svg) | [The lab](../concepts/tls-threat-modern-and-future.md#21-the-lab) |
| [Origin preferences and handshake retries](explanation/tls-origin-rollout.svg) | [Continuous verification](../concepts/tls-threat-modern-and-future.md#17-continuous-verification) |

## Reference

| Illustration | Guide |
| --- | --- |
| [Decode occurrence provenance](reference/occurrence-grammar.svg) | [CBOM occurrence provenance grammar](../reference/cbom-occurrence-provenance.md#1-grammar) |
| [Find the observations behind an annotation](reference/cbom-finding-join.svg) | [CycloneDX 1.7 CBOM reference](../reference/cbom.md#7-findings-evidence-and-verdicts) |
| [Where multiple formats are saved](reference/report-destinations.svg) | [CLI reference](../reference/cli/output.md) |
| [A rule, a score factor and their sources](reference/registry-lookup.svg) | [Crypto registry reference](../reference/crypto-registry.md#1-trace-a-report-field) |
| [What to check after a command exits](reference/exit-codes.svg) | [CLI process status](../reference/cli/diagnostics.md#process-status) |
| [When QuReddy retries a TLS probe](reference/tls-retries.svg) | [Failure category reference](../reference/failure-categories.md#4-retry-behavior) |
| [Capture a machine report from the CLI](reference/host-capture.svg) | [Host integration reference](../reference/host-integration.md#4-exit-code-contract) |
| [Resolve both asset IDs in scan.json](reference/json-links.svg) | [JSON and JSONL output reference](../reference/json-schema.md#2-top-level-fields) |
| [Why a DNS grade may be missing](reference/ungraded-dns.svg) | [DNS and mail coverage](../reference/scan-scope.md#dns-and-mail) |
| [Locate the first difference in a result](reference/locate-a-regression.svg) | [Trace a reporting regression](../engineering/review-process.md#trace-a-reporting-regression) |
| [How the CLI selects a collector](reference/endpoint-dispatch.svg) | [Scanner contract](../reference/scan-contract.md#1-endpoint-commands) |
| [Which algorithm does a field describe?](reference/algorithm-roles.svg) | [Cryptography and CBOM sources](../reference/standards.md#1-read-an-algorithm-in-a-report) |

## Engineering

| Illustration | Guide |
| --- | --- |
| [Three checks on the same CBOM](engineering/cbom-conformance.svg) | [CycloneDX conformance gate](../engineering/cbom-conformance.md#cyclonedx-conformance-gate) |
| [What a TLS parser test should assert](engineering/target-parser.svg) | [Code examples for contributors](../engineering/examples.md#2-pytest-tests) |
| [Keep release evidence with the build](engineering/local-release.svg) | [Local release gate](../engineering/release/local-release-gate.md#2-run-the-gate) |
| [From release candidate to published files](engineering/publication-review.svg) | [Repository and release evidence](../engineering/release/oss-standards.md#2-release-evidence) |
| [Review one pull request](engineering/pull-request-review.svg) | [Review process](../engineering/review-process.md#1-review-a-change) |
