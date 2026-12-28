# QuReddy Documentation

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../README.md) › [First scan](tutorials/your-first-scan.md) › [Reports](how-to/sample-output.md) › [Command reference](reference/cli.md)

[![Latest release](https://img.shields.io/github/v/release/BreachSAFE/qureddy?display_name=tag&style=flat-square)](https://github.com/BreachSAFE/qureddy/releases/latest)
[![NIST PQC references](https://img.shields.io/badge/NIST-PQC%20references-005ea8?style=flat-square)](https://csrc.nist.gov/projects/post-quantum-cryptography)
[![NIST OSCAL downstream](https://img.shields.io/badge/NIST-OSCAL%20downstream-005ea8?style=flat-square)](https://pages.nist.gov/OSCAL/)
[![NIST SP 800-53 mapping](https://img.shields.io/badge/NIST-SP%20800--53%20mapping-005ea8?style=flat-square)](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
[![CISA quantum guidance](https://img.shields.io/badge/CISA-quantum%20guidance-1a4480?style=flat-square)](https://www.cisa.gov/topics/risk-management/quantum)
[![OWASP crypto guidance](https://img.shields.io/badge/OWASP-crypto%20guidance-000000?style=flat-square&logo=owasp)](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
[![CycloneDX 1.7 CBOM](https://img.shields.io/badge/CycloneDX-1.7%20CBOM-2f6690?style=flat-square)](https://cyclonedx.org/docs/1.7/)
[![SCF Quantum Security mapping](https://img.shields.io/badge/SCF-Quantum%20Security%20mapping-4b5563?style=flat-square)](https://github.com/BreachSAFE)

This directory follows **[Diátaxis](https://diataxis.fr)**. Each documentation page belongs to one of four quadrants, and each page has one job.

## Contents

1. [The four quadrants](#1-the-four-quadrants)
2. [QuReddy documentation](#2-qureddy-documentation)
3. [Contributor documentation](#3-contributor-documentation)
4. [Editorial rules](#4-editorial-rules)
5. [Add a page](#5-add-a-page)
6. [Why Diátaxis](#6-why-diátaxis)

## 1. The four quadrants

```mermaid
flowchart TD
    accTitle: Find the right QuReddy guide
    accDescr: For a first run start with a tutorial. For a specific task follow a how-to guide. Use reference for fields and explanation for design choices.
    Start{"What do you need?"}:::focus
    Start --> Practice["Run a scan"]
    Start --> Read["Interpret a result"]
    Practice -->|First time| Tutorial["Tutorials"]:::result
    Practice -->|Specific task| HowTo["How-to guides"]:::result
    Read -->|Fields and options| Reference["Reference"]:::result
    Read -->|Design choices| Explanation["Explanation"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

|  | Theoretical (concept) | Practical (action) |
|---|---|---|
| **Studying** (learning) | [Explanation](explanation/) | [Tutorials](tutorials/) |
| **Working** (doing) | — | [How-to guides](how-to/) and [Reference](reference/) |

The split is more useful than it looks. Each quadrant answers a different reader question:

- **Tutorials** — *"I'm new. Walk me through something so I learn."* Hand-holding, guaranteed to work, no choices to make. The reader is studying.
- **How-to guides** — *"I have a goal. Show me the steps."* Task-oriented, assumes basic familiarity. The reader is working.
- **Reference** — *"I need to look something up."* Information-oriented, complete, dry, and accurate. The reader is working.
- **Explanation** — *"I want to understand why."* Discusses, gives context, considers alternatives. The reader is studying.

A page that does two of these jobs is doing neither well. When in doubt, split it.

## 2. QuReddy documentation

### [Tutorials](tutorials/)

Learning-oriented walkthroughs for someone new to the tool.

- [Your first PQ readiness scan](tutorials/your-first-scan.md)

### [How-to guides](how-to/)

Task-oriented recipes for someone who already knows the basics.

- [Read sample output and import it into DefectDojo or a CBOM viewer](how-to/sample-output.md)
- [Compare a PQC certificate with a graded TLS report](how-to/sample-output.md#5-compare-certificate-and-tls-results)
- [Save and verify a QuReddy report in CRYPT](how-to/sample-output.md#4-save-a-cbom-in-crypt)
- [Verify a signed source archive](how-to/install.md#verify-a-signed-source-archive)
- [Run with Docker and container registries](how-to/docker.md)
- [Install and troubleshoot QuReddy](how-to/install.md)
- [Scan a TLS endpoint, including STARTTLS](how-to/scan-tls.md)
- [Scan an IP target with a custom SNI](how-to/scan-ip-with-sni.md)
- [Scan an SSH or SFTP endpoint](how-to/scan-ssh.md)
- [Scan an IKE endpoint](how-to/scan-ike.md)
- [Email security masterclass](how-to/scan/masterclass/email-security.md) — verify a signature, check a live SMTP connection and trace the CBOM
- [Capture machine-readable output for CI](how-to/json-output-for-ci.md)
- [Generate a CBOM](how-to/generate-a-cbom.md)
- [Use cases and live examples](how-to/use-cases.md)
- [Run QuReddy with a GUI](how-to/run-with-a-gui.md)

### [Reference](reference/)

Look-it-up information. Comprehensive, accurate, dry.

- [Email inputs and evidence profiles](reference/email-profiles.md) — DNS, SMTP servers, inboxes, saved messages and receipts
- [QuScore calculation and NIST categories](quscore.md)
- [CLI options](reference/cli.md) — every flag, every default, every value
- [Exit codes](reference/exit-codes.md) — 0, 2, 3, 4, 70 and what triggers each
- [JSON output schema](reference/json-schema.md) — the locked top-level keys, every field type
- [Finding registry and CWE mappings](reference/json-schema.md#finding-registry) — guidance, references and classifications in JSON and Nuclei
- [Proposed crypto registry](reference/crypto-registry.md) — design for algorithm facts, ratings and provenance
- [CycloneDX CBOM output](reference/cbom.md) — emitted 1.7 components, references, metadata, and limits
- [Failure categories](reference/failure-categories.md) — the `FailureCategory` enum, what each value means, retry eligibility
- [Host integration](reference/host-integration.md) — CLI, stdout artifact, exit-code, CBOM, and posture contract for GUI hosts
- [Milestones](reference/milestones.md) — shipped and planned capabilities, priority definitions, tags
- [Known limitations](reference/known-limitations.md) — coverage gaps, constraints, severity, planned fixes

### [Explanation](explanation/)

Conceptual discussion. Why we made the choices we did.

- [Architecture](explanation/architecture.md) — module map, scan flow, output stream contract, failure-category routing
- [Why hybrid post-quantum?](explanation/why-hybrid-pq.md) — the X25519MLKEM768 design call
- [Harvest now, decrypt later (HNDL)](explanation/hndl.md) — the threat model that drives the timeline
- [Threat model and scope](explanation/threat-model.md) — what QuReddy assumes, what it doesn't try to defend against
- [Markdown output projection](explanation/markdown-output-architecture.md) — designed architecture for retrieval-oriented Markdown output
- [Collector architecture](explanation/collector-architecture.md) — scope boundaries, layered design, adapter pattern, enterprise integration
- [DNS evidence and domain reports](architecture/dns-evidence.md) — report subjects, response coverage and protocol ownership
- [Multi-tool fusion](explanation/multi-tool-fusion.md) — why multiple tools, reconciliation, confidence scoring

## 3. Contributor documentation

The rules and conventions for working *on* QuReddy (not *with* it) live separately from user-facing docs:

- [`contributors/`](contributors/) — engineering rules, anti-patterns, examples, OSS standards
- [`contributors/application-deep-dive.md`](contributors/application-deep-dive.md) — code-derived application map, data model, call paths, output contracts, and agent checklist
- [`contributors/coding-rules.md`](contributors/coding-rules.md) — Python authoring standards (size, types, security, structlog, exceptions). Source of truth for *how the code is written*.
- [`contributors/cli-design-rules.md`](contributors/cli-design-rules.md) — CLI conventions (flags, exit codes, help, stdout/stderr contract, NO_COLOR). Source of truth for *how the CLI behaves*.
- [`contributors/review-process.md`](contributors/review-process.md) — how a fix lands: reviewer / validator / arbiter pipeline + label tiers

These follow Diátaxis internally too — `coding-rules.md` is reference, `examples.md` is how-to, etc. — but they sit under `contributors/` because they're not for end users of the `qureddy` CLI.

## 4. Editorial rules

These keep Diátaxis from drifting:

1. **One quadrant per page.** If a page is doing two jobs, split it before merging the next change.
2. **Tutorials never reference; reference never explains.** A tutorial that says "see Reference for the full option list" is fine — that's a pointer, not a content mix. A tutorial that *includes* the full option list is not.
3. **How-to guides assume familiarity.** They don't repeat introductory material — they link to it.
4. **Reference is exhaustive but never opinionated.** No "we recommend" — that goes in How-to.
5. **Explanation has no commands.** Worked examples belong in Tutorials or How-to.
6. **Front-load the answer.** Every page starts with what it covers in 1–2 sentences. The reader should know in five seconds whether they're in the right place.
7. **No marketing voice.** This is technical documentation. "QuReddy makes PQ easy!" — no.

## 5. Add a page

When you add a doc, ask:

1. Which of the four reader questions does it answer?
2. Could it answer two? If yes, split.
3. Is the answer "rules for contributors"? Then it's `contributors/`, not user docs.

Then create the file in the right directory and link it from this README.

## 6. Why Diátaxis

Documentation can accumulate partial tutorials, incomplete references, and mixed-purpose explanations. Diátaxis assigns each page a quadrant, which gives reviewers a concrete scope to check.

Projects using Diátaxis include Django, Cloudflare, Gatsby, Pulumi, the Rust Book, GitLab, and Open edX. The method is documented at https://diataxis.fr.

The contributor documentation standard is maintained as an internal decision record.
