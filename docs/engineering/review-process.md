<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# Review process

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

Use this process for a pull request against `main`. The
[maintainer policy](../../MAINTAINERS.md#review-and-release-authority)
assigns review and release authority. The
[branch rules](coding-rules.md#section-27--branch-protection-and-merge-hygiene)
describe the checks to confirm before merge.

## Contents

1. [Review a change](#1-review-a-change)
2. [Check the evidence](#2-check-the-evidence)
3. [Resolve feedback and merge](#3-resolve-feedback-and-merge)

## 1. Review a change

1. Start from current `main` and keep the change independent. Follow the
   [contribution workflow](development.md#4-workflow).
2. Complete the [pull request template](../../.github/PULL_REQUEST_TEMPLATE.md).
   Link the issue and explain any departure from the suggested fix. Record
   decisions, test results and open questions.
3. Review your diff before requesting review. Focus on the reported
   behavior, error paths, documentation and any new dependencies.
4. Obtain maintainer review for changes to source, packaging metadata,
   CI, release workflows or security policy. Record a reviewer assessment
   for documentation changes too.

[![The author submits a focused change and its checks. A reviewer assesses the evidence. The author addresses open findings before a maintainer checks approval and merge requirements.](../diagrams/engineering/pull-request-review.svg)](../diagrams/engineering/pull-request-review.svg)

<details>
<summary>Review one pull request against its evidence</summary>

```mermaid
flowchart TD
    accTitle: Review one pull request against its evidence
    accDescr: The author submits a focused change and its checks. A reviewer assesses the evidence. The author addresses open findings before a maintainer checks approval and merge requirements.
    Branch["Branch from current main"] --> PR["Open a pull request"]:::focus
    PR --> Review["Review the diff"]
    PR --> Verify["Check the evidence"]
    Review --> Decision{"Open findings?"}
    Verify --> Decision
    Decision -->|Yes| Author["Address feedback and repeat affected checks"]
    Author --> PR
    Decision -->|No| Ready{"Approvals and required checks satisfied?"}
    Ready -->|No| Hold["Hold the merge"]
    Ready -->|Yes| Merge["Merge and verify main"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 2. Check the evidence

| Change | What the reviewer checks |
| --- | --- |
| Bug fix | Reproduce the defect on the base revision and repeat with the same input on the candidate. Identify the regression test that distinguishes them. |
| Scanner or report | Trace the observation through the result and affected exports. Check coverage, process status and diagnostics independently. See the [CLI rules](cli-design-rules.md) and [CBOM checks](cbom-conformance.md). |
| Source code | Compare the implementation, tests, diagrams and [comments](coding-rules.md#section-10--comments-and-docstrings). Verify ownership, assumptions and failure semantics. |
| Documentation | Check changed commands and claims against the relevant code or artifact. Verify navigation, links and anchors. Label recorded results with their scope. |
| Security or dependency | Review the [security requirements](coding-rules.md#section-26--security-bar-hard-merge-blockers), dependency terms and sanitized evidence for the candidate. |

For each applicable check record the revision, command, exit code and
result. Mark omitted checks `NOT RUN` with a reason. The PR template asks
for three runs of the relevant tests without retries. Use separate
invocations with `--reruns=0` to distinguish first-attempt results from
automatic retries. See the [testing rules](coding-rules.md#section-9--testing)
for the default behavior.

## 3. Resolve feedback and merge

1. Read all comments, including follow-ups after each push. Resolve each
   actionable finding with a change and evidence, an explanation, or an
   explicit deferral linked to follow-up work. If reviewers disagree about
   behavior, identify a case that distinguishes the two interpretations.
2. Review the latest commit and its CI results again. Record the decision
   and any outstanding limitations in the pull request. Reviewer and
   validation labels can organize feedback. They do not establish approval
   or the state of required checks.
3. Apply the [merge checklist](coding-rules.md#section-27--branch-protection-and-merge-hygiene).
   Author self-review does not fulfill an independent approval requirement.
   Check the active GitHub rules even when the maintainer is the only author.
4. Squash by default and verify `main` after the merge. Update the next
   candidate against that verified revision.
