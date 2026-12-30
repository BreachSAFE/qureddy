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
   - [Trace a reporting regression](#trace-a-reporting-regression)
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

### Trace a reporting regression

Use reports from [one scan](../reference/cli/output.md#choose-a-destination).
Record the command, target scope and `qureddy --version` from the environment
that produced the result. For Docker, [record the image digest](../getting-started/docker.md#7-record-the-image-digest).

[![Check coverage, then follow the observation through the assessment and the exported report.](../diagrams/reference/locate-a-regression.svg)](../diagrams/reference/locate-a-regression.svg)

| First difference | Where to investigate |
| --- | --- |
| Missing observation | Check the collector’s [coverage receipt](../reference/json-schema.md#51-coverage-receipts) and failure category. |
| Correct observation, unexpected grade | Compare `summary.quscore` with the [scoring rules](../reports/quscore-methods.md) for that scope. |
| Correct JSON, different export | [Trace the finding](../reports/trace-a-finding.md) into the affected format. |

Include the first differing field, expected value and observed value in the issue.
Remove credentials and private message content. Use the [security policy](../../SECURITY.md)
for private disclosures.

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
