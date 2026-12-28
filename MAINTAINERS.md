<!-- SPDX-FileCopyrightText: 2026 BreachSAFE QuReddy contributors -->
<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# QuReddy maintainers

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="docs/images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](README.md) › [Documentation](docs/README.md) › [Engineering](docs/engineering/README.md)

This file records the people responsible for project decisions and release operations.
It is intentionally small: contribution does not require maintainer access.

## Contents

1. [Current maintainer](#current-maintainer)
2. [Review and release authority](#review-and-release-authority)
3. [Engineering](#contributors)

## Current maintainer

| GitHub account | Responsibilities |
| --- | --- |
| [@paul007ex](https://github.com/paul007ex) | Project direction, code review, security-response coordination, release tagging, and TestPyPI/PyPI publishing |

## Review and release authority

- Changes to source, packaging metadata, CI, release workflows, or security policy require
  maintainer review.
- Releases are created from `main` after the repository release gate passes.
- Package publication uses GitHub Actions Trusted Publishing. Maintainers do not distribute
  long-lived PyPI API tokens to contributors.
- Security reports must follow [`SECURITY.md`](SECURITY.md), not a public issue.
- Maintainer responsibilities may be delegated by an explicit update to this file.

```mermaid
flowchart TD
    accTitle: Project responsibilities
    accDescr: Contributors raise issues and pull requests. A maintainer reviews the changes and can create a release from main after the release gate passes.
    Contribution["Issue or pull request"]:::focus --> Review["Maintainer review"]
    Review --> Approved["Approved change on main"]
    Approved --> Gate{"Release gate passed?"}
    Gate -->|Yes| Release["Maintainer tags a release"]:::result
    Gate -->|No| Resolve["Resolve blockers"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## Contributors

Contributors work through issues and pull requests. See [`CONTRIBUTING.md`](CONTRIBUTING.md)
for the development setup, review process, coding rules, and testing requirements.
