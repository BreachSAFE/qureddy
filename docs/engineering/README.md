# QuReddy engineering

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Maintainers and authorized contributors can start with the [development guide](development.md).
For bug reports and feedback, see [Contributing to QuReddy](../../CONTRIBUTING.md).

## Contents

1. [Development](#development)
2. [Review a change](#review-a-change)
3. [Release checks](#release-checks)

## Development

| Task | Read first |
| --- | --- |
| Follow a finding through the product | [Architecture masterclass](../masterclasses/architecture.md) and [architecture map](../architecture/README.md) |
| Trace a command | [Dispatch and collection](../architecture/application-deep-dive.md) and [scanner contract](../reference/scan-contract.md) |
| Identify a catalog snapshot | [TLS probe plans and receipts](tls-probe-plans.md) |
| Trace scanner internals | [TLS, SSH and IKE](endpoint-scanners.md), [certificates and wallets](certificate-and-wallet-scanners.md) or [DNS and email](mail-scanners.md) |
| Reproduce a DNS decision | [Offline regressions and mail lab checks](dns-verification.md) |
| Follow a DNS or email finding | [Domain evidence](../concepts/dns-evidence.md), [mail routing](mail-scanners.md#email-routing-and-score-scopes) and [scoring](../reports/quscore-methods.md) |
| Change an interface | [CLI design](cli-design-rules.md) and [data model](../architecture/data-model.md) |
| Prepare a change | [Setup](development.md#3-set-up-a-development-environment), [coding rules](coding-rules.md) and [examples](examples.md) |
| Verify a change | [Testing](development.md#6-testing), [review process](review-process.md) and [CycloneDX conformance](cbom-conformance.md) |

## Review a change

Check the affected code and tests against the [coding rules](coding-rules.md).
For a user-facing change, update the command example and the page that
explains its result. Link to the [CLI reference](../reference/cli.md)
for the full list of options. When an example records a real scan, give
the input, the scope and the fields readers can verify on their own.

## Release checks

Run the [local release gate](release/local-release-gate.md) from a clean checkout.
Use the [release evidence guide](release/oss-standards.md#2-release-evidence)
to match the build artifacts and manifest to the candidate commit.
