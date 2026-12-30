<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Saved email and delivery evidence

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

Use `qureddy scan email` with a message, receipt or provider report. Pass `--offline` to restrict the run to explicit input.

## Contents

1. [Saved email evidence](#saved-email-evidence)
2. [Author attribution](#author-attribution)
3. [Saved DKIM keys](#saved-dkim-keys)
4. [Delivery receipts](#delivery-receipts)
5. [Postmaster reports](#postmaster-reports)

## Saved email evidence

Run from the repository root. Each example uses a local
[sample message](../../../tests/fixtures/email/delivery.eml).

```sh
qureddy scan email tests/fixtures/email/delivery.eml --offline
qureddy scan email qureddy.test tests/fixtures/email/delivery.eml --offline
qureddy scan email - --offline < tests/fixtures/email/delivery.eml
```

Use `DOMAIN FILE` to check the author or receipt domain. A mailbox checks
only its domain. `./NAME` forces a filename that resembles a domain or
mailbox. A `.json` file carries observations. Stdin and `.eml` carry a
message. Limits are 4 MiB per input, 256 KiB for headers and 32 DKIM signatures.

## Author attribution

One usable `From` mailbox identifies the author even when a third party
signed the message. Internationalized domains use their ASCII form.
A standalone file can produce a format finding with an unknown author.
A pipe requires a usable author. A valid signature keeps its original
position even after a malformed header.

## Saved DKIM keys

```sh
qureddy scan email tests/fixtures/email/delivery.eml --offline \
  --dkim-key tests/fixtures/email/delivery-key.txt --format json
```

Supply one saved dnspython TXT response as text or `.wire`.
A key with zero matching supported signatures exits `4`. A matching
signature that fails verification produces a finding and can exit `0`.

| Key | Signature |
| --- | --- |
| RSA | `rsa-sha256` |
| Ed25519, 256 bits | [`ed25519-sha256`](https://www.rfc-editor.org/rfc/rfc8463.html#section-3) |

Historical `rsa-sha1` receipts retain the recorded algorithm and identify
the [prohibition](https://www.rfc-editor.org/rfc/rfc8301.html#section-3.1).
Each signature retains its own verdict, even when several use the same key.

## Delivery receipts

```sh
qureddy scan email tests/fixtures/email/delivery.json --offline --output-dir mail-run
```

The [sample receipt](../../../tests/fixtures/email/delivery.json) supplies
a signing key fingerprint, DKIM result, SMTP session, publication policy
and report destinations. Message and policy grades have separate scopes.

Read `local.transport.outcome` for `encrypted`, `plaintext`,
`starttls_unavailable`, `starttls_failed` or `unknown`. A recorded
negotiation requires both a TLS version and cipher. A relay header alone
leaves the transport unverified. One receipt describes only that delivery.

## Postmaster reports

For saved Google v2 reports, supply `postmaster_v2.domain` and
`compliance`, a DAILY `request` with `pages`, or both. A provider-only
export uses the Postmaster domain. Deliverability and unsubscribe verdicts
are independent of the requirement rows.

Use the [Google v2 metric filters](https://developers.google.com/workspace/gmail/postmaster/reference/rest/v2/MetricDefinition)
for authentication, TLS direction and delivery errors. Spam rates take an
empty filter. Use one value per domain, day, metric and filter. Check
coverage for failed, incomplete or empty responses. An absent report
has coverage `not_run`.

[Input priority](email.md#email-input-priority) · [Policy and signatures](../../explanation/email-policy.md)
