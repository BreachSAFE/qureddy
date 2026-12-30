<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Grade a certificate and investigate a chain

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[Documentation](../README.md) › [Scans](../scans/README.md) › Certificates

A certificate names a public key and carries its issuer’s signature.
Check both when reviewing a replacement. In the bundled examples, one
signing certificate earned **850 (A+)**. A file containing two certificates
produced three high-severity findings and no grade.

## Contents

1. [Grade one public certificate](#1-grade-one-public-certificate)
2. [Trace the points to the file](#2-trace-the-points-to-the-file)
3. [Find the affected certificate in a chain](#3-find-the-affected-certificate-in-a-chain)
4. [Check a replacement](#4-check-a-replacement)

## 1. Grade one public certificate

Use Bash or Zsh, Docker and `jq` in a fresh directory. First
[pull the QuReddy image](../getting-started/docker.md) while connected.
The examples reuse that copy and run with networking disabled.

```sh
docker run --rm --pull=never --network none docker.io/breachsafe/qureddy:latest \
  scan cert /certs/ml_dsa_87.pem --format json > signing.json
```

Expect exit `0`. The shell saves the report in `signing.json` and leaves
diagnostics on stderr. The image resolves the sample path to
`/tests/artifacts/certs/ml_dsa_87.pem`.

```sh
jq '{scan: .scan.status, grade: (.summary.quscore | {scope, status, score, rating}),
     findings: [.findings[] | {rule_id, severity}]}' signing.json
```

The scan completed with an `assessed` grade in the `certificate` scope.
Both findings were informational. One identifies the signature algorithm,
the other the certificate’s role as a leaf.

## 2. Trace the points to the file

Match each factor’s `source` to its observation in `evidence[]`.
This query prints the points and the certificate fields behind them.

```sh
jq 'INDEX(.evidence[]; .id) as $evidence |
  .summary.quscore.factors | group_by(.source)[] |
  {factors: map({category, points}), certificate: ($evidence[.[0].source].certificate |
    {public_key_algorithm, signature_algorithm, is_self_signed,
     key_usage, extended_key_usage, not_valid_after, sha256_fingerprint})}' signing.json
```

| Factor | Recorded evidence | Points |
| --- | --- | ---: |
| Base | One assessed certificate | 300 |
| Subject key | ML-DSA-87 | +200 |
| Issuer signature | ML-DSA-87 | +150 |
| Key usage | `digitalSignature` with a compatible extended purpose | +100 |
| Validity | Within the validity period at scan time | +100 |
| **Total** | **Signing certificate** | **850 (A+)** |

This sample is self-signed. Its validity ends on December 24, 2027.
If your result differs, check the validity factor and compare the
certificate fingerprint with the recorded prefix `6dd421f9616d667f`. The
[first scan](../getting-started/first-scan.md) shows the same calculation
for an RSA root certificate.

## 3. Find the affected certificate in a chain

Run a second scan against the two-certificate PEM file.

```sh
docker run --rm --pull=never --network none docker.io/breachsafe/qureddy:latest \
  scan cert /tests/artifacts/certs/two_cert_chain.pem --format json > chain.json
```

The scan exits `0`. The grade status is `insufficient` and the score is
`null`. Read `summary.quscore_reason` for the single-certificate requirement.
Then follow each high-severity finding’s evidence ID to the affected role.

```sh
jq -r 'INDEX(.evidence[]; .id) as $evidence |
  .findings[] | select(.severity == "high") |
  .evidence_ids[] as $id |
  [.rule_id, $evidence[$id].certificate.certificate_role,
   $evidence[$id].certificate.signature_algorithm] | @tsv' chain.json
```

Both the leaf and intermediate triggered `tls.cert.expired`. Only the
intermediate triggered `tls.cert.weak_signature_algorithm` for
`sha1WithRSAEncryption`. Replacing the leaf alone would leave the
intermediate findings open.

## 4. Check a replacement

Put a single public PEM or DER certificate in `public/replacement.pem`
under the working directory. Keep private keys outside the mounted folder.

```sh
docker run --rm --pull=never --network none \
  --mount "type=bind,src=$PWD/public,dst=/public,readonly" \
  docker.io/breachsafe/qureddy:latest \
  scan cert /public/replacement.pem --format json > replacement.json
```

Repeat the first query with `replacement.json`. Check for remaining
findings on each replacement, then verify the deployed chain with a
trusted client. A file grade leaves trust and live traffic unassessed.
Use [a TLS scan](../reference/cli/tls.md) to inspect what the server presents.

For a missing file (exit `4`) or an unreadable certificate (exit `2`),
check the mount path and [accepted inputs](../reference/cli/cert.md#offline-certificates).
