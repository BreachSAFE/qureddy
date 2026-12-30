<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# DNS observations in a scan result

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

Read `evidence[].dns` alongside `coverage[]` in native JSON. Response status describes the answer. DNSSEC records the assurance available for that answer.

## Contents

1. [Response status](#response-status)
2. [DNSSEC verdict](#dnssec-verdict)
3. [Response coverage](#response-coverage)
4. [Validation receipts](#validation-receipts)
5. [Public observation fields](#public-observation-fields)
6. [Fingerprints and redaction](#fingerprints-and-redaction)
7. [Signature replay](#signature-replay)
8. [Trace a finding](#trace-a-finding)
9. [Choose an export](#choose-an-export)

## Response status

| `dns.status` | Meaning | Example |
| --- | --- | --- |
| `answer` | The requested record set exists. | An MX answer lists the mail exchangers. |
| `nodata` | The name has no records of the requested type. | An MX NODATA response selects the domain itself. |
| `nxdomain` | The terminal name does not exist. | A missing alias target can leave the original owner present. |
| `error` | The lookup failed. | A timeout leaves the publication unknown. |

## DNSSEC verdict

| `dns.dnssec` | Interpretation |
| --- | --- |
| `secure` | The source reports authenticated data or an authenticated denial. Check the validation receipt. |
| `insecure` | The source reports an insecure path. Live scoring requires evidence of delegation or Opt-Out. |
| `bogus` | The source reports failed validation. The response is unusable. |
| `indeterminate` | Trust is unresolved. This is the default when the field is omitted. |

A secure `nodata` response can establish that a record is missing.
An `answer` with indeterminate trust can establish what the resolver
returned. These observations answer different questions.

## Response coverage

The denominator is the set of **supplied questions**. QuReddy excludes
lookup errors and bogus verdicts from the usable count. Both kinds of
negative answer can count.

| Usable responses | `coverage[].state` |
| --- | --- |
| All supplied responses | `complete` |
| Some responses | `partial` |
| Every supplied response unusable | `failed` |
| Zero questions supplied to `dns_coverage` | `not_run`. Email omits the receipt for an empty DNS input. |

## Validation receipts

| `coverage[].scope` | What QuReddy counts |
| --- | --- |
| `Pinned RRset signatures` | Positive answers checked against an operator key. Verified and bogus results both count as completed checks. Negative replies and errors are separate. |
| `Validating resolver` | Authenticated replies, proven unsigned delegations, Opt-Out spans, unresolved replies and failures. The reason includes extra DS and DNSKEY requests. |
| `Local chain validation` | `not_run` for each nonempty collection. A direct signature check or a resolver verdict covers a different scope. |

Only live collection can produce the first two receipts. A saved source label
such as `loopback-validating-resolver` preserves the source's claim.

## Public observation fields

The shared projection keeps `DNSRecord.values` inside evaluation.
The [JSON report](json-schema.md#7-evidence) contains
`evidence[].dns` with these fields when applicable.

| Field | Meaning |
| --- | --- |
| `name`, `rrtype`, `observed_at`, `source`, `ttl` | Owner, record type, capture time, source label and optional lifetime |
| `status`, `dnssec`, `ede_codes` | Response, trust and numeric diagnostics |
| `alias_target_missing` | NXDOMAIN applies to the alias destination |
| `ds_queries`, `dnskey_queries` | Enclosing names and direct parents queried for proof |
| `unsigned_delegation`, `optout_span` | Evidence for an insecure path |
| `publication` | Direct TXT decision or MX selection with expected owner digests for standalone DNS |
| `caa` | Issuer and wildcard issuer sets, IODEF schemes and parsing flags |
| `tlsa`, `tlsa_malformed` | Association digests and a separate malformed-data indicator |
| `keys` | DNSKEY and CDNSKEY carry the public key fingerprint, flags, algorithm, key tag and owner-bound SHA-256 digest. |
| `delegations` | DS and CDS carry the key tag, algorithm, digest type and published digest. |
| `delete_signal` | A CDS or CDNSKEY answer requested deletion. The report omits `keys` and `delegations` for that answer. |
| `details` | RRSIG metadata includes the signed record type, algorithm, key tag and validity window. Attached signatures include the signer and signature fingerprint. |

The [inventory reader](../../src/qureddy/scanners/common/dns_inventory.py)
records a deletion request only when the marker is the sole record in
the set. To check whether the parent acted on it, inspect the parent’s
DS answer separately. The [delegation comparison](../../src/qureddy/core/dns_score.py)
skips a set containing a deletion request.

## Fingerprints and redaction

`rrset_sha256` fingerprints a positive answer. QuReddy hashes the compact
JSON array of sorted unique record values. `evidence[].notes` repeats this
fingerprint for text exports. Negative replies and errors omit it.

An operator publishes each TLSA `association_digest` in DNS.
The CBOM can inventory its matching algorithm. QuReddy's own RRset
fingerprint stays in metadata.

Raw TXT, key bytes, signature bytes, reporting URIs, account parameters and
mailboxes stay private in the DNS projection. Owners, source labels and
digests remain visible. Repeated fingerprints can link reports and a reader
can check a guess against a digest.

## Signature replay

`details[].time_state` uses `observed_at` at capture and replay. The same
function resolves 32-bit signature times. Exactly half a counter range
apart, ordering is undefined and the verdict stays `indeterminate`.
Replay rejects a verdict that contradicts the dates. An in-window result
establishes timing only. See [RFC 4034 §3.1.5](https://www.rfc-editor.org/rfc/rfc4034.html#section-3.1.5)
and [RFC 1982 §3.2](https://www.rfc-editor.org/rfc/rfc1982.html#section-3.2).

## Trace a finding

1. Start with `findings[].asset_id` to identify the subject.
2. Resolve each `evidence_ids` entry against `evidence[].id` in the same report.
3. Check the observation's `asset_id`, owner, type and source. A delivery
   can cite an observation from its parent domain.
4. Follow the primary observation for the score scope. Email policy scoring
   and `Finding.primary_evidence()` share the same `policy_anchor` selection.

For a two-exchanger DANE finding, the score and expanded CSV fields cite
the same primary TLSA observation. The full evidence list retains both
associations and the MX evidence.

## Choose an export

| Need | Where to look |
| --- | --- |
| All observations and links | `scan.json`. Start here even when the finding count is zero. |
| A score or summary | Native JSON, the final JSONL summary or the Rich DNS table |
| Finding rows | CSV, Nuclei and OCSF. OCSF includes the ordered IDs in the `finding_info.uid` enrichment. |
| Inventory relationships | CycloneDX CBOM maps evidence to aliases and keeps the redacted DNS observations. |

For the [sample snapshot](../how-to/read-dns-report.md#replay-a-snapshot), a CSV header alone and
empty Nuclei and OCSF files agree with `summary.finding_count: 0`.
The [output reference](cli/output.md) lists file names.

[DNS evidence](../explanation/dns-evidence.md) · [Replay a snapshot](../how-to/read-dns-report.md#replay-a-snapshot) · [Resolver trust](../explanation/dnssec.md#resolver-selection)
