<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# How QuReddy determines DNSSEC trust

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Concepts](README.md)

Start with the resolver that supplied the response. A successful lookup can leave trust `indeterminate`. Follow the validation path before treating the answer as proof of a publication.

## Contents

1. [From DNS query to PDF](#from-dns-query-to-pdf)
2. [Resolver selection](#resolver-selection)
3. [Direct signatures](#direct-signatures)
4. [Authenticated data](#authenticated-data)
5. [Aliases and negative answers](#aliases-and-negative-answers)
6. [Missing AD and proof queries](#missing-ad-and-proof-queries)
7. [Exact unsigned delegation](#exact-unsigned-delegation)
8. [NSEC3 Opt-Out](#nsec3-opt-out)
9. [Extended DNS Errors](#extended-dns-errors)
10. [How DNSSEC authenticates mail routes](#how-dnssec-authenticates-mail-routes)

## From DNS query to PDF

A report can show a **secure MX** and **unresolved DNSSEC** together.
MX tells a sender where to try delivery. QuReddy needs trust decisions
for six questions to assess DNSSEC. A signed denial can establish that
a record is absent, so even a `nodata` response can be `secure`.

```text
[Public DNS servers or forwarders]
        | records, signatures and denial proofs
- - - - | - - - - - - - - - - - - - - - - network boundary
        v
(Local Unbound validates the chain from the root trust anchor)
        ^                                  |
        | question                         | reply with AD verdict
- - - - | - - - - - - - - - - - - - - - - | - loopback DNS over TLS
        |                                  v
(QuReddy asks)                  (Check question and complete reply)
                                           |
                                           v
                               (Record trust for each question)
                                           |
          +------------------------+-------+----------------+
          | four TXT, CAA, MX      | MX, route TLSA         | TXT, CAA
          v                        v                        v
   (Assess DNSSEC)           (Assess DANE)        (Score publications)
          | trust                  | route coverage         | five results
          +------------------------+-------+----------------+
                                           v
                         (Build ScanResult and export CBOM)
                                           | scores and observations
                                           v
                             (Render HTML or PDF) ---> [Reader]
```

On the [Unbound path](../../src/qureddy/scanners/common/dns_unbound.py),
QuReddy authenticates the resolver with a temporary certificate.
The [reply checks](../../src/qureddy/scanners/common/dns_validator.py)
reject mismatched questions, truncated replies and responses with checking
disabled. For a complete reply, the [trust decision](../../src/qureddy/scanners/common/dns_query.py)
uses the resolver's Authenticated Data (AD) flag. With AD clear, QuReddy
looks for [delegation evidence](#missing-ad-and-proof-queries).
Without a verified proof, trust stays `indeterminate`.

The [scoring code](../../src/qureddy/core/dns_score.py) selects one
example per recommended action. The [CBOM exporter](../../src/qureddy/output/cbom_email.py)
keeps those instructions in `qureddy:dns.report` and the measured factors
in `qureddy:dns.policy_factors`. The [HTML and PDF template](../../third_party/breachsafe-pdf/template.html)
shows the selected examples above the complete observation table.

In **DNS observations**, match the owner and record type to the action.
For example, an `answer` at `_dmarc.shop.test` can publish `p=reject`
while its trust remains `indeterminate`. Check that TXT record and any
alias target through the same validator. A `TLSA` error identifies the failed DNS
lookup for a gateway. Retry that lookup before concluding the record
is missing. See [how the seven controls earn credit](dns-score.md#a-zero-and-a-gap).

## Resolver selection

| Mode | How to select it | Trust boundary |
| --- | --- | --- |
| Scan-local Unbound | Docker uses public recursion. Native `auto` uses Unbound when installed. | The resolver validates the chain from the root. QuReddy pins its temporary TLS certificate. |
| System DNS | `QUREDDY_DNS_MODE=system` or native `auto` without Unbound | Responses remain `indeterminate`. |
| [Trusted validator](../reference/email-profiles.md#use-a-trusted-dns-validator) | `dns-validator.json` for ordinary names | QuReddy verifies the loopback resolver's TLS identity. The resolver validates the chain. |
| [Lab zone](../reference/email-profiles.md#configure-a-loopback-mail-zone) | `test-dns.json` for a configured `.test` zone | Loopback only. Select plain DNS, a pinned `dnskey` or a trusted `validator_name`. |
| Snapshot | File input | The importer performs zero resolver requests. |

QuReddy reads `test-dns.json` for lab zones and gives `dns-validator.json`
priority for ordinary names. Otherwise the [resolver mode](../reference/email-profiles.md#use-a-trusted-dns-validator)
selects the network path. The [Unbound adapter](../../src/qureddy/scanners/common/dns_unbound.py)
starts a scan-local validator with the [IANA root trust anchor](https://www.iana.org/dnssec/files).

A failed request to the configured validator never falls back to system DNS. If every verdict
is `indeterminate`, check `source` and the validation receipts before changing
the domain's records.

## Direct signatures

A pinned DNSKEY can authenticate a direct positive record set (RRset).
The verifier binds the reply to the question and checks the signature at
capture time. Aliases, wildcard expansion and unproven negative responses
remain indeterminate. See [RFC 4035 §5](https://www.rfc-editor.org/rfc/rfc4035.html#section-5).

## Authenticated data

QuReddy requests the Authenticated Data (AD) verdict with checking enabled.
It accepts AD only over the trusted channel and on a complete response
bound to the original question. See [RFC 4035 §4.9.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-4.9.3)
and [RFC 6840 §5.7](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.7).

## Aliases and negative answers

| Case | Validator path |
| --- | --- |
| MX | Requires a direct answer. |
| TXT, CAA or TLSA | Accepts a complete CNAME chain in one reply. Checks each name against resolver scope and preserves the shortest positive TTL. |
| Negative reply | Requires an authority SOA covering the terminal name. An SOA at that name contradicts NXDOMAIN there. |
| Alias ending in NXDOMAIN | Sets `alias_target_missing`. The denial applies to the destination. |

An isolated CNAME leaves the requested type unresolved.
See [RFC 2308 §§2 and 3](https://www.rfc-editor.org/rfc/rfc2308.html#section-2),
[RFC 6604 §3](https://www.rfc-editor.org/rfc/rfc6604.html#section-3) and
[RFC 8020 §2](https://www.rfc-editor.org/rfc/rfc8020.html#section-2).

## Missing AD and proof queries

A clear AD bit alone leaves trust unresolved. QuReddy checks enclosing names for
Delegation Signer (DS) records through the same trusted resolver. DS and
DNSKEY requests share a budget of eight attempts per resolver instance.
Failures count. A cached decision adds zero attempts and expires at the
shortest applicable lifetime.

## Exact unsigned delegation

An authenticated NSEC or NSEC3 record at the child contains NS and excludes
DS, SOA and CNAME. QuReddy records the child in `unsigned_delegation` and
marks the path `insecure`. See [RFC 6840 §4.4](https://www.rfc-editor.org/rfc/rfc6840.html#section-4.4).

## NSEC3 Opt-Out

A covering Opt-Out proof leaves AD clear. For a direct child QuReddy requests
the parent's authenticated DNSKEY, verifies the SOA and NSEC3 signatures
and requires a matching parent and a unique covering interval.
`optout_span` identifies the covered name. Whether a child delegation
exists remains unknown.

For both denial paths, QuReddy accepts only zero-iteration NSEC3 records. Unsupported or incomplete
proofs leave trust `indeterminate`. See [RFC 5155 §§8.3 and 8.6](https://www.rfc-editor.org/rfc/rfc5155.html#section-8.6),
[§9.2](https://www.rfc-editor.org/rfc/rfc5155.html#section-9.2) and
[RFC 9276 §3](https://www.rfc-editor.org/rfc/rfc9276.html#section-3).

## Extended DNS Errors

Both assessments emit one `dns.dnssec.bogus` finding per affected question
for an explicit bogus verdict or a failed lookup with
[Extended DNS Error](https://www.iana.org/assignments/dns-parameters#extended-dns-error-codes)
(EDE) code 6 through 12 or 25.

| Observation | Finding and retained state |
| --- | --- |
| `dnssec: bogus` | Finding cites the explicit verdict. |
| `status: error` with EDE 7, 8 or 10 | Finding cites an expired, future or missing signature. The error stays recorded and the diagnostic alone leaves trust indeterminate. |
| Timeout, TLS failure or SERVFAIL alone | Lookup error. The cause of any validation failure remains unknown. |

The report retains up to 32 numeric codes and omits resolver text.
The finding carries zero email score weight. See
[RFC 8914 §6](https://www.rfc-editor.org/rfc/rfc8914.html#section-6).

## How DNSSEC authenticates mail routes

When a sender looks up a domain's mail servers, the MX records give the
destinations. DNSSEC lets the resolver check that the signed zone
authorized those records. The hostname can suggest a gateway operator.

```text
shop.test.  IN  MX   0  filter.vendor.test.
shop.test.  IN  MX  10  mail.provider.test.
```

A sender prefers the lower number. Here `filter.vendor.test` is the
first choice and `mail.provider.test` is an alternative. The two lines
describe delivery options. They cannot establish where the mailboxes
live or which servers handled a particular message. Compare hostnames
with the provider's documentation and confirm delivery in the receiving
system's message trace. See [RFC 5321 §5.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1).

To check current preferences, run `dig +dnssec example.org MX` with your
own domain and a trusted validating resolver. `+dnssec` requests DNSSEC
data. Check the resolver's `ad` flag [over a trusted channel](#authenticated-data).
QuReddy's [MX publication](../../src/qureddy/scanners/common/dns_publication.py)
stores digests of expected TLSA names. The `_25._tcp.` rows identify
queried gateways, but their display order carries no MX preference.

[![The resolver follows the root key to a parent DS, verifies the domain's DNSKEY set, then checks the signature on the MX records.](../diagrams/architecture/dnssec-chain.svg)](../diagrams/architecture/dnssec-chain.svg)

The **parent** publishes a Delegation Signer (DS) record. The **child**
publishes its public keys (DNSKEY) and signatures (RRSIG). A matching
key tag narrows the search. The resolver checks the digest and signatures
to authenticate the answer. See [RFC 4035 §5](https://www.rfc-editor.org/rfc/rfc4035.html#section-5).

In a live domain scan, QuReddy asks the validating resolver for DNSKEY,
DS, CDS and CDNSKEY after collecting the mail policy. CDS and CDNSKEY
signal which keys the child wants the parent to publish. The [comparison](../../src/qureddy/core/dns_assets.py)
checks these signals against the child's DNSKEY set and the parent's DS
records. Read `summary.quscore.delegation` alongside the MX trust decision.

| Result | What the resolver returned | Next step |
| --- | --- | --- |
| `matched` | Parent and child digest sets agree. | Check the MX verdict and each route's TLSA evidence. |
| `parent_missing` | The child advertises a key and the parent returned no DS. | Confirm the current digest with the DNS provider before asking the registrar to publish it. |
| `overlap` | Some digests match. A valid chain can still authenticate MX. | Check whether a key rollover is underway. |
| `different` | The two sets have no digest in common. | Compare the authoritative responses and the registrar's published DS set. |

The comparison requires consistent child signals and SHA-256 delegation
digests. QuReddy omits the field when it cannot compare them. A registrar
needs consistent evidence across authoritative servers before changing
the delegation. See [RFC 9975](https://www.rfc-editor.org/rfc/rfc9975.html).

**Why a score can be provisional.** A domain can publish a DMARC reject policy
and earn 150 publication units while DNSSEC trust for its TXT answer remains
unresolved. A failed TLSA lookup can also leave DANE unresolved. With five
of seven controls measured, QuReddy shows a provisional score and the
remaining controls. A proven unsigned delegation earns a measured zero.

[DNS evidence](dns-evidence.md) · [Validation receipts](../reference/dns-observations.md#validation-receipts) · [Lab checks](../engineering/dns-verification.md#live-mail-dns-trust)
