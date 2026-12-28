<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# DNS evidence and domain reports

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](../explanation/architecture.md)

[`scan dns`](../reference/cli.md#mail-domain-dns) and `scan email` share
mail route collection and DNS evidence. The DNS command accepts a domain,
a configured [loopback zone](../reference/cli.md#local-mail-dns) or a saved file.
The DNS assessment grades direct publications. Email has its own scoring
method for policy, message or delivery evidence. Both distinguish RRset
signature checks from validation of a chain of trust.

## Contents

1. [Report subjects](#1-report-subjects)
2. [Data flow](#2-data-flow)
3. [Data structures](#3-data-structures)
4. [Code ownership](#4-code-ownership)
5. [Future protocols](#5-future-protocols)
6. [Focused checks](#6-focused-checks)

## 1. Report subjects

Start at `ScanResult.target`. It answers “What does this report describe?”
An observation can come from another system. Keep that source on the evidence.

| Subject | Example locator | Target model | Connection fields |
| --- | --- | --- | --- |
| Measured TLS endpoint | `tls://mx.qureddy.test:25` | `ScanTarget` | Port 25, SMTP upgrade mode when observed |
| Mail domain | `email://qureddy.test` | `EmailDomainTarget` | None |
| Unbound message | `email:message:<run-id>` | `EmailDomainTarget` | None |
| DNS domain | `qureddy:dns:qureddy.test` | `DNSDomainTarget` | None |

`qureddy:dns:` is an internal identifier for a report spanning multiple questions.
A standard `dns:` URI identifies a record set and its optional authority identifies
the DNS server ([RFC 4501 §3](https://www.rfc-editor.org/rfc/rfc4501.html#section-3)).
Giving the domain a default port would incorrectly attribute the resolver connection
to that domain. A resolver measurement would need its own endpoint identity.

## 2. Data flow

```mermaid
flowchart TD
    accTitle: Shared DNS evidence and separate assessments
    accDescr: Live DNS responses, validated snapshots and email receipts use the same DNS record model. The DNS assessment grades publications. Email policy evaluation links to the relevant observations.
    live["Live DNS responses"] --> records["DNSRecord"]:::focus
    snapshot["DNS snapshot file"] -->|Validate| records
    receipt["EmailReceipt"] -->|Shared observations| records
    records --> evidence["dns_evidence"]
    evidence -->|scan dns| assess["assess_dns"]
    receipt --> policy["Email policy evaluation"]
    evidence -. email references .-> policy
    assess --> scan["ScanResult"]:::result
    policy --> scan
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

<details>
<summary>Expand the DNS and email flow through policy checks, coverage and report formats</summary>

```mermaid
flowchart TD
    accTitle: Detailed DNS and email evidence flow
    accDescr: The diagram traces DNS lookups, saved evidence and email policy through asset creation, coverage, findings and canonicalization to the report formats.
    A["Email receipt or collector"] -->|validate| M["EmailReceipt"]
    U["Mail domain"] -->|system resolver or trusted validator| V["TXT, MX and applicable SMTP TLSA"]
    Q["Configured .test zone"] -->|loopback DNS, pin or validator| V
    V -->|scan dns adds direct policy TXT and CAA| B
    V -->|scan email adds policy TXT| M
    M -->|live indicator and applicable route| W["MTA-STS HTTPS observation"]
    W -->|policy at capture| C
    W -->|redacted evidence and coverage| G
    S["DNS snapshot file"] -->|validate and bind domain| B["DNSRecord"]
    M -->|shared observations| B
    subgraph P["Inside the assessment"]
        M -->|email only| C["Email policy evaluation"]
        B -->|response states| D["dns_collection_coverage"]
        B -->|classify publication and remove raw values| E["dns_evidence"]
        E -->|scan dns only| Z["assess_dns"]
        T["ReportTarget"] --> F["build_domain_asset"]
        F -->|asset.id| E
        E -->|bogus verdict, validation diagnostic or direct CAA| Y["dns_findings"]
        E -. email references .-> C
        E -->|exact TXT owner| X["Live DKIM and ARC signing evidence"]
    end
    subgraph R["Report boundary"]
        C -->|linked findings| G["ScanResult"]
        Y -->|linked findings| G
        Z -->|measured units and unresolved controls| G
        X -->|message first, key lookups next| G
        E -->|redacted observations| G
        D -->|coverage receipts| G
        F -->|assets| G
        G --> H["canonicalize_scan_result"]
        H --> I["ScanSummary with applicable assessment"]
    end
    I --> J["JSON, JSONL, CBOM, SARIF and document reports"]
    I --> K["Rich DNS table"]
    H -->|findings| L["Finding.primary_evidence"]
    L -->|one reference plus all linked IDs| N["CSV, Nuclei and OCSF"]
    M -->|recorded policy| O["Shared DMARC selection"]
    C -->|parsed tags| O
    O -->|effective request| I
```

</details>

The [DNS importer](../../src/qureddy/scanners/dns/report.py) validates the
file and binds every owner to its domain. It delegates to the same coverage
and observation functions as email. Import success is separate from how
many original lookups succeeded.

The email assembler calls `domain_findings` with both the original receipt and
the redacted evidence. For example, the DMARC rule links the selected publisher
record and applicable domain-existence evidence. Canonicalization rewrites these
references together. Aggregate (`rua`) and failure (`ruf`) report findings
share the policy lookup. Each retains only the authorization and organization
lookups consulted for its own destinations. Rendering performs no DNS lookups.

A live inbox finding cites its DKIM signature or ARC delivery first, then the
TXT responses for the exact signing owners. The same references survive in
CSV and event exports. OCSF attaches the ordered IDs to `finding_info.uid`.
CBOM maps them to evidence aliases and includes the redacted DNS observation.
A saved key never implies that a DNS lookup took place.

`Finding.primary_evidence()` selects the source for the finding's score scope
and expanded CSV columns. Supporting key lookups earn no policy points.
`ScanResult.dkim_by_evidence()` indexes only signatures on the same asset.

## 3. Data structures

| Field | Owner and invariant |
| --- | --- |
| `ScanResult.target` | `ReportTarget` accepts an endpoint, email subject or DNS domain. Each validates its own locator. |
| `assets[].id` | One root per subject. The same hostname has distinct `email.domain` and `dns.domain` IDs. |
| `coverage[]` | `CoverageReceipt` reports availability for the questions supplied to that collector. |
| `evidence[].asset_id` | Points to the subject asset. A DNS observation can belong to an email domain. |
| `evidence[].dns` | `DNSObservation` carries `name`, `rrtype`, `status`, `dnssec`, `source`, `observed_at` and optional `ttl`. |
| `evidence[].dns.alias_target_missing` | True only when NXDOMAIN denies the last name in an alias chain. The original owner exists. |
| `evidence[].dns.dnskey_queries` | Direct parents queried to authenticate the keys for Opt-Out proof verification. |
| `evidence[].dns.optout_span` | Name covered by a verified NSEC3 Opt-Out interval. It identifies an insecure path without asserting that a delegation exists. |
| `evidence[].dns.ds_queries` | Enclosing names checked for DS during this lookup. A cached decision adds no attempt. |
| `evidence[].dns.unsigned_delegation` | Optional child zone for an `insecure` reply. It must equal or enclose the question name. |
| `evidence[].dns.rrset_sha256` | SHA-256 of the compact JSON array of sorted, unique record values. Only answers have this field. |
| `evidence[].notes` | Positive answers repeat the fingerprint for text projections. Negative responses and errors have no RRset to hash. |
| `evidence[].dns.ede_codes` | Failed lookups can carry up to 32 numeric diagnostics. The resolver's free text stays private. |
| `evidence[].dns.publication` | Direct TXT decision or MX route selection. A digest per expected SMTP TLSA owner preserves coverage even when the route budget truncates collection. |
| `evidence[].dns.caa` | Direct issuer and wildcard issuer sets, IODEF schemes and parsing flags. URI paths, account parameters and mailboxes stay private. |
| `evidence[].dns.tlsa` | Positive TLSA answers can include the individual SHA-256 or SHA-512 associations. The RRset hash identifies the entire answer. |
| `evidence[].dns.details` | RRSIG answers carry capture-time metadata. The raw signature stays private. |
| `findings[].dmarc_request` | Email carries the effective publisher request separately from receiver action. |
| `findings[].evidence_ids` | Policy owns the conclusion and selects the relevant evidence. |
| `summary` | `ScanSummary` owns the rollup and scoped scores. DNS availability alone earns no cryptographic grade. |

`DNSRecord.values` stays inside evaluation. The shared projection emits no raw TXT
content, keys or reporting URIs. Owners and source labels remain visible.
A digest can correlate repeated values and cannot guarantee confidentiality.

| Supplied observations | Coverage | Meaning |
| --- | --- | --- |
| None passed to `dns_coverage` | `not_run` | No questions supplied. Email omits this receipt when there is no snapshot. |
| All usable | `complete` | Includes negative responses such as `nodata` and `nxdomain`. |
| Some unusable | `partial` | At least one error or reported `bogus` result. |
| All unusable | `failed` | No usable response. |

The shared `dns_collection_coverage` function reports response availability
and `Local chain validation` for each nonempty input. The chain remains
`not_run`. A live run with an operator pin adds `Pinned RRset signatures`.
Its denominator counts positive answers. The numerator counts verified
and bogus results. Failed and negative responses appear separately.
A source label in a saved import cannot create a local validation receipt.
The verifier binds the response to the question and checks the signature
at capture time. Aliases, wildcards and unproven negative answers remain
indeterminate ([RFC 4035 §5](https://www.rfc-editor.org/rfc/rfc4035.html#section-5)).

Keep `status` and `dnssec` independent. A negative answer differs from an error.
Omitted DNSSEC status defaults to `indeterminate`. Trusting the Authenticated
Data (AD) bit requires a trusted validating resolver and secure channel
([RFC 4035 §4.9.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-4.9.3)).

QuReddy selects the [trusted resolver](../reference/email-profiles.md#use-a-trusted-dns-validator)
from `dns-validator.json` for ordinary names or `test-dns.json` for lab zones.
It requests the AD verdict with checking enabled
([RFC 6840 §5.7](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.7)).
QuReddy verifies the TLS identity and accepts AD only on a complete reply to
the original question. MX answers must be direct. TXT, CAA and TLSA can use
a complete CNAME chain in the same reply. QuReddy checks each name against
the resolver scope and retains the shortest TTL on a positive answer.

A [delegated policy](https://www.rfc-editor.org/rfc/rfc8461.html#section-3.1)
keeps its HTTPS host. A [shared TLSA record](https://www.rfc-editor.org/rfc/rfc7672.html#section-2.2.3)
keeps the selected MX as its reference name. For a negative reply, the
authority's SOA must cover the last name in the chain. A CNAME by itself
cannot establish that a TLSA record exists
([RFC 2308 §2](https://www.rfc-editor.org/rfc/rfc2308.html#section-2)).

When an alias ends in NXDOMAIN, the denial applies to its destination
([RFC 8020 §2](https://www.rfc-editor.org/rfc/rfc8020.html#section-2)).
An existing sender alias therefore inherits the subdomain policy (`sp`)
instead of the policy for absent names (`np`). See
[RFC 9989 §3.2.13](https://www.rfc-editor.org/rfc/rfc9989.html#section-3.2.13).

A clear AD bit alone leaves trust `indeterminate`. An authenticated denial of
the Delegation Signer (DS) record at the delegation itself can establish
`insecure`. This conveys no DANE trust. See `Validating resolver` in coverage.

When AD is clear, QuReddy asks the same trusted resolver for DS at enclosing
names. DS and DNSKEY lookups share eight attempts per resolver instance.
Coverage counts each request once, including failures. A cached result
expires at the shortest applicable lifetime.

[Two forms of denial](https://www.rfc-editor.org/rfc/rfc6840.html#section-4.4)
can establish an insecure path.

1. **Exact delegation.** An authenticated NSEC or NSEC3 record matches the
   child, includes NS and excludes DS, SOA and CNAME. The observation
   identifies the child in `unsigned_delegation`.
2. **Opt-Out.** The validator must leave AD clear for a covering Opt-Out
   proof ([RFC 5155 §9.2](https://www.rfc-editor.org/rfc/rfc5155.html#section-9.2)).
   For a direct child, QuReddy asks the same resolver for the parent's
   authenticated DNSKEY. It verifies the signatures on the SOA and NSEC3
   records and requires a matching parent and a unique Opt-Out interval
   covering the child ([RFC 5155 §§8.3 and 8.6](https://www.rfc-editor.org/rfc/rfc5155.html#section-8.6)).
   The observation records `optout_span`. The interval can establish the
   lack of a secure path without proving that the child exists.

Both paths accept only zero-iteration NSEC3. An unsupported or incomplete
proof leaves trust `indeterminate`. The resolver authenticates the parent
key, so local chain validation remains `not_run`. Importing an observation
preserves its source's claim without repeating validation.

Both report paths emit `dns.dnssec.bogus` for an explicit bogus verdict or
a failed lookup with a specific [Extended DNS Error](https://www.iana.org/assignments/dns-parameters#extended-dns-error-codes)
(EDE 6 through 12 or 25). Examples include an expired signature (7), a
signature that is not yet valid (8) and a missing signature (10).
Each finding links one DNS question and carries no email score. A diagnostic
alone leaves DNSSEC indeterminate and preserves the lookup error
([RFC 8914 §6](https://www.rfc-editor.org/rfc/rfc8914.html#section-6)).
A generic timeout, TLS failure or SERVFAIL alone does not trigger the finding.

### Reading SMTP DANE coverage

Both commands ask the selected resolver for TXT, MX and `_25._tcp.<mx-host>`
TLSA records for up to eight routes, including third-party hosts. The default
system resolver leaves DNSSEC `indeterminate`. A `.test` zone stays in the lab.
MX NODATA selects the domain itself. Null MX skips TLSA lookups.
A failed MX lookup or a saved TXT-only input leaves the route unknown.

With a valid indicator and applicable route, live email checks request the
MTA-STS policy over verified HTTPS on port 443. Test zones require a loopback
`sts_port`. The finding links the indicator, MX and `STSObservation` on
`Evidence.email`. A validated policy adds a digest, mode, lifetime and MX
match to the retrieval time, domain and outcome. Saved documents use the
same parser without an HTTPS request. Neither command opens an SMTP session.

For live and saved routes, `response_for` selects the same question by owner and type
before and after redaction. A TLSA answer can exist even when its DNSSEC state
is inconclusive. Read the response count and trust decision separately.

In both DNS and email CBOMs, a usable TLSA response can identify SHA-256
or SHA-512 through its [matching type](https://www.iana.org/assignments/dane-parameters/dane-parameters.xhtml#matching-types).
Each distinct digest algorithm links to its source observations. This records
publication only. The scanner's own RRset fingerprints stay in metadata.
A policy-only scan can have DNS observations and zero cryptographic components.

| Evidence for the selected SMTP route | Interpretation |
| --- | --- |
| No TLSA observation or a lookup error | The route remains unassessed. The report distinguishes these two cases. |
| TLSA answer with indeterminate DNSSEC | The answer was recorded. It earns no publication credit. |
| Secure negative response for one MX, another MX unresolved | The first host has no recorded association. The domain stays unassessed. |
| Secure MX set and a supported digest reported secure on every route | Publication earns credit. A peer match still needs a delivery observation. |

Here, secure means the source reported that state. See the
[SMTP DANE route rules](https://www.rfc-editor.org/rfc/rfc7672.html#section-2.2)
and the [saved-route regressions](../../tests/test_email_dane_coverage.py).

## 4. Code ownership

```text
src/qureddy/
├── cli/dns.py                    Domain or file, output protection and rendering
├── core/
│   ├── models.py                  ScanResult, Evidence, Finding, ScanSummary
│   ├── target_models.py           ReportTarget and locator validation
│   ├── dns.py                     DNSRecord → DNSObservation, usability
│   ├── dnssec.py                  RRSIG capture time and replay checks
│   ├── dns_budget.py              Shared weights and standalone budget
│   ├── dns_score.py               Score and replay the seven decisions from Evidence.dns
│   ├── dns_publication.py         Constrain TXT and MX decisions and route identity
│   ├── dns_caa.py                 Retain issuer names and discard sensitive parameters
│   ├── dns_tlsa.py                Parse association digests and determine SMTP eligibility
│   ├── email_routes.py            MX selection and SMTP TLSA owners
│   ├── email_sts.py               MTA-STS retrieval outcome and applicability
│   ├── email_dmarc.py             Select the request from DNS tags or saved policy
│   ├── email_policy_score.py      Select the evidence source and score each control
│   └── ids.py                     Canonical IDs and reference reconciliation
├── scanners/
│   ├── common/
│   │   ├── assets.py              Domain and endpoint asset builders
│   │   ├── metadata.py            Use the target scheme for DNS and email run IDs
│   │   ├── receipts.py            Shared JSON decoding and duplicate field rejection
│   │   ├── dns_resolver.py        Select system DNS, a trusted validator or a lab resolver
│   │   ├── dns_routes.py          Collect MX and bounded SMTP TLSA questions
│   │   ├── dns_query.py           Preserve status and resolver provenance
│   │   ├── dns_validator.py       Bind delegated decisions to a trusted resolver
│   │   ├── dns_delegation.py      Distinguish a proven zone cut from missing AD
│   │   ├── dns_optout.py          Verify the signed parent and covering NSEC3 interval
│   │   ├── dns_findings.py        Link DNSSEC and CAA findings to the exact question
│   │   ├── dns_publication.py     Classify private TXT and MX values before redaction
│   │   ├── dmarc.py               Evaluate direct and inherited requests
│   │   ├── spf.py                 Assess the published SPF fallback
│   │   ├── transport_policy.py    Assess MTA-STS, TLS-RPT and DANE publication
│   │   ├── dns_verify.py          Check a direct RRset with a pinned DNSKEY
│   │   └── dns_evidence.py        Shared evidence and coverage projection
│   ├── dns/report.py              Build ScanResult for live and saved inputs
│   └── email/
│       ├── report.py              Assemble one report per input
│       ├── coverage.py            Choose scope and collector provenance
│       ├── domain_policy.py       Interpret mail policy
│       ├── policy_https.py        Verify HTTPS for BIMI and MTA-STS
│       ├── sts_https.py           Retrieve and validate the MTA-STS policy
│       └── domain_report.py       Link policy findings to observations
└── output/rich4/
    ├── render.py                  Select tables by available evidence
    ├── domain.py                  Shared DNS table
    └── email_domain.py            Email policy table
```

The [shared projection](../../src/qureddy/scanners/common/dns_evidence.py)
accepts a sequence of records and the caller's asset. Email supplies both.

```python
yield from dns_evidence(receipt.dns, asset)
```

The [renderer](../../src/qureddy/output/rich4/render.py) selects the table once.

```python
if any(item.dns is not None for item in result.evidence):
    console.print(dns_observations(result, detail=detail))
```

Keep one observation per normalized owner and type in a snapshot. That pair
identifies temporary references today. Two resolvers or different capture times
for the same question would collide. Define and test a source-scoped reference
before combining such snapshots. Never silently overwrite a response.

### One policy decision across inputs and outputs

The [DMARC selector](../../src/qureddy/core/email_dmarc.py) compares the author
and policy domains case-insensitively, selects the applicable tag and applies
test mode once. For example, a saved `p=reject; t=y` policy and a TXT record
requesting quarantine each earn 100 points. See the [email score rules](../quscore.md#12-email).

The [policy scorer](../../src/qureddy/core/email_policy_score.py) and
[`Finding.primary_evidence`](../../src/qureddy/core/models.py) use the same
`policy_anchor` function. For a DANE publication covering two mail exchangers,
the score and CSV cite the same TLSA observation. The finding keeps both
associations and their MX evidence in `evidence_ids`. An unrelated observation
stays in inventory. The CSV writer only needs the shared selection.

```python
primary = finding.primary_evidence(evidence)
```

### Signature replay

`DNSRecord.observation()` derives public RRSIG details from the supplied
record. Both import and replay resolve the 32-bit signature times against
`observed_at` using the same function. At exactly half the counter range
the order is undefined. The result remains `indeterminate`. A caller cannot
replace a time verdict while retaining contradictory dates. See
[RFC 4034 §3.1.5](https://www.rfc-editor.org/rfc/rfc4034.html#section-3.1.5)
and [RFC 1982 §3.2](https://www.rfc-editor.org/rfc/rfc1982.html#section-3.2).

### Standalone DNS scoring budget

The [`dns-policy-v1` calculation](../../src/qureddy/core/dns_budget.py) applies
to a complete mail-domain policy assessment. The [evaluator](../../src/qureddy/core/dns_score.py)
reads only public observations keyed by evidence ID. It can repeat the decision
without the original TXT values. Each measured factor cites its source.
`ScanResult` checks the assessment again when the evidence IDs change.

| SPF | DMARC | MTA-STS indicator | TLS-RPT | DANE publication | CAA | DNSSEC | Total units |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 150 | 25 | 50 | 125 | 50 | 100 | 600 |

Read `summary.quscore.publication` as a subtotal. Its five direct controls
(SPF, DMARC, MTA-STS, TLS-RPT and CAA) have a 375-unit budget. If any
is unresolved the report shows earned units and the number assessed.
`coverage` counts all seven decisions, including measured zeros. DNSSEC
and DANE account for the other 225 units. Only the complete assessment
receives a numeric grade. The DNS policy has no endpoint quantum readiness
verdict, so `summary.readiness` is `not_applicable`. Inspect a TLS scan
of the relevant service for evidence of hybrid key exchange.

Optional BIMI and inventory-only MX, NS and SOA carry no units. Reject excess
points. Normalize once with `300 + round_half_up(550 × earned / 600)`.
Zero measured units yield 300. All controls at maximum yield 850. Removing
the 50 CAA units from a complete assessment yields 804. Each change remains
visible without clamping. An omitted, unresolved or inapplicable required
control leaves the profile ungraded. Preserve its individual observations.
A confirmed negative answer can establish zero for a particular control.

SPF earns credit for a hard-fail fallback. An unresolved redirect remains
a gap. Direct DMARC rejection earns 150 units, quarantine earns 100 and
monitoring earns zero. MTA-STS measures publication of the indicator.
TLS-RPT measures a supported reporting destination. The DNS assessment
does not retrieve the HTTPS policy or walk ancestor DMARC records.

CAA measures a direct `issue` restriction, including explicit denial.
Neither `issuewild` nor `iodef` alone restricts ordinary issuance. A missing
direct RRset leaves the [ancestor policy](https://www.rfc-editor.org/rfc/rfc8659.html#section-3)
unknown. An unrecognized critical tag or malformed answer leaves a gap.

DNSSEC needs a live trust decision for the four policy TXT questions, MX
and CAA. A pinned key can verify a direct positive RRset. A trusted
validator can also authenticate denials and establish an unsigned delegation.
DANE requires a secure MX selection and a usable authenticated TLSA answer
on every selected route for full credit. A proven unsigned MX selection earns
zero regardless of later TLSA answers. Null MX leaves DANE inapplicable.
Unqueried routes cannot earn DANE credit.

Keep the email grade on its own scale. Only the publication weights are shared.
Source labels cannot establish local DNSSEC validation. An authenticated
TLSA publication alone cannot establish an SMTP certificate match. A TLS
handshake has its own endpoint and cannot supply missing DNS policy evidence.

## 5. Future protocols

These are design constraints for [milestone 130](https://github.com/BreachSAFE/qureddy/milestone/130).
The DNS importer accepts `TXT`, `CAA`, `MX`, `TLSA` and `RRSIG`. Add another typed field
only when it expresses a fact that the existing evidence cannot preserve.

| Work | Evidence boundary | Standard |
| --- | --- | --- |
| [DNSSEC](https://github.com/BreachSAFE/qureddy/issues/1669) | Identify the validator and basis for trust independently of the response and channel. | [RFC 4033 §3](https://www.rfc-editor.org/rfc/rfc4033.html#section-3), [4034 §2](https://www.rfc-editor.org/rfc/rfc4034.html#section-2), [4035 §5](https://www.rfc-editor.org/rfc/rfc4035.html#section-5) |
| [SMTP DANE](https://github.com/BreachSAFE/qureddy/issues/1667) | Bind the MX route, DNSSEC status, TLSA association and actual peer to one delivery. | [RFC 6698 §2](https://www.rfc-editor.org/rfc/rfc6698.html#section-2), [7671 §2](https://www.rfc-editor.org/rfc/rfc7671.html#section-2), [7672 §2](https://www.rfc-editor.org/rfc/rfc7672.html#section-2) |
| [DoH](https://github.com/BreachSAFE/qureddy/issues/1671) | Preserve HTTP status and DNS response separately. HTTP success can carry a DNS error. | [RFC 8484 §4.2.1](https://www.rfc-editor.org/rfc/rfc8484.html#section-4.2.1) |
| [DoT](https://github.com/BreachSAFE/qureddy/issues/1672) | Record TLS negotiation and resolver authentication separately. | [RFC 7858 §3.2](https://www.rfc-editor.org/rfc/rfc7858.html#section-3.2), [8310 §6.6](https://www.rfc-editor.org/rfc/rfc8310.html#section-6.6) |
| [DoQ](https://github.com/BreachSAFE/qureddy/issues/1673) | Attribute negotiated `doq` and peer authentication to the QUIC connection. | [RFC 9250 §§4.1 and 5.1](https://www.rfc-editor.org/rfc/rfc9250.html#section-4.1) |
| [CAA](https://github.com/BreachSAFE/qureddy/issues/1674) | Keep the relevant owner and issuance policy distinct from possession of a certificate. | [RFC 8659 §3](https://www.rfc-editor.org/rfc/rfc8659.html#section-3) |

For [TLS integration](https://github.com/BreachSAFE/qureddy/issues/1684), keep
the endpoint and DNS domain as separate assets. An attached assessment must
preserve the primary TLS score and identify its own supporting evidence.

ARC chain assessment belongs with message authentication ([RFC 8617 §5.2](https://www.rfc-editor.org/rfc/rfc8617.html#section-5.2)).
An email policy score and a measured transport score answer different questions.
Track that distinction in the [email assessment issue](https://github.com/BreachSAFE/qureddy/issues/1670).

## 6. Focused checks

### Live mail DNS trust

The [trust check](../../scripts/check-live-dnssec-trust.sh) reads the running
`qureddy-mail-test-dns` container on Docker's default bridge. It expects the
`qureddy.test` mapping on loopback port 15553, an existing matching MailHog
message on port 8025 and no published SMTP TLSA record. It uses jq, OpenSSL,
Unbound and the locally cached CoreDNS 1.15.0 image pinned in the script.
The check never pulls an image or sends mail.

```sh
uv run --locked bash scripts/check-live-dnssec-trust.sh
uv run --locked bash scripts/check-live-dnssec-trust.sh --signature-errors
```

The script compares the apex TXT digest from the running service with
the same answer signed by a temporary [CoreDNS signer](https://coredns.io/plugins/dnssec/).
It tests the direct key pin independently of an
[Unbound validator](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html)
that anchors the lab's `test.` zone and serves DNS over TLS. The script removes
both processes, the private configuration and the disposable keys on exit.

| Check | Expected evidence |
| --- | --- |
| Original service | Plain DNS alone leaves trust indeterminate. |
| Direct pin | The matching key verifies the TXT answer. The unrelated key yields a critical bogus finding. |
| Trusted validator | Signed negative responses establish missing SMTP TLSA publication. Local chain validation stays `not_run`. |
| Wrong certificate name | Lookup errors carry no DNSSEC alert. |
| Signature errors | One current TXT signature verifies. Expired, future and missing signatures yield EDE 7, 8 and 10 with separate evidence links. |
| Wrong DNSSEC anchor | EDE 6 produces one linked alert per question. OCSF keeps the message score off those alerts. |

Two additional live checks use the same private resolver, with the public
DNS root refused. The [hosted mail check](../../scripts/check-live-dns-validator.sh)
publishes two digests of a live MailHog STARTTLS proxy certificate behind
a CNAME. It checks the MX owner, TTL, DANE points and both CBOM algorithms.
A second alias ends at a name without TLSA data. The [unsigned delegation check](../../scripts/check-live-unsigned-delegation.sh)
changes only the resolver trust anchor and requires an unchanged TXT digest.

```sh
uv run --locked bash scripts/check-live-dns-validator.sh
uv run --locked bash scripts/check-live-unsigned-delegation.sh
uv run --locked pytest -q -o addopts= tests/live/test_dns_optout.py
```

CoreDNS can express a negative answer as NODATA during online signing.
The check accepts either NODATA or NXDOMAIN with authenticated denial.
QuReddy requires one enclosing SOA RRset of the question's class in the
parsed denial. An SOA at the owner contradicts NXDOMAIN for that name.
See [RFC 2308 §3](https://www.rfc-editor.org/rfc/rfc2308.html#section-3).

The [positive check](../../scripts/check-live-mail-trust.sh) uses a temporary
NGINX STARTTLS proxy in front of MailHog. OpenSSL verifies the proxy and
extracts its certificate. The script publishes the certificate and public
key digests in a temporary signed zone and compares both with the reports.
The scanner assesses publication. The lab uses its own trust anchor and
does not exercise a public chain or establish delivery to an MX.

### Saved examples

Compare the two report scopes from the repository root.

```sh
uv run --locked qureddy scan dns tests/fixtures/dns/snapshot.json -vvv
uv run --locked qureddy scan email tests/fixtures/email/profiles/qureddy.test.json --offline --format rich4 -vvv
```

The DNS inventory has three observations and no numeric grade. The separate
saved email profile earns 750 (A) for published policy. Both show local
DNSSEC validation as `not_run`.

With a configured loopback zone, run `uv run --locked pytest -q tests/live/test_dns_policy.py`.
It checks a single live bundle from the CLI through redacted evidence, factor
attribution and export validation. Without the local route it checks rejection
of the reserved name instead. Run the relevant tests independently.

```sh
uv run --locked pytest -q --reruns=0 tests/test_dns_evidence.py
uv run --locked pytest -q --reruns=0 tests/test_dns_report_target.py -k conflicting_identities
uv run --locked pytest -q --reruns=0 tests/test_dnssec_coverage.py
```

The first checks redaction, order, response states and coverage. The second
checks rejection of conflicting domain and connection identities on replay.
The third separates reported status from local validation coverage.
The [report example](../../tests/test_dns_report_target.py) also exercises
JSON round-trip, canonical asset links and a single Rich DNS table.
