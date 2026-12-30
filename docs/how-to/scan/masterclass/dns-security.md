<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# DNS security masterclass — Can you trust the mail route?

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../../README.md) › [Documentation](../../../README.md) › [How-to guides](../../README.md)

**The same domain scored 850 A+ in two lab runs. Only one of the two
gateway keys matched DNS.** In the second run, a sender enforcing DANE
would have to skip the domain’s only gateway, delaying mail.

To understand how that happens, follow a message for `alice@example.org`.

1. **Select a destination.** The sending mail server reads the domain’s
   mail exchanger (**MX**) records. DNSSEC lets it authenticate that choice.
2. **Identify the expected key.** For each gateway, a sender using SMTP
   DANE looks for authenticated **TLSA** records that describe which
   certificates or keys it can trust.
3. **Check the connection.** The gateway presents a certificate during
   STARTTLS. The sender compares it with the published associations.

Follow the first two steps in the Cloudflare and BadSSL reports. Then
[compare two live lab handshakes](#when-an-a-mail-route-fails-authentication)
to see where delivery can fail.

## Contents

1. [Compare two DNS reports](#1-compare-two-dns-reports)
2. [Follow the signature from the DNS root to the mail server](#2-follow-the-signature-from-the-dns-root-to-the-mail-server)
3. [Read the record that identifies the mail server](#3-read-the-record-that-identifies-the-mail-server)
4. [Find the gap in the BadSSL mail route](#4-find-the-gap-in-the-badssl-mail-route)
5. [Explain the QuScore to a security review board](#5-explain-the-quscore-to-a-security-review-board)
6. [Trace a finding through KRYPTONITE](#6-trace-a-finding-through-kryptonite)
7. [Close the gap and prove the fix](#7-close-the-gap-and-prove-the-fix)

## 1. Compare two DNS reports

Both domains returned mail routes. Both scans assessed **7 of 7 controls**.
Cloudflare earned **850 A+**. BadSSL earned **300 F**.

[![KRYPTONITE compares the saved DNS assessments. Cloudflare scored 850 A+ with all four routes covered by DANE. BadSSL scored 300 F with two findings.](../../../images/dns/kryptonite-comparison.png)](../../../images/dns/kryptonite-comparison.png)

Start with the MX answer.

| Domain | MX response | DNSSEC verdict | Mail routes |
| --- | --- | --- | ---: |
| `cloudflare.com` | `answer` | `secure` | 4 |
| `badssl.com` | `answer` | `insecure` | 5 |

These captures used the local CLI with **Unbound** in recursive mode.
With Unbound installed and outbound UDP and TCP port 53 available, run
these checks in the same shell. Live values can change as operators update DNS.

```sh
export QUREDDY_DNS_MODE=recursive
qureddy scan dns cloudflare.com --format rich
qureddy scan dns badssl.com --format rich
```

You can also collect publication records with Docker.

```sh
docker run --rm docker.io/breachsafe/qureddy:latest scan dns cloudflare.com --format rich
docker run --rm docker.io/breachsafe/qureddy:latest scan dns badssl.com --format rich
```

Check **Coverage** before comparing scores. In our Docker run, both scans
reported **5/7** and left DNSSEC and DANE unresolved. If you get that result,
[configure a validating resolver](../../../reference/email-profiles.md#use-a-trusted-dns-validator)
and repeat the scan.

In **DNS observations**, read **Response** and **Reported DNSSEC** together.
`answer` tells you the resolver returned a destination. `secure` tells you
the resolver authenticated it. A mail server can receive a usable destination
while lacking proof that the domain authorized it.

## 2. Follow the signature from the DNS root to the mail server

Take one of Cloudflare’s four destinations,
`mxa.global.inbound.cf-emailsecurity.net`. Two DNS branches have to validate
before a sender can use DANE to authenticate the route for Cloudflare.

[![Cloudflare scored 850 A+ with signed TLSA records on all four mail routes and seven controls assessed.](../../../images/dns/cloudflare-report.png)](../../../images/dns/cloudflare-report.png)

```text
Trusted DNS root
  │
  ├── .com
  │    └── cloudflare.com
  │         ├── Parent DS matches DNSKEY 2371
  │         ├── Key 2371 signs the DNSKEY set
  │         └── Key 34505 signs the MX records
  │              └── mxa.global.inbound.cf-emailsecurity.net
  │
  └── .net
       └── cf-emailsecurity.net
            └── Signs the TLSA records for that mail server
```

The `.com` branch answers **“Where should mail for Cloudflare go?”**
The `.net` branch answers **“Which certificate or public key should the
server present?”**

At the boundary between `.com` and `cloudflare.com`, the parent publishes
a delegation signer record (**DS**). Its digest binds the child’s name to
a public key (**DNSKEY**). The key tag `2371` helps locate the candidate.
The resolver checks the digest, then uses the authenticated keys to verify
record signatures (**RRSIG**).

[![KRYPTONITE matches the DS for key tag 2371 to Cloudflare’s DNSKEY through matchesKeyDigest.](../../../images/dns/cloudflare-delegation.png)](../../../images/dns/cloudflare-delegation.png)

The two short hashes in this row identify different inputs. The DS digest
includes the canonical owner name and DNSKEY data. The DNSKEY label shows
the key fingerprint. Follow `matchesKeyDigest` to see the verified link.

When an organization outsources email, its DNS administrator controls the
choice of gateway. The gateway operator usually controls the records that
authenticate its servers. Fixing one side can leave the other exposed.

See the [DNSSEC trust chain](../../../explanation/dnssec.md),
[Cloudflare’s delegation walkthrough](https://developers.cloudflare.com/dns/dnssec/troubleshooting/)
and [RFC 4035 §5](https://www.rfc-editor.org/rfc/rfc4035.html#section-5).

## 3. Read the record that identifies the mail server

Suppose a sender chooses `mxa.global.inbound.cf-emailsecurity.net` from
Cloudflare’s MX records. How does it know which key to trust when that
server answers?

For SMTP on port 25, the sender looks up
`_25._tcp.mxa.global.inbound.cf-emailsecurity.net`. Here is one of the
**12 TLSA associations** QuReddy recorded for that host.

```text
3 1 1 10ba5e544c24746e0f7182959cda4463f136ee842adbc2f7293296ea5ae371e0
```

| Field | Value | What the sender checks |
| --- | --- | --- |
| Certificate usage | `3` | Check the server’s leaf certificate directly under DANE-EE. |
| Selector | `1` | Extract the public key and its algorithm information as a DER-encoded SubjectPublicKeyInfo. |
| Matching type | `1` | Compute the SHA-256 digest of that encoding. |
| Association data | `10ba…71e0` | Compare the digest with the authenticated value in DNS. |

A participating sender can accept a match against **any usable association**
of this kind. An operator can publish a replacement key alongside the current
key before rotating certificates.

Across Cloudflare’s four destinations, QuReddy found **38 associations and
12 distinct digests**. Several hosts published the same values. To learn
which key a server actually presented, inspect the certificate from an SMTP
connection.

See the [TLSA field definitions](https://www.rfc-editor.org/rfc/rfc6698.html#section-2.1),
[SMTP DANE-EE rules](https://www.rfc-editor.org/rfc/rfc7672.html#section-3.1.1)
and [QuReddy’s DANE coverage guide](../../../explanation/smtp-dane.md).

### When an A+ mail route fails authentication

We ran the same single-gateway lab twice. Each run used a fresh certificate
and one signed `3 1 1` association. We collected the gateway’s certificate
over SMTP STARTTLS and compared the full SHA-256 digests. The table shows
the first 12 hexadecimal characters of each digest.

| Lab run | Published TLSA | Live public key | DNS QuScore | DANE decision |
| --- | --- | --- | --- | --- |
| Matching key | `4ac532de57d4` | `4ac532de57d4` | **850 A+** | Key matches |
| Simulated stale record | `d5480a702fe3` | `8f75ad1d341b` | **850 A+** | Skip this gateway |

**Why the scores match.** Both DNS scans authenticated the MX answer and
found a usable, signed TLSA association. That earns all 125 DANE publication
units. The second handshake exposed a mismatch. [RFC 7672 §3.2](https://www.rfc-editor.org/rfc/rfc7672.html#section-3.2)
requires a sender enforcing DANE to withhold delivery through that gateway.
We measured the certificates and DNS answers. The delivery decision follows
from the standard.

**When rotating a key with the same TLSA parameters**, publish the new
association alongside the current one at least two DNS time-to-live (TTL)
intervals before deployment. Check every gateway against the published
set before retiring the old association. See [RFC 7671 §8.1](https://www.rfc-editor.org/rfc/rfc7671.html#section-8.1).

## 4. Find the gap in the BadSSL mail route

BadSSL’s MX answer listed five Google destinations. The first question for
a sender is whether it can authenticate **BadSSL’s choice of Google**.

[![BadSSL DNS report. Mail routing lacks DNSSEC protection. The score is 300 F with all seven controls assessed.](../../../images/dns/badssl-report.png)](../../../images/dns/badssl-report.png)

```text
badssl.com
  │
  ├── MX answer received                   DNSSEC insecure
  │    ├── gmr-smtp-in.l.google.com
  │    └── alt1 through alt4.gmr-smtp-in.l.google.com
  │
  └── TLSA lookups for all five hosts      NXDOMAIN, insecure
```

The gap starts at the **MX answer**. If a sender accepts a substituted
destination, it could establish an encrypted connection to the wrong server.
A certificate valid for that substitute would still leave the original
question unanswered. Did BadSSL authorize this server to receive its mail?

[![KRYPTONITE Evidence for MX badssl.com shows publication routes, response answer and DNSSEC insecure.](../../../images/dns/badssl-mx.png)](../../../images/dns/badssl-mx.png)

QuReddy recorded **verified NSEC3 Opt-Out**. The resolver authenticated a
signed range in the parent zone that allows insecure delegations to be
omitted. That range leaves the individual delegation unproven. The scan
shows where authentication stopped. It provides no evidence that anyone
changed a message’s destination.
[RFC 5155 §§6–7](https://www.rfc-editor.org/rfc/rfc5155.html#section-6)
explains the distinction.

### What would the sending server do?

| Evidence available to the sender | Delivery decision |
| --- | --- |
| Secure MX, usable secure TLSA, matching server key | A DANE sender can deliver over authenticated TLS. |
| Secure MX, usable secure TLSA, no matching server key | The DANE sender must reject that connection. It can try another eligible server or queue the message. |
| Insecure MX, valid cached MTA-STS policy in `enforce` mode | An MTA-STS sender checks the MX name against policy and requires a trusted certificate for that name. |
| Insecure MX, no enforced transport policy | The sender may use opportunistic TLS. Its own policy determines whether it can deliver without encryption. |
| Temporary DNS failure during DANE discovery | A DANE sender defers the affected route. A failed lookup cannot establish that no policy exists. |

**MTA-STS has two parts.** A TXT record at `_mta-sts` signals a policy.
The sender retrieves the policy over HTTPS and reads its mode, authorized MX
names and lifetime. QuReddy awards DNS credit for the indicator. Check the
HTTPS policy and delivery logs to verify enforcement.

See [SMTP DANE delivery rules](https://www.rfc-editor.org/rfc/rfc7672.html#section-2.2)
and [MTA-STS validation](https://www.rfc-editor.org/rfc/rfc8461.html#section-4).

## 5. Explain the QuScore to a security review board

**Why did BadSSL receive an F when its most serious finding was Low?**

QuScore measures how much of the DNS policy the domain satisfied. Severity
applies to an individual finding. BadSSL earned zero of the 600 available
policy units. QuReddy raised two findings, one Low and one Informational.

| Control | What earned full credit in the Cloudflare scan | Cloudflare | BadSSL |
| --- | --- | ---: | ---: |
| SPF | Senders reaching the final `-all` mechanism receive a hard fail | 100 | 0 |
| DMARC | The domain requests rejection of messages that fail DMARC | 150 | 0 |
| MTA-STS | A policy indicator is published | 25 | 0 |
| TLS-RPT | A destination for TLS reports is published | 50 | 0 |
| CAA | The domain directly restricts certificate issuance | 50 | 0 |
| DNSSEC | The resolver authenticated the policy responses | 100 | 0 |
| DANE | Every selected route has usable, authenticated TLSA records | 125 | 0 |
| **Policy units** | | **600** | **0** |
| **DNS QuScore** | **7 of 7 controls assessed** | **850 A+** | **300 F** |

QuReddy maps 600 units onto a scale from 300 to 850. It rounds to the
nearest whole point, with halves rounded up.

```text
QuScore = 300 + round_half_up(550 × earned units / 600)
```

### How can an A-rated domain authorize every sender?

We kept the other six controls at full credit and changed the SPF record
in the signed lab. The lab domain receives mail and sends none.

| Published SPF policy | Which senders pass? | SPF units | DNS QuScore |
| --- | --- | ---: | --- |
| `v=spf1 -all` | None | 100 | **850 A+** |
| `v=spf1 +all` | Every sender | 0 | **758 A** |
| `v=spf1 ip4:0.0.0.0/0 ip6:::/0 -all` | Every IPv4 and IPv6 sender | 0 | **758 A** |

[![Signed lab report with a catch-all SPF pass, 758 A, 275 of 375 direct publication units and seven controls assessed.](../../../images/dns/spf-catch-all.png)](../../../images/dns/spf-catch-all.png)

SPF stops at the first match. In the last row every address matches a
`/0` rule before it reaches `-all`. An unauthorized sender could pass SPF
using the domain as its envelope sender. The six other controls still earn
500 units, enough for an A.

**Review the Medium finding `dns.spf.broad_pass` even when the grade is
high.** Inventory the services that send mail for the domain, replace the
catch-all with their authorized sources and check receiver results for each
service. [Replay the finding offline](../../read-dns-report.md#reproduce-a-catch-all-spf-finding).

### Why two domains can both show 644

Imagine two domains that earned all **375 publication units**. The remaining
225 depend on DNSSEC and DANE.

| Result | What happened | Next action |
| --- | --- | --- |
| **644 provisional** | The resolver could not establish either trust decision. Five controls were assessed. | Check the resolver and repeat the scan. The final score could reach 850. |
| **644 C** | The resolver established an insecure mail route. All seven controls were assessed. | Review the delegation with the DNS operator and registrar. |

The number tells you how much credit the evidence supports. **Coverage tells
you where to start work.** If no control can be measured, QuReddy leaves
the score empty. [Replay a partial report](../../read-dns-report.md) to
inspect the score and the open controls.

### What does an A+ mean for quantum security?

Cloudflare earned every DNS policy unit. The signature on its MX records
used **ECDSA P-256 with SHA-256**. A team planning post-quantum migration
should keep that signing dependency in its inventory.

DNSSEC authenticates the published route. The SMTP handshake determines how
the connection protects message contents. To assess the long-term
confidentiality of a delivery, examine the key exchange negotiated on each
[recorded hop](email-security.md#check-a-live-smtp-connection).

## 6. Trace a finding through KRYPTONITE

Save the terminal report, JSON evidence, CycloneDX CBOM, Nuclei findings
and PDF from the same scan. Check the [PDF prerequisites](../../../reference/cli/documents.md#html-and-pdf-prerequisites)
or omit `--format pdf` for the graph exercise. Use a fresh folder for each domain.

```sh
qureddy scan dns cloudflare.com \
  --format rich --format json --format cbom --format nuclei --format pdf \
  -o cloudflare-dns

qureddy scan dns badssl.com \
  --format rich --format json --format cbom --format nuclei --format pdf \
  -o badssl-dns
```

Count the TLSA associations in the Cloudflare export with `jq`. Count each
digest once to see how many distinct values the gateways published.

```sh
jq '[.evidence[].dns.tlsa[]?.association_digest]
    | {associations: length, distinct_digests: (unique | length)}' cloudflare-dns/scan.json
```

```json
{
  "associations": 38,
  "distinct_digests": 12
}
```

### Follow a route in the saved graph

With access to BreachSAFE CRYPT, [save each CBOM](../../sample-output.md#4-save-a-cbom-in-crypt)
from `scan.cdx.json`. In **Reporting**, open the Cloudflare assessment,
select **Explore in KRYPTONITE** and compare it with BadSSL. The guide’s
opening screenshot shows this comparison. You can also
[verify the findings from JSON](#verify-both-findings-from-the-command-line)
with the CLI files alone.

Choose Cloudflare in **Evidence** and filter for `selectedRoute`.
The four rows connect the MX answer to the TLSA lookups.

[![The selectedRoute filter shows all four TLSA owners linked to Cloudflare's MX record in KRYPTONITE.](../../../images/dns/cloudflare-routes.png)](../../../images/dns/cloudflare-routes.png)

Follow one route in **Explore** with **All relationships** selected.
The arrow labels below are the relationship names in the saved graph.

```text
DANE · 125 units
  └── mxSelection ──► MX cloudflare.com
       └── selectedRoute ──► TLSA _25._tcp.mxa.global.inbound.cf-emailsecurity.net
            └── associationDigest ──► SHA-256 10ba…71e0
```

Switch to BadSSL and filter **Evidence** for `basedOn`. Find the DANE row.

[![KRYPTONITE links seven BadSSL policy decisions to source records. DANE points to the MX answer, CAA to the CAA lookup.](../../../images/dns/badssl-controls.png)](../../../images/dns/badssl-controls.png)

```text
DANE · 0 units
  └── basedOn ──► MX badssl.com
                    ├── response ─────► answer
                    ├── dnssec ───────► insecure
                    └── selectedRoute ► 5 TLSA lookups
```

**Why does DANE point to MX?** Before a sender can trust a key published by
the mail provider for this domain, it needs an authenticated reason to use
that provider. QuReddy linked the control to the MX answer that the resolver
could not authenticate.

| Evidence in the saved assessments | Cloudflare | BadSSL |
| --- | ---: | ---: |
| DNS observations | 14 | 15 |
| Selected mail routes | 4 | 5 |
| Links from TLSA records to digests | 38 | 0 |
| Finding annotations | 0 | 2 |
| RDF triples in KRYPTONITE | 659 | 231 |

### Verify both findings from the command line

Use `jq` to match each finding’s evidence IDs to the DNS answers from that scan.

```sh
jq -r '
  . as $scan
  | .findings[] as $f
  | $scan.evidence[]
  | select(.id as $id | $f.evidence_ids | index($id))
  | [$f.finding_type, $f.severity, .dns.name,
     .dns.rrtype, .dns.status, .dns.dnssec]
  | @tsv
' badssl-dns/scan.json
```

```text
dns.caa.nodata          info  badssl.com  CAA  nodata  insecure
dns.policy.insecure_mx  low   badssl.com  MX   answer  insecure
```

The two rows call for different owners.

- **DNS operations** should investigate the MX delegation and signing chain.
- **Certificate management** should check the effective CAA policy before
  changing issuance restrictions. `nodata` means the domain returned no
  direct CAA record. A parent policy can still apply under
  [RFC 8659 §3](https://www.rfc-editor.org/rfc/rfc8659.html#section-3).

## 7. Close the gap and prove the fix

Start with the domain you control. Ask the mail team for the full list of
gateways, including backup destinations and any provider that filters mail
before it reaches the mailbox.

| Step | Owner | Change | Evidence to collect |
| --- | --- | --- | --- |
| 1 | DNS operator | Confirm every authoritative server publishes consistent DNSKEY records and valid signatures over the MX records. | The same signed MX set from every authoritative server. |
| 2 | Registrar and DNS operator | Match the provider’s DS record to the active signing key before publishing it at the parent. | A validating resolver returns `secure` for MX. |
| 3 | Mail provider | Check TLSA records and the certificate rotation plan for every advertised destination. | A usable, authenticated TLSA association matches the key each gateway presents. |
| 4 | Mail team | Publish a TLS reporting address. Test MTA-STS against every valid gateway before moving to `enforce`. | The HTTPS policy lists the intended routes. Delivery tests confirm certificate and hostname checks. |
| 5 | Messaging team | Inventory legitimate senders. Verify SPF or DKIM alignment with the visible From domain before tightening DMARC. | Authorized applications, relays and third-party senders continue to pass DMARC. |
| 6 | Certificate team | Check effective CAA policy against every issuer used for issuance and renewal. | Each authorized service can renew successfully. |

**Sequence matters.** Publishing a DS before the child zone can validate can
make the domain unreachable to validating resolvers. Publishing a TLSA set that
matches none of the active keys can delay mail from DANE senders.

For rollout details, see [Cloudflare’s DNSSEC guidance](https://developers.cloudflare.com/dns/dnssec/troubleshooting/),
[DANE key rotation](https://www.rfc-editor.org/rfc/rfc7671.html#section-8.1),
[SMTP TLS reporting](https://www.rfc-editor.org/rfc/rfc8460.html)
and [DMARC alignment](https://www.rfc-editor.org/rfc/rfc9989.html).

### Retest the backup route

Suppose a domain has four mail gateways. Three have authenticated TLSA
records. The fourth is a backup that receives mail only during outages.

**Would you close the finding?**

Keep it open. During an outage, the fourth destination may carry the most
sensitive messages of the day. Verify its DNSSEC chain, confirm the TLSA
association matches its active key and check a delivery through that route.
If the gateway is retired, remove it from the MX set and confirm the change
after cached answers expire.

Save the new CBOM and compare both revisions in KRYPTONITE. Follow each
`selectedRoute` from the MX record. For every destination, retain the
authenticated TLSA result and the corresponding SMTP evidence.

The final review should answer three questions.

1. **Who can receive our mail?** Show the authenticated MX set.
2. **How does the sender recognize each gateway?** Show the TLSA match or
   the enforced MTA-STS checks.
3. **How was this message protected in transit?** Show the negotiated TLS
   session for each hop you can document. The [email security masterclass](email-security.md)
   walks through a delivery.
