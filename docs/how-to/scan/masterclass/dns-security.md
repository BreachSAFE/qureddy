<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# DNS security masterclass — How to verify a domain’s mail route

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../../README.md) › [Documentation](../../../README.md) › [How-to guides](../../README.md)

A bank moves its mail gateway on Friday. On Monday, some partners still
deliver to the old gateway. Others queue their messages. The new gateway
has a valid certificate, and the bank’s own test message arrived.

Three pieces of evidence can explain the split. **Which destination did
each sender learn from DNS? Who authenticated that answer? Which key did
the gateway present when the sender connected?**

Work through the change using the illustrative domain `example.org`.
Sections 1–5 cover the protocols and require no software. Sections 6–11
use QuReddy reports for Cloudflare, BadSSL and a signed test domain to
show how to investigate the bank’s symptoms. You can also
[browse the diagrams](../../../diagrams/guides.md#masterclasses).

## Contents

1. [Follow a DNS lookup](#1-follow-a-dns-lookup)
2. [Protect the domain, the query and the answer](#2-protect-the-domain-the-query-and-the-answer)
   - [Keys, signatures and certificates](#keys-signatures-and-certificates)
   - [Locate the trust boundaries](#locate-the-trust-boundaries)
3. [Validate a DNSSEC chain](#3-validate-a-dnssec-chain)
   - [DNSSEC on the wire](#dnssec-on-the-wire)
   - [Interpret the resolver’s verdict](#interpret-the-resolvers-verdict)
   - [Prove that a record is absent](#prove-that-a-record-is-absent)
4. [Authenticate the receiving gateway](#4-authenticate-the-receiving-gateway)
   - [Follow a TLS handshake](#follow-a-tls-handshake)
   - [DANE binds the gateway to a certificate or key](#dane-binds-the-gateway-to-a-certificate-or-key)
   - [MTA-STS names the gateways a sender may use](#mta-sts-names-the-gateways-a-sender-may-use)
5. [Verify who can send as the domain](#5-verify-who-can-send-as-the-domain)
   - [Work through a third-party sender](#work-through-a-third-party-sender)
6. [Compare two DNS reports](#6-compare-two-dns-reports)
   - [Read a report in Docker](#read-a-report-in-docker)
   - [Repeat with a validating resolver](#repeat-with-a-validating-resolver)
   - [How the resolver feeds the report](#how-the-resolver-feeds-the-report)
7. [Trace Cloudflare’s mail route](#7-trace-cloudflares-mail-route)
   - [Decode the DNS messages](#decode-the-dns-messages)
   - [Match each signature to a key](#match-each-signature-to-a-key)
   - [Read the TLSA record](#read-the-tlsa-record)
   - [When an A+ mail route fails authentication](#when-an-a-mail-route-fails-authentication)
8. [Find the gap in the BadSSL mail route](#8-find-the-gap-in-the-badssl-mail-route)
9. [Explain the QuScore to a security review board](#9-explain-the-quscore-to-a-security-review-board)
10. [Trace a finding through KRYPTONITE](#10-trace-a-finding-through-kryptonite)
11. [Close the gap and prove the fix](#11-close-the-gap-and-prove-the-fix)

## 1. Follow a DNS lookup

The **Domain Name System (DNS)** distributes responsibility for names.
A browser asks for the address of `www.example.org`. A mail server sending
to `alice@example.org` first asks for the **mail exchangers (MX)** of
`example.org`. Changing the website’s address can leave mail routing
exactly as it was.

[![On a cache miss, the recursive resolver follows referrals from the root to .org and then asks the domain’s authoritative server for its MX records.](../../../diagrams/masterclasses/dns-lookup.svg)](../../../diagrams/masterclasses/dns-lookup.svg)

The sender hands the question to a **recursive resolver**. The resolver
looks for a cached answer. On a cold start it follows a series of referrals.

1. A **root server** directs it to the name servers for `.org`.
2. A **.org server** returns the name servers responsible for `example.org`.
   This handoff is a **delegation**. The parent publishes the child’s
   name server records (`NS`).
3. An **authoritative server** for `example.org` answers from its **zone**,
   the portion of DNS it manages. The resolver returns the answer to the sender.

### Read the records

Suppose the bank publishes these records. The addresses are reserved for
documentation. The final dot marks a complete DNS name.

```text
Name                     TTL   Class  Type   Data
example.org.             300   IN     MX     10 mx1.example.org.
example.org.             300   IN     MX     20 mx2.example.org.
mx1.example.org.          60   IN     A      192.0.2.10
mx1.example.org.          60   IN     AAAA   2001:db8::10
```

- **IN** is the Internet class. The two MX records share a name, class and
  type. Together they form a **record set (RRset)**.
- **10 and 20** are preferences. The sender tries the lower value first.
  If the preferred gateway is unreachable, the backup can receive mail.
- **A** supplies an IPv4 address. **AAAA** supplies an IPv6 address.
  The sender resolves the chosen host before opening a connection.
- **TTL** is the time to live in seconds. The resolver caches the MX
  and address sets independently.

Two other record types help when answers disagree. A **CNAME** points an
alias such as `www.example.org` at another name. Follow the alias to find
the address record that supplies the final destination. The **Start of
Authority (SOA)** record carries the zone’s serial number. Compare it across
authoritative servers to see whether they are serving different revisions.

### Predict the result of a change

At 09:00 a resolver caches the MX set above. At 09:01 the bank replaces
`mx1` with `mx3`. At 09:02 that resolver can still return `mx1` for another
three minutes while a resolver with an empty cache learns `mx3`. Refreshing
the address of `mx1` leaves the cached MX choice intact.

**By Monday, that five-minute cache entry should have expired.** Compare
the answers on each authoritative server. Check for a different internal
DNS view or a resolver serving stale data during an outage.

See [DNS terminology](https://www.rfc-editor.org/rfc/rfc9499.html),
[SMTP route selection](https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1)
and [serving stale DNS data](https://www.rfc-editor.org/rfc/rfc8767.html).

## 2. Protect the domain, the query and the answer

Suppose an unexpected MX record appears. The right response depends on
where it entered the lookup.

### Keys, signatures and certificates

The bank uses cryptography twice. Its DNS provider signs a list of mail
servers. Later, a server proves its identity to the sender. The two systems
usually use different keys.

| Building block | What it does | Example in the bank’s deployment |
| --- | --- | --- |
| **Digest** | A hash function produces a fixed-length value from a particular input. | The bank compares a SHA-256 digest of a gateway’s public key information with an approved value. The source of that value matters. |
| **Key pair** | A signer keeps the private key secret and distributes the corresponding public key. | The DNS operator publishes the public key in DNS. The gateway presents its own public key in a certificate. |
| **Digital signature** | A verifier checks a signature against the signed data and a trusted public key. | A change to one MX preference invalidates the signature over that set. |
| **X.509 certificate** | An issuer signs a statement binding a public key to a subject. Server certificates can carry DNS names in the Subject Alternative Name field. | A client using public certificate authorities checks the chain, validity and expected server name. The server proves control of its private key during the handshake. |

**Transport Layer Security (TLS)** creates a protected connection. In the
certificate-based handshake below, the peers establish temporary shared
keys, authenticate the server and protect application data against reading
and modification in transit. Each connection has its own keys.

**DNS Security Extensions (DNSSEC)** authenticate signed DNS record sets.
A cached record can retain its signature after the original network
connection has closed. Anyone who can read a signed DNS response can
still read the records inside it.

### Locate the trust boundaries

The **registrar** accepts changes on behalf of the domain owner. The
**registry** maintains the parent zone’s delegation. The **DNS operator**
publishes the child zone. The resolver checks both sides of that handoff.

[![The registry and DNS operator publish different records. A validating resolver checks them. The DNS client and receiving mail gateway use separate protected connections.](../../../diagrams/masterclasses/dns-security-boundaries.svg)](../../../diagrams/masterclasses/dns-security-boundaries.svg)

Read the diagram from the top down. A change at the registry can redirect
the lookup. A change at the DNS provider can replace an answer and sign
the replacement. Even a valid signature needs an operational check against
the approved change.

| Where the change occurs | What can go wrong | Evidence and control |
| --- | --- | --- |
| Registrar or registry | Someone redirects the delegation to different name servers. | Restrict access to delegation changes. Alert on changes to NS and DNSSEC delegation records at the parent. |
| DNS provider | An authorized publishing system signs an incorrect MX record. | Compare the zone change log with the approved gateway list. Require review for sensitive edits. |
| Resolver or network | A forged reply reaches a cache. | Validate DNS signatures. Check the resolver’s trust anchor and the exact name and record type it validated. |
| Client to resolver | An observer reads queries or impersonates the resolver. | Authenticate the resolver and encrypt this connection. |
| Authoritative service | An outage makes uncached names unreachable. | Test each authoritative server from independent networks and monitor expiry and response failures. |

**DNS over TLS (DoT)** and **DNS over HTTPS (DoH)** can protect the link
between a client and its resolver. The resolver still sees the question.
The connection to the mail gateway is a separate exchange.

**Check your understanding.** A client reaches the right resolver over
authenticated DoT. The resolver returns an unsigned answer. Which identity
did TLS authenticate? The resolver’s. Establishing who published the answer
requires evidence about the zone.

**Certificate Authority Authorization (CAA)** controls another decision.
For example, `example.org. 300 IN CAA 0 issue "ca.example"` names an issuer
for ordinary certificates. A certification authority checks the applicable
CAA policy before issuance. An existing certificate can remain valid after
a CAA change. A name with no direct CAA record can inherit restrictions
from an ancestor.

See [NIST’s Secure DNS Deployment Guide](https://csrc.nist.gov/pubs/sp/800/81/r3/final),
[server identity checks](https://www.rfc-editor.org/rfc/rfc9525.html#section-6),
[authenticated DNS transport](https://www.rfc-editor.org/rfc/rfc8310.html),
[DoH privacy](https://www.rfc-editor.org/rfc/rfc8484.html#section-8)
and [CAA processing](https://www.rfc-editor.org/rfc/rfc8659.html#section-3).

## 3. Validate a DNSSEC chain

A signature proves little if an impostor can supply both the answer and
the key used to verify it. A validating resolver starts with a key it
already trusts, usually the **root trust anchor**. Each signed parent
zone then authenticates a key for the next child.

[![A resolver verifies the parent’s delegation signer record, the child’s key set and the signature on the mail records.](../../../diagrams/architecture/dnssec-chain.svg)](../../../diagrams/architecture/dnssec-chain.svg)

Follow the last handoff from `.org` to `example.org`.

1. **DS — delegation signer.** The parent signs a record containing a
   digest calculated from the child’s name and one of its public keys.
   The resolver verifies the parent’s signature over that DS set.
2. **DNSKEY — public key.** The child publishes its keys. The resolver
   finds a candidate by key tag and algorithm, computes its DS digest and
   compares the full value with the parent’s authenticated record.
3. **RRSIG — record set signature.** The matching key verifies the
   signature over the child’s DNSKEY set. A trusted key from that set
   verifies the signature over the MX set, including its validity period.

### DNSSEC on the wire

The application’s local DNS client, called a **stub resolver**, asks a
recursive resolver to find the answer. The recursive resolver does the
work of contacting the authoritative servers. The diagram follows a cold
cache with a root trust anchor already installed.

[![Illustrative sequence showing the stub, validating resolver, root, .org and example.org exchanging DNSKEY sets, referrals, signed DS records and the final signed MX answer.](../../../diagrams/masterclasses/dnssec-wire.svg)](../../../diagrams/masterclasses/dnssec-wire.svg)

**Read down the validator’s column.** A referral supplies name servers
to contact and, for a signed delegation, a signed DS set to check.
The validator compares each child’s key with the digest from its parent.
A resolver can reuse cached keys, combine lookups or fetch records in a
different order.

| Signal | Where to read it | Meaning |
| --- | --- | --- |
| `RD` · Recursion Desired | Query header | The client asks the resolver to follow referrals. |
| `DO` · DNSSEC OK | EDNS OPT record | The client requests DNSSEC records such as signatures in the response. |
| `CD` · Checking Disabled | Query header | `CD=0` leaves validation enabled on a validating resolver. |
| `AD` · Authentic Data | Response header | A trusted validator reports that the relevant data authenticated. In a query, AD signals that the client understands this indication. |

In each illustrated referral the signature covers the **DS set**. The parent’s
delegation NS records tell the resolver where to ask next. The resolver
checks the answer it receives there against a key authenticated through
the DS. See [RFC 4035 §§2.2–2.4](https://www.rfc-editor.org/rfc/rfc4035.html#section-2.2)
and [RFC 6840 §§5.7–5.8](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.7).

### Interpret the resolver’s verdict

| Verdict | What the resolver established | What to check |
| --- | --- | --- |
| `secure` | A chain of trust authenticates the data or the proof of absence. | Compare the answer with the intended configuration. |
| `insecure` | The trusted path permits an unsigned branch. | Locate the delegation where validation stopped. |
| `bogus` | Validation was required and failed. | Check the parent DS, active keys, signature dates and resolver clock. |
| `indeterminate` | The resolver lacks enough trust information to decide. | Identify the resolver, its trust anchors and how the client obtained the verdict. |

Rely on the AD bit only from a trusted resolver
over a protected path. A clear AD bit alone leaves several possibilities,
including a resolver that never attempted validation.

**A common outage during key rotation.** The bank removes a key while the
parent still points only to that key. A validating resolver may return
`SERVFAIL`, while a resolver that skips validation still returns the MX
answer. Check the DS against the current DNSKEY set before changing mail
servers. `SERVFAIL` alone has several possible causes.

### Prove that a record is absent

`NXDOMAIN` means the queried name does not exist. **NODATA** means the
lookup succeeded without the requested type. A timeout leaves the question
open. Resolvers can cache negative answers, so a newly published record
can take time to appear.

Signed **NSEC** records describe names, the types present and intervals
between names. **NSEC3** uses hashed names. These records let a validator
check claims of absence. An NSEC3 **Opt-Out** interval may omit unsigned
delegations, so a signed interval can leave an individual delegation
unauthenticated.

**Try the distinction.** A mail domain with no MX records can have an
implicit route through its own address records. An explicit `MX 0 .`
(**Null MX**) declares that the domain accepts no mail. A temporary lookup
failure requires a retry. These three results demand different decisions.

See [DNSSEC validation states](https://www.rfc-editor.org/rfc/rfc4033.html#section-5),
[signature validation](https://www.rfc-editor.org/rfc/rfc4035.html#section-5),
[the AD flag in replies](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.8),
[negative caching](https://www.rfc-editor.org/rfc/rfc2308.html),
[NSEC3 Opt-Out](https://www.rfc-editor.org/rfc/rfc5155.html#section-6)
and [Null MX](https://www.rfc-editor.org/rfc/rfc7505.html).

## 4. Authenticate the receiving gateway

The sender opens a TCP connection to `mx1.example.org` on port 25.
**Simple Mail Transfer Protocol (SMTP)** governs what the two servers say
to each other. The sender uses `EHLO` to introduce itself and discover
the gateway’s capabilities. The gateway advertises `STARTTLS`, which lets
the sender upgrade this connection to TLS.

### Follow a TLS handshake

Read the sequence downwards. The first SMTP greeting and the TLS hello
messages are visible on the network in this example. The server’s
certificate travels inside the encrypted part of the handshake.

[![An SMTP greeting and STARTTLS upgrade lead into a full TLS 1.3 handshake. After ServerHello the peers encrypt handshake messages. The sender verifies the gateway, finishes the handshake and sends EHLO again.](../../../diagrams/masterclasses/smtp-starttls.svg)](../../../diagrams/masterclasses/smtp-starttls.svg)

1. **Agree on keys.** In this full TLS 1.3 exchange, `ClientHello` and
   `ServerHello` carry temporary key shares. Each side derives handshake
   keys. A cipher suite such as `TLS_AES_256_GCM_SHA384` specifies the
   record protection algorithm and handshake hash. Look at the negotiated
   group to identify the key exchange.
2. **Verify the gateway.** The sender checks the certificate against its
   delivery policy. It uses the certificate’s public key to verify
   `CertificateVerify`, a signature over context that includes a hash of
   this handshake. Copying the public certificate alone cannot produce
   that proof.
3. **Confirm the handshake.** Each peer checks the other’s `Finished`
   message using a derived secret and the handshake transcript. The
   sender then issues a fresh `EHLO` inside TLS before sending mail.

**Which connection protects the message?** The negotiated TLS session
protects the delivery to this gateway. If the gateway forwards the message,
the next connection has its own policy and handshake. A DNSSEC signature
on MX supplies no evidence about either session’s key exchange.

See [SMTP STARTTLS](https://www.rfc-editor.org/rfc/rfc3207.html#section-4)
and the [TLS 1.3 handshake](https://www.rfc-editor.org/rfc/rfc9846.html#section-2).

### DANE binds the gateway to a certificate or key

**DNS-Based Authentication of Named Entities (DANE)** uses DNSSEC to
authenticate a **TLSA** record containing a certificate association.
For the bank’s first gateway, the sender needs two authenticated answers.

| Lookup | Decision |
| --- | --- |
| `example.org. MX` | The bank selected `mx1.example.org` to receive mail. |
| `_25._tcp.mx1.example.org. TLSA` | The gateway operator published an association for SMTP on TCP port 25. |

Read the three fields in a `3 1 1` association from left to right.
**3** selects the gateway’s own certificate, **1** selects the public key
information inside it and **1** specifies SHA-256. The sender compares
that digest with the value in DNS. Renewing a certificate with the same
key can preserve that match. Changing the key changes the digest.

For DANE end-entity usage `3`, the authenticated association supplies
the identity check. The sender matches the presented certificate or
key according to the TLSA fields. [RFC 7672 §3.2.1](https://www.rfc-editor.org/rfc/rfc7672.html#section-3.2.1)
excludes the separate certificate name check in this case.

**Predict the failure.** The bank deploys a new key on Friday. The only
authenticated TLSA record still identifies the old key. Both DNS answers
validate. A sender enforcing DANE must skip that gateway when authentication
fails. It can try a backup or queue the message. This explains why some
partners might defer mail while others deliver.

### MTA-STS names the gateways a sender may use

**Mail Transfer Agent Strict Transport Security (MTA-STS)** lets a domain
require encrypted delivery to specified hosts. A sender enforcing that
policy checks both the permitted MX name and a trusted certificate chain
for the gateway’s hostname.

1. A TXT record at `_mta-sts.example.org` announces the policy and its ID.
2. The sender retrieves `https://mta-sts.example.org/.well-known/mta-sts.txt`
   over authenticated HTTPS and caches the policy for its stated lifetime.
3. In `enforce` mode the sender requires an allowed MX hostname, STARTTLS
   and a valid certificate for that host. In `testing` mode failures can
   appear in reports while delivery continues.

A cached policy can still list the old gateway after an MX change. Plan
the transition around both the DNS TTL and the policy’s `max_age`.
Publish both gateway names in advance and update the policy ID. A sender
that has never obtained the policy has a different starting point from one
that already holds an enforce policy.

**SMTP TLS reporting (TLS-RPT)** uses a TXT record at
`_smtp._tls.example.org` to tell participating senders where to send
aggregate results. Look for failures by receiving host during the change.
Use the sending server’s logs to investigate a particular message.

See [SMTP DANE](https://www.rfc-editor.org/rfc/rfc7672.html#section-3.2),
[MTA-STS policy validation](https://www.rfc-editor.org/rfc/rfc8461.html#section-4)
and [TLS reporting](https://www.rfc-editor.org/rfc/rfc8460.html).

## 5. Verify who can send as the domain

Now reverse the direction. A customer receives a payment notice with
`From: accounts@example.org`. The bank’s MX records told other servers
where to send mail **to** the bank. The customer’s receiving server needs
evidence about mail **from** the bank.

| Protocol | What the receiver checks | Where DNS enters |
| --- | --- | --- |
| **SPF** · Sender Policy Framework | Does the connecting IP have permission to use the envelope sender’s domain? | Read the domain’s SPF policy in TXT. Evaluate mechanisms in order. |
| **DKIM** · DomainKeys Identified Mail | Does a signature verify over the signed headers and body content? | Use the signature’s selector and signing domain to retrieve a public key, for example `s1._domainkey.example.org`. |
| **DMARC** · Domain-based Message Authentication, Reporting and Conformance | Did SPF or DKIM pass for a domain aligned with the visible From domain? | Look for policy at `_dmarc.example.org` and apply the policy discovery rules. |

### Work through a third-party sender

The bank uses a billing provider. The visible From domain is `example.org`.
The envelope sender uses `billing.example.net`, and SPF passes for that
provider. Does the message pass DMARC?

[![SPF passes for the billing provider but fails alignment with example.org. An aligned DKIM signature gives a DMARC pass. If that signature fails, DMARC fails.](../../../diagrams/masterclasses/sender-alignment.svg)](../../../diagrams/masterclasses/sender-alignment.svg)

- **With a valid DKIM signature from `example.org`**, DMARC passes through
  the aligned signature.
- **With only the provider’s SPF pass**, DMARC fails. The provider domain
  and the bank’s visible From domain are unrelated.

In strict alignment, the domains must be identical. Relaxed alignment
allows the same organizational domain. A DMARC policy of `p=reject` asks
receivers to reject mail that fails. The receiver makes the final delivery
decision. Check its authentication results when testing the change.

**Why permissive SPF matters.** If the bank publishes `v=spf1 +all`,
an unauthorized sender using `example.org` for both the envelope and
visible From can obtain an aligned SPF pass. DMARC can then pass even
without a valid DKIM signature.

See [SPF evaluation order](https://www.rfc-editor.org/rfc/rfc7208.html#section-4.6.2),
[DKIM verification](https://www.rfc-editor.org/rfc/rfc6376.html#section-6)
and [DMARC alignment](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.4).

## 6. Compare two DNS reports

Use `qureddy scan dns` to check what the domain publishes. Start with the
MX answer, its DNSSEC verdict and the TLSA records for the selected hosts.
Then read the sender and certificate policies.

| Evidence you need | Where to look |
| --- | --- |
| Published records and DNSSEC validation | `scan dns` covers SPF, DMARC, MTA-STS, TLS-RPT, CAA, DNSSEC and DANE publication. |
| Inherited DMARC policy or the MTA-STS document | [Check domain email policy](../../../explanation/email-policy.md) with `scan email`. |
| The certificate and key exchange used on one connection | [Check a live SMTP connection](email-security.md#check-a-live-smtp-connection) and match the peer against the applicable policy. |
| How a receiver authenticated a specific message | Inspect [message evidence](email-security.md#1-choose-the-evidence) and trusted receiver logs. |

### Read a report in Docker

With Docker and network access, run both commands. Each prints a terminal
report. Public records can change between runs.

```sh
docker run --rm docker.io/breachsafe/qureddy:latest scan dns cloudflare.com --format rich
docker run --rm docker.io/breachsafe/qureddy:latest scan dns badssl.com --format rich
```

Start with **Coverage**. Our Docker runs assessed **5/7** controls and
left DNSSEC and DANE open. Check the resolver before changing the zone.
The [resolver guide](../../../reference/email-profiles.md#use-a-trusted-dns-validator)
explains how to supply a trusted validator.

### Repeat with a validating resolver

For the full exercise, use the CLI built from the same checkout as this
guide. Our installed release returned **5/7** for Cloudflare even with
`recursive` set. The build from this checkout started a local Unbound
validator and assessed all seven controls. Public recursion sends queries
to external DNS servers. Use the [private DNS settings](../../../reference/email-profiles.md#use-a-trusted-dns-validator)
for internal names.

In a fresh checkout with [the project prerequisites](../../install.md#1-prerequisites)
and `uv`, run these commands at the repository root in a POSIX shell.
Install [Unbound](../../install.md#2-install-with-pipx) and allow outbound
UDP and TCP port 53. Keep this shell open for section 10.

```sh
uv venv
. .venv/bin/activate
uv pip install .
```

```sh
export QUREDDY_DNS_MODE=recursive
qureddy scan dns cloudflare.com --format rich
qureddy scan dns badssl.com --format rich
```

In the two captures below, the resolver returned MX answers for both
domains. Only Cloudflare’s MX answer authenticated.

| Domain | MX response | DNSSEC verdict | Routes | Coverage | DNS QuScore |
| --- | --- | --- | ---: | --- | --- |
| `cloudflare.com` | `answer` | `secure` | 4 | 7/7 | **850 A+** |
| `badssl.com` | `answer` | `insecure` | 5 | 7/7 | **300 F** |

### How the resolver feeds the report

During the recursive runs the CLI started a temporary **Unbound**
validator on the same machine. QuReddy authenticated that local DNS
connection using a certificate created for the scan. Unbound queried
authoritative servers over UDP or TCP and validated the DNS records
starting at the root.

[![QuReddy asks local Unbound over DNS over TLS. Unbound checks authoritative answers. Source observations feed scoring and findings in ScanResult, then native reports, CycloneDX and finding exports.](../../../diagrams/masterclasses/dns-evidence-flow.svg)](../../../diagrams/masterclasses/dns-evidence-flow.svg)

Trace one answer through the [collector](../../../../src/qureddy/scanners/common/dns_query.py)
and [report builder](../../../../src/qureddy/scanners/dns/report.py).
The DNS observation records its source and validation result. A score
factor can cite the observation even when it produces no finding. A
finding can link back to that same evidence ID.

The next view compares the saved reports in BreachSAFE’s KRYPTONITE
graph. The DNS evidence establishes which routes have authenticated
TLSA records. The gateway still has to present a matching certificate.

[![KRYPTONITE compares the saved DNS assessments. Cloudflare scored 850 A+ and BadSSL scored 300 F with two findings.](../../../images/dns/kryptonite-comparison.png)](../../../images/dns/kryptonite-comparison.png)

## 7. Trace Cloudflare’s mail route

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

### Decode the DNS messages

We recorded the DNS messages for `cloudflare.com. IN MX` inside the
QuReddy client at its connection to the local validator. The query was
**43 bytes** and the reply was **282 bytes**. These lengths exclude TLS
and the two-byte DNS transport length prefix. The earlier cold-cache
diagram illustrates how a resolver obtains an answer. This capture shows
the actual request and response on the client side.

[![Captured DNS headers for ID 3C E9 and a byte map of the reply. Four MX records and one signature produce an answer count of five. OPT is in the additional section.](../../../diagrams/masterclasses/dnssec-message.svg)](../../../diagrams/masterclasses/dnssec-message.svg)

1. **Match the transaction.** The first two bytes, `3c e9`, identify this
   exchange. Both messages contain the same name, type and class. The
   response flags `81 a0` include Recursion Available (RA) and AD.
2. **Count the records.** The header counts questions (QD), answers (AN),
   authority records (NS) and additional records (AR). Here those counts
   are 1, 5, 0 and 1. The fifth answer signs the four MX records.
3. **Read the first MX at byte 32.** The name pointer `c0 0c` jumps to
   byte 12, where `cloudflare.com` begins. Type `00 0f` means MX. Class
   `00 01` means Internet. The next four bytes encode a TTL of 1,800
   seconds. The data length is 50 bytes and its first two bytes, `00 05`,
   set preference 5.
4. **Find the DNSSEC request.** The OPT pseudo-record carries extension
   data for DNS (EDNS). In the query its flag bytes `80 00` set DO. The
   advertised UDP payload size of 1,232 bytes is an EDNS field even on
   this DNS-over-TLS connection.

<details>
<summary>Inspect all 325 bytes of the MX exchange</summary>

The left column gives decimal offsets within each DNS message. The
remaining columns show bytes in hexadecimal. IDs, record order, TTLs
and signatures can change between lookups.

```text
Query   · 43 bytes
000   3c e9 01 20 00 01 00 00 00 00 00 01 0a 63 6c 6f
016   75 64 66 6c 61 72 65 03 63 6f 6d 00 00 0f 00 01
032   00 00 29 04 d0 00 00 80 00 00 00

Reply   · 282 bytes
000   3c e9 81 a0 00 01 00 05 00 00 00 01 0a 63 6c 6f
016   75 64 66 6c 61 72 65 03 63 6f 6d 00 00 0f 00 01
032   c0 0c 00 0f 00 01 00 00 07 08 00 32 00 05 0a 6d
048   78 62 2d 63 61 6e 61 72 79 06 67 6c 6f 62 61 6c
064   07 69 6e 62 6f 75 6e 64 10 63 66 2d 65 6d 61 69
080   6c 73 65 63 75 72 69 74 79 03 6e 65 74 00 c0 0c
096   00 0f 00 01 00 00 07 08 00 08 00 0a 03 6d 78 61
112   c0 39 c0 0c 00 0f 00 01 00 00 07 08 00 08 00 0a
128   03 6d 78 62 c0 39 c0 0c 00 0f 00 01 00 00 07 08
144   00 0f 00 05 0a 6d 78 61 2d 63 61 6e 61 72 79 c0
160   39 c0 0c 00 2e 00 01 00 00 07 08 00 62 00 0f 0d
176   02 00 00 07 08 6b 35 d5 0a 6b 33 15 ea 86 c9 0a
192   63 6c 6f 75 64 66 6c 61 72 65 03 63 6f 6d 00 ff
208   2b 12 f5 91 ad 18 07 e4 fd c6 42 5d b0 e4 dd 15
224   2e 5e 3c eb 7e 4a 61 64 b7 ef 1e 07 b6 85 98 6a
240   ae b3 e8 e9 77 e1 93 7a 34 ac 07 e1 d2 01 65 7a
256   8c b2 48 5e 6b 1c 9a 18 ea 95 48 29 94 d3 25 00
272   00 29 04 d0 00 00 80 00 00 00
```

**Exercise.** At byte 112, `c0 39` points to decimal offset 57.
The byte `06` there introduces the six letters of `global`. The second
MX record uses this pointer to reuse the first record’s hostname suffix.

</details>

See [DNS message and compression formats](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1),
[EDNS fields](https://www.rfc-editor.org/rfc/rfc6891.html#section-6)
and [DNS over TLS framing](https://www.rfc-editor.org/rfc/rfc7858.html#section-3.3).

### Match each signature to a key

[![The .com key 65344 authenticates the DS set. Child key 2371 authenticates the DNSKEY set containing key 34505, which authenticates the MX records. The MX signature key tag is 86 C9 in hexadecimal.](../../../diagrams/masterclasses/dnssec-signatures.svg)](../../../diagrams/masterclasses/dnssec-signatures.svg)

At bytes 173–174, `00 0f` identifies MX as the covered type. Algorithm
`0d` is ECDSA P-256 with SHA-256. The two time fields bound the signature’s
validity. Bytes 189–190 contain `86 c9`, or key tag **34505**.
The verifier uses that tag and the signer name to find a candidate key.
It checks the signature over the canonical record set, so DNS name
compression and the order of the returned MX records can vary.

Find key tag `2371` in the parent DS and child DNSKEY records. In this
capture the DS digest starts with `32996839`. The value computed from
Cloudflare’s name and key starts the same way. The graph links the two
records after comparing the full digest, key tag, algorithm and owner.

[![KRYPTONITE matches the DS for key tag 2371 to Cloudflare’s DNSKEY through matchesKeyDigest.](../../../images/dns/cloudflare-delegation.png)](../../../images/dns/cloudflare-delegation.png)

The DNSKEY fingerprint shown in the graph hashes the key data alone.
Follow `matchesKeyDigest` to see how the DS, which also covers the name,
binds the key to this domain.

See the [DNSSEC trust chain](../../../explanation/dnssec.md),
[RRSIG data layout](https://www.rfc-editor.org/rfc/rfc4034.html#section-3.1),
[Cloudflare’s delegation walkthrough](https://developers.cloudflare.com/dns/dnssec/troubleshooting/)
and [RFC 4035 §5](https://www.rfc-editor.org/rfc/rfc4035.html#section-5).

### Read the TLSA record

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
over SMTP STARTTLS and compared the full SHA-256 digests. The selector
`1` means the input is the certificate’s public key and algorithm
information (SubjectPublicKeyInfo, or SPKI) in its standard DER binary
encoding. The diagram shows the first 12 hexadecimal characters of each digest.

[![Both lab runs earned 850 A+. The first TLSA digest and peer key matched at 4ac532de57d4. The simulated stale digest d5480a702fe3 differed from the live key 8f75ad1d341b.](../../../diagrams/masterclasses/dane-key-match.svg)](../../../diagrams/masterclasses/dane-key-match.svg)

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

## 8. Find the gap in the BadSSL mail route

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

QuReddy recorded **verified NSEC3 Opt-Out**. The parent zone signed a
range that permits omission of unsigned delegations. The individual
delegation remains unproven. Investigating an actual change of destination
would require additional evidence, such as the sender’s delivery logs.
See [RFC 5155 §§6–7](https://www.rfc-editor.org/rfc/rfc5155.html#section-6).

[![With AD clear QuReddy asks for delegation evidence. An exact unsigned delegation or a verified Opt-Out span produces insecure. An inconclusive check leaves trust indeterminate. BadSSL followed the Opt-Out branch.](../../../diagrams/masterclasses/dnssec-denial.svg)](../../../diagrams/masterclasses/dnssec-denial.svg)

In the BadSSL report, the MX observation contains
`optout_span: "badssl.com"`. The [delegation check](../../../../src/qureddy/scanners/common/dns_delegation.py)
first looks for an exact denial. For an Opt-Out interval the
[proof verifier](../../../../src/qureddy/scanners/common/dns_optout.py)
checks the parent’s authenticated DNSKEY set and verifies signatures on
the SOA and NSEC3 records. The narrower claim is that the signed interval
covers this name. The `unsigned_delegation` field stays empty.

### What would the sending server do?

| Evidence available to the sender | Delivery decision |
| --- | --- |
| Secure MX, usable secure TLSA, matching server key | A DANE sender can deliver over authenticated TLS. |
| Secure MX, usable secure TLSA, no matching server key | The DANE sender must reject that connection. It can try another eligible server or queue the message. |
| Insecure MX, valid cached MTA-STS policy in `enforce` mode | An MTA-STS sender checks the MX name against policy and requires a trusted certificate for that name. |
| Insecure MX, no enforced transport policy | The sender may use opportunistic TLS. Its own policy determines whether it can deliver without encryption. |
| Temporary DNS failure during DANE discovery | A DANE sender defers the affected route. A failed lookup cannot establish that no policy exists. |

The MTA-STS rows describe sender behavior under different policies.
To establish which policy a sender used, check its cached copy and its
delivery log for the transaction.

See [SMTP DANE delivery rules](https://www.rfc-editor.org/rfc/rfc7672.html#section-2.2)
and [MTA-STS validation](https://www.rfc-editor.org/rfc/rfc8461.html#section-4).

## 9. Explain the QuScore to a security review board

**BadSSL scored F with one Low and one Informational finding.**
QuScore measures how much of the DNS policy the domain satisfied. Severity
applies to an individual finding. BadSSL earned zero of the 600 available
policy units.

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
in the signed lab. The lab models a domain that receives mail and sends none.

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

## 10. Trace a finding through KRYPTONITE

Use the shell from section 6 and a fresh folder for each domain. These
commands save a terminal report, JSON evidence, a CycloneDX cryptography
bill of materials (CBOM) and Nuclei findings. Use `jq` to inspect the JSON.
For a printable copy, [install the PDF converter](../../../reference/cli/documents.md#html-and-pdf-prerequisites)
and add `--format pdf` to the format list.

```sh
qureddy scan dns cloudflare.com \
  --format rich --format json --format cbom --format nuclei \
  -o cloudflare-dns

qureddy scan dns badssl.com \
  --format rich --format json --format cbom --format nuclei \
  -o badssl-dns
```

### Identify the signing keys

Use the signatures in `scan.json` to reconstruct the last three steps
of the trust chain. Read the covered record type, signer, key tag and
validation result together.

```sh
jq -r '.evidence[].dns as $r
  | select($r.rrtype == "DS" or $r.rrtype == "DNSKEY" or $r.rrtype == "MX")
  | $r.details[]? | select(.rrtype == "RRSIG")
  | [.type_covered, .signer, .key_tag, $r.dnssec] | @tsv' cloudflare-dns/scan.json
```

```text
DNSKEY  cloudflare.com  2371   secure
DS      com             65344  secure
MX      cloudflare.com  34505  secure
```

Why does the DS row show `65344` when the delegation names key `2371`?
Key `65344` belongs to the parent and signed the DS set. The DS record
inside that set identifies the child’s key `2371`. The child used a
different key, `34505`, to sign the mail routes.

### Count TLSA associations and distinct digests

The Cloudflare scan had no findings, so `scan.nuclei.jsonl` was empty.
The DNS inventory is in `scan.cdx.json`. Count each digest once in the
native report to see how many distinct values the gateways published.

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

## 11. Close the gap and prove the fix

### Resolve the bank’s Monday incident

Return to the bank’s gateway change. In this exercise the operations team
collected three observations. Each one narrows the decision.

| Observation | Diagnosis | Proof of recovery |
| --- | --- | --- |
| One authoritative server still publishes `mx1`. The others publish `mx3`. | Clients can repopulate their caches with the old route. Compare the zone revision (SOA serial) and the actual MX sets on every server. | Each server publishes the approved set. Independent resolvers agree after the previous TTL expires. |
| The new gateway presents a key that matches none of its usable signed TLSA records. | Senders enforcing DANE skip that gateway. The backup’s availability determines whether mail queues. | The gateway presents an approved key matching a current association. A DANE sender authenticates a test delivery. |
| The bank’s own message arrived through `mx2`. | The successful test used the backup. The preferred route still needs a separate check. | Delivery logs identify the gateway and authentication result for each tested route. |

These observations are illustrative. The [signed lab](#when-an-a-mail-route-fails-authentication)
isolates the key mismatch and shows why the DNS score can stay at 850.

### Assign each change

Ask the mail team for the full list of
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

Keep the finding open until you can verify the backup. Check its DNSSEC
chain, confirm the TLSA association matches its active key and check a
delivery through that route.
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
