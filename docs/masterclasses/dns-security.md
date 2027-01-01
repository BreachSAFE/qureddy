<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# DNS security masterclass — How to verify a domain’s mail route

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md)

On Friday a bank switches mail gateways. On Monday one partner still sends
statements to the retiring server. Another has a queue of undelivered mail.
The bank’s test message arrived. **Can the team shut down the old gateway?**

Start with each partner’s **DNS answer** to find the route it learned.
Check the **DNS signatures** to establish who vouched for that answer.
Then read the **delivery log** to see which gateway the sender reached
and how it authenticated the connection.

The first two public domains both publish a mail preference of zero.
**One lists a gateway. The other explicitly refuses mail.** Follow a
single gateway through DNSSEC and TLS before investigating a domain with four.

| Investigation | Where to start |
| --- | --- |
| Learn the protocols without installing anything | [Read the IETF and Null MX answers](#1-follow-a-dns-lookup) |
| Reproduce the DNS assessments | [Run QuReddy and compare the reports](#6-compare-three-dns-reports) |
| Inspect the bytes or challenge a grade | [Decode the Cloudflare reply](#decode-the-dns-messages) · [Investigate a failed key match](#when-an-a-mail-route-fails-authentication) |
| Investigate a DNSSEC warning | [Trace one signature to a finding and a CWE](#trace-a-weak-signature-to-a-cwe) |
| Decide whether to retire the old gateway | [Review the bank’s evidence](#resolve-the-banks-monday-incident) |

The bank and its `bank.example` hosts form a fictional exercise.
The public records below are captures that can change. The signed lab
uses a separate test gateway. [Open the illustrated guide](../diagrams/guides.md#masterclasses).

## Contents

1. [Follow a DNS lookup](#1-follow-a-dns-lookup)
   - [Read the records](#read-the-records)
   - [Predict the result of a change](#predict-the-result-of-a-change)
2. [Protect the domain, the query and the answer](#2-protect-the-domain-the-query-and-the-answer)
   - [Keys, signatures and certificates](#keys-signatures-and-certificates)
   - [Locate the trust boundaries](#locate-the-trust-boundaries)
3. [Validate a DNSSEC chain](#3-validate-a-dnssec-chain)
   - [DNSSEC on the wire](#dnssec-on-the-wire)
   - [Interpret the resolver’s verdict](#interpret-the-resolvers-verdict)
   - [Diagnose a failed key rotation](#diagnose-a-failed-key-rotation)
   - [Prove that a record is absent](#prove-that-a-record-is-absent)
4. [Authenticate the receiving gateway](#4-authenticate-the-receiving-gateway)
   - [Follow a TLS handshake](#follow-a-tls-handshake)
   - [DANE binds the gateway to a certificate or key](#dane-binds-the-gateway-to-a-certificate-or-key)
   - [MTA-STS names the gateways a sender may use](#mta-sts-names-the-gateways-a-sender-may-use)
   - [Compare delivery policies](#compare-delivery-policies)
5. [Verify who can send as the domain](#5-verify-who-can-send-as-the-domain)
   - [Work through a third-party sender](#work-through-a-third-party-sender)
6. [Compare three DNS reports](#6-compare-three-dns-reports)
   - [Read a report in Docker](#read-a-report-in-docker)
   - [Repeat with a validating resolver](#repeat-with-a-validating-resolver)
   - [How the resolver feeds the report](#how-the-resolver-feeds-the-report)
7. [Trace Cloudflare’s mail route](#7-trace-cloudflares-mail-route)
   - [Decode the DNS messages](#decode-the-dns-messages)
   - [Match each signature to a key](#match-each-signature-to-a-key)
   - [Read the TLSA record](#read-the-tlsa-record)
   - [When an A+ mail route fails authentication](#when-an-a-mail-route-fails-authentication)
   - [Rotate a gateway key without delaying mail](#rotate-a-gateway-key-without-delaying-mail)
8. [Find the gap in the BadSSL mail route](#8-find-the-gap-in-the-badssl-mail-route)
   - [What would the sending server do?](#what-would-the-sending-server-do)
9. [Explain the QuScore to a security review board](#9-explain-the-quscore-to-a-security-review-board)
   - [How can an A-rated domain authorize every sender?](#how-can-an-a-rated-domain-authorize-every-sender)
   - [Why 506 can be provisional](#why-506-can-be-provisional)
   - [What does an A+ mean for quantum security?](#what-does-an-a-mean-for-quantum-security)
10. [Trace a finding through KRYPTONITE](#10-trace-a-finding-through-kryptonite)
    - [Identify the signing keys](#identify-the-signing-keys)
    - [Count TLSA associations and distinct digests](#count-tlsa-associations-and-distinct-digests)
    - [Follow a route in the saved graph](#follow-a-route-in-the-saved-graph)
    - [Verify both findings from the command line](#verify-both-findings-from-the-command-line)
    - [Trace a weak signature to a CWE](#trace-a-weak-signature-to-a-cwe)
11. [Close the gap and prove the fix](#11-close-the-gap-and-prove-the-fix)
    - [Resolve the bank’s Monday incident](#resolve-the-banks-monday-incident)
    - [Assign each change](#assign-each-change)
    - [Retest the backup route](#retest-the-backup-route)

## 1. Follow a DNS lookup

The **Domain Name System (DNS)** lets a sender ask which server accepts
mail for a domain. The answer is a set of **mail exchanger (MX)** records.
Here are two public answers. Which one gives the sender a destination?

```text
ietf.org.      IN  MX  0  mx.ietf.org.
example.org.   IN  MX  0  .
```

**Read the last field.** The first answer names `mx.ietf.org.`. The final
dot completes the name. In the second answer the dot stands alone. This
is a **Null MX**. The domain explicitly accepts no mail. The zero in both
rows is a preference value. A sender tries lower values first.

With `dig` installed, compare the current answers. The short form prints
only the preference and destination.

```sh
dig +short MX ietf.org
dig +short MX example.org
```

### Read the records

Who told the sender to use `mx.ietf.org`? The sender asks a **recursive
resolver**. With an empty cache the resolver follows two referrals.

[![The root directs the resolver to .org. The .org servers delegate ietf.org. The domain supplies one destination, mx.ietf.org, at preference zero.](../diagrams/masterclasses/dns-lookup.svg)](../diagrams/masterclasses/dns-lookup.svg)

1. A **root server** directs the resolver to the name servers for `.org`.
2. The **parent** `.org` delegates `ietf.org` to its name servers through
   **NS** records. A delegation assigns responsibility for that part of DNS.
3. An **authoritative server** answers from the `ietf.org` **zone**, the
   records it manages. The sender then needs the address of `mx.ietf.org`.

```sh
dig +short A mx.ietf.org
dig +short AAAA mx.ietf.org
```

| Name | Type | Captured answer | What it supplies |
| --- | --- | --- | --- |
| `ietf.org.` | MX | `0 mx.ietf.org.` | Preferred gateway |
| `mx.ietf.org.` | A | `104.211.48.202` | IPv4 address |
| `mx.ietf.org.` | AAAA | `2603:1030:20e:31::53` | IPv6 address |

Records with the same name, class (`IN` for Internet) and type form a
**record set (RRset)**. Each set has a **time to live (TTL)** in seconds.
A resolver can refresh the address while it still remembers the old gateway
name. The same distinction applies to a website reached through a **CNAME**,
an alias whose target has its own address records.

### Predict the result of a change

The bank has two gateways. On Friday it replaces the preferred `mx1`
with `mx3`. The backup stays in service.

```text
Before                                        After
bank.example. 300 IN MX 10 mx1.bank.example.  →  10 mx3.bank.example.
bank.example. 300 IN MX 20 mx2.bank.example.  →  20 mx2.bank.example.
```

| Friday | Resolver A | Resolver B |
| --- | --- | --- |
| 09:00 | Caches the original set for 300 seconds | Empty cache |
| 09:01 | Keeps the old set | Still empty when the bank publishes the change |
| 09:02 | Can still return `mx1` for three minutes | Asks the updated server and learns `mx3` |

**Could that five-minute entry alone explain Monday?** Its normal lifetime
ended at 09:05 on Friday. Ask every authoritative server for its MX set and
its **Start of Authority (SOA)** serial, the zone’s revision number. One
outdated server can keep supplying fresh copies of the old route. Also check
for different internal views and stale answers served during an outage.

See [DNS terminology](https://www.rfc-editor.org/rfc/rfc9499.html),
[SMTP route selection](https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1),
[Null MX](https://www.rfc-editor.org/rfc/rfc7505.html#section-3),
[reserved names](https://www.rfc-editor.org/rfc/rfc2606.html#section-2)
and [serving stale DNS data](https://www.rfc-editor.org/rfc/rfc8767.html).

## 2. Protect the domain, the query and the answer

**Can a correctly signed answer send mail to the wrong gateway?** Suppose
a DNS operator accidentally republishes Friday’s old route. The signer
can authenticate that change. Compare the signed answer with the gateway list in
the approved change ticket.

### Keys, signatures and certificates

The bank’s DNS provider signs the list of mail servers. When a sender
connects, the gateway proves its identity with a different key. The
operator investigating the outage needs to know which key to check.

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

[![The registry and DNS operator publish different records. A validating resolver checks them. The DNS client and receiving mail gateway use separate protected connections.](../diagrams/masterclasses/dns-security-boundaries.svg)](../diagrams/masterclasses/dns-security-boundaries.svg)

Follow the two paths into the resolver. The registry can redirect a
lookup to another operator. The DNS provider can publish and sign a
different answer. Which change log should the bank request first?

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
For example, `bank.example. 300 IN CAA 0 issue "ca.example"` names an issuer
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

[![A resolver verifies the parent’s delegation signer record, the child’s key set and the signature on the mail records.](../diagrams/architecture/dnssec-chain.svg)](../diagrams/architecture/dnssec-chain.svg)

Follow the last handoff from `.org` to `ietf.org`.

1. **DS — delegation signer.** The parent signs a record containing a
   digest calculated from the child’s name and one of its public keys.
   The resolver verifies the parent’s signature over that DS set.
2. **DNSKEY — public key.** The child publishes its keys. The resolver
   finds a candidate by key tag and algorithm, computes its DS digest and
   compares the full value with the parent’s authenticated record.
3. **RRSIG — record set signature.** The matching key verifies the
   signature over the child’s DNSKEY set. A trusted key from that set
   verifies the signature over the MX set, including its validity period.

**Read the IETF signatures.** The QuReddy capture shows three different
jobs. The key tag identifies a candidate within the signer’s zone.

| Signed set | Signer | Signing key tag | What the validated set establishes |
| --- | --- | ---: | --- |
| DS for `ietf.org` | `org.` | 11859 | The delegation identifies child key 2371, algorithm 13, digest type 2 |
| DNSKEY | `ietf.org.` | 2371 | The authenticated key set includes key 34505 |
| MX | `ietf.org.` | 34505 | The published route names `mx.ietf.org.` |

The DS digest in this capture starts with `b1ae88af`. The resolver
compares the **full digest** of the canonical owner name and DNSKEY data.
[Inspect the key tags in JSON](#identify-the-signing-keys) or see
[the DS digest definition](https://www.rfc-editor.org/rfc/rfc4034.html#section-5.1.4).

### DNSSEC on the wire

The application’s local DNS client, called a **stub resolver**, asks a
recursive resolver to find the answer. The recursive resolver does the
work of contacting the authoritative servers. The diagram follows a cold
cache with a root trust anchor already installed.

[![Illustrative sequence showing the stub, validating resolver, root, .org and ietf.org exchanging DNSKEY sets, referrals, signed DS records and the final signed MX answer.](../diagrams/masterclasses/dnssec-wire.svg)](../diagrams/masterclasses/dnssec-wire.svg)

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

**Which algorithm signed the answer?** Read the algorithm field on the
RRSIG covering the MX records. A DNSKEY lists a key the zone publishes.
The signature tells you which method the signer declared for that answer.
A resolver can still support verification of an old method after operators
must stop signing with it. [Follow one example through the report](#trace-a-weak-signature-to-a-cwe).

### Diagnose a failed key rotation

The bank’s DNS operator replaces its signing key. Some senders get
`SERVFAIL` while others still receive an MX answer. Which record should
the operator compare with the new DNSKEY set?

[![The parent DS still identifies key A. A child publishing only B leaves the validator without a matching key. A coordinated rollover maintains a verified path throughout the change.](../diagrams/masterclasses/dnssec-rollover.svg)](../diagrams/masterclasses/dnssec-rollover.svg)

Compare the parent’s DS with the child’s active keys. In this example the
parent still references only A and the child has removed A. Validation
fails as cached keys expire. A `SERVFAIL` response alone cannot identify
the cause. Check the keys, signature dates and resolver logs before
changing the mail gateways. See [key signing key rollovers](https://www.rfc-editor.org/rfc/rfc6781.html#section-4.1.2).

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

**Try the distinction.** A domain with no MX records can have an
implicit route through its own address records. The explicit `MX 0 .`
we saw at `example.org` rules out that fallback. A temporary lookup
failure requires a retry. These three results demand different decisions.

See [DNSSEC validation states](https://www.rfc-editor.org/rfc/rfc4033.html#section-5),
[signature validation](https://www.rfc-editor.org/rfc/rfc4035.html#section-5),
[the AD flag in replies](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.8),
[negative caching](https://www.rfc-editor.org/rfc/rfc2308.html),
[NSEC3 Opt-Out](https://www.rfc-editor.org/rfc/rfc5155.html#section-6)
and [Null MX](https://www.rfc-editor.org/rfc/rfc7505.html).

## 4. Authenticate the receiving gateway

The IETF MX answer gives the sender a name. Which key should it trust
when it reaches that server? Follow an illustrative SMTP connection to
`mx.ietf.org` on port 25. The public captures in this lesson cover DNS.
The [signed lab](#when-an-a-mail-route-fails-authentication) supplies the live handshake comparison.

The sender opens a Transmission Control Protocol (TCP) connection.
**Simple Mail Transfer Protocol (SMTP)** governs what the two servers say
to each other. The sender uses `EHLO` to introduce itself and discover
the gateway’s capabilities. The gateway advertises `STARTTLS`, which lets
the sender upgrade this connection to TLS.

### Follow a TLS handshake

Read the sequence downwards. The first SMTP greeting and the TLS hello
messages are visible on the network in this example. The server’s
certificate travels inside the encrypted part of the handshake.

[![An SMTP greeting and STARTTLS upgrade lead into a full TLS 1.3 handshake. After ServerHello the peers encrypt handshake messages. The sender verifies the gateway, finishes the handshake and sends EHLO again.](../diagrams/masterclasses/smtp-starttls.svg)](../diagrams/masterclasses/smtp-starttls.svg)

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
For `ietf.org` the sender needs two authenticated record sets.

| Lookup | Captured answer | Decision |
| --- | --- | --- |
| `ietf.org. MX` | `0 mx.ietf.org.` | The domain directs mail to this gateway. |
| `_25._tcp.mx.ietf.org. TLSA` | Two `3 1 1` associations | The gateway key can match either usable association. |

```sh
dig +short TLSA _25._tcp.mx.ietf.org
```

Compare the first three fields, then the digests. We joined the hex
groups and used lowercase for readability. The values come from DNS.
[Check the validation result](#identify-the-signing-keys) before trusting them.

```text
3 1 1 292481eee04f9f5ce0dc1728488dee2510053af6d62f4e7cdef8c82d811a5ae9
3 1 1 e3008a5c0bc1e088455ec997da389d31d2b379f76727bcb6594316f6058e6190
```

Read the three fields in a `3 1 1` association from left to right.
**3** selects the gateway’s own certificate, **1** selects the public key
information inside it and **1** specifies SHA-256. The sender compares
that digest with the value in DNS. Renewing a certificate with the same
key can preserve that match. Changing the key changes the digest.

For DANE end-entity usage `3`, the authenticated association supplies
the identity check. The sender matches the presented certificate or
key according to the TLSA fields. [RFC 7672 §3.2.1](https://www.rfc-editor.org/rfc/rfc7672.html#section-3.2.1)
excludes the separate certificate name check in this case.

[Calculate both TLSA selectors](../concepts/smtp-dane.md#calculate-the-association-data)
with a local certificate to see why a certificate fingerprint can differ
from the expected key digest.

**Predict the failure.** The bank deploys a new key on `mx3` on Friday. The only
authenticated TLSA record still identifies the old key. Both DNS answers
validate. A sender enforcing DANE must skip that gateway when authentication
fails. It can try a backup or queue the message. This explains why some
partners might defer mail while others deliver.

### MTA-STS names the gateways a sender may use

Return to the bank’s migration. One partner still enforces a cached list
of gateways. **Mail Transfer Agent Strict Transport Security (MTA-STS)** lets a domain
require encrypted delivery to specified hosts. A sender enforcing that
policy checks both the permitted MX name and a trusted certificate chain
for the gateway’s hostname.

1. A TXT record at `_mta-sts.bank.example` announces the policy and its ID.
2. The sender retrieves `https://mta-sts.bank.example/.well-known/mta-sts.txt`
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
`_smtp._tls.bank.example` to tell participating senders where to send
aggregate results. Look for failures by receiving host during the change.
Use the sending server’s logs to investigate a particular message.

### Compare delivery policies

**A partner sees `mx3.bank.example` and a valid public certificate. Will it
deliver?** Assume the certificate matches the hostname, the sender’s
cached MTA-STS policy lists only `mx1` and `mx2`, and the signed TLSA set
for `mx3` still identifies its old key. Compare three senders, each applying
the policy shown.

[![The new gateway offers TLS. An opportunistic sender can deliver. A sender enforcing the old MTA-STS allowlist skips the new name. A DANE sender skips the host when the key fails to match.](../diagrams/masterclasses/smtp-delivery-policy.svg)](../diagrams/masterclasses/smtp-delivery-policy.svg)

Ask the partner for the **gateway name, policy in effect and authentication
result** from its delivery log. An excluded name and a mismatched key
require different changes. A sender can try another eligible destination
before it queues mail.

See [SMTP DANE](https://www.rfc-editor.org/rfc/rfc7672.html#section-3.2),
[MTA-STS policy validation](https://www.rfc-editor.org/rfc/rfc8461.html#section-4)
and [TLS reporting](https://www.rfc-editor.org/rfc/rfc8460.html).

## 5. Verify who can send as the domain

Now reverse the direction. A customer receives a payment notice with
`From: accounts@bank.example`. The bank’s MX records told other servers
where to send mail **to** the bank. The customer’s receiving server needs
evidence about mail **from** the bank.

| Protocol | What the receiver checks | Where DNS enters |
| --- | --- | --- |
| **SPF** · Sender Policy Framework | Does the connecting IP have permission to use the envelope sender’s domain? | Read the domain’s SPF policy in TXT. Evaluate mechanisms in order. |
| **DKIM** · DomainKeys Identified Mail | Does a signature verify over the signed headers and body content? | Use the signature’s selector and signing domain to retrieve a public key, for example `s1._domainkey.bank.example`. |
| **DMARC** · Domain-based Message Authentication, Reporting and Conformance | Did SPF or DKIM pass for a domain aligned with the visible From domain? | Look for policy at `_dmarc.bank.example` and apply the policy discovery rules. |

### Work through a third-party sender

The bank uses a billing provider. The visible From domain is `bank.example`.
Read this illustrative excerpt from the customer’s receiving server.
Why did the receiver report an SPF pass and a DMARC failure on the same
message?

```text
From: Accounts <accounts@bank.example>
Return-Path: <bounce@billing.provider.example>
Authentication-Results: mx.customer.example;
  spf=pass smtp.mailfrom=billing.provider.example;
  dkim=fail header.d=bank.example;
  dmarc=fail header.from=bank.example
```

The SPF result belongs to the provider. The signature from the bank failed.
Read the two branches below and predict what changes if that signature verifies.

[![SPF passes for the billing provider but fails alignment with bank.example. An aligned DKIM signature gives a DMARC pass. If that signature fails, DMARC fails.](../diagrams/masterclasses/sender-alignment.svg)](../diagrams/masterclasses/sender-alignment.svg)

- **With a valid DKIM signature from `bank.example`**, DMARC passes through
  the aligned signature.
- **With only the provider’s SPF pass**, DMARC fails. The provider domain
  and the bank’s visible From domain are unrelated.

In strict alignment, the domains must be identical. Relaxed alignment
allows the same organizational domain. A DMARC policy of `p=reject` asks
receivers to reject mail that fails. The receiver makes the final delivery
decision. Check its authentication results when testing the change.

**Why permissive SPF matters.** If the bank publishes `v=spf1 +all`,
an unauthorized sender using `bank.example` for both the envelope and
visible From can obtain an aligned SPF pass. DMARC can then pass even
without a valid DKIM signature.

For the incident review, keep inbound routing and outbound sender checks
separate. A successful notice from the billing provider tells the team
nothing about which gateway received the bank’s own test message.

Use [authentication results from a trusted receiver](https://www.rfc-editor.org/rfc/rfc8601.html#section-1.2).
See [SPF evaluation order](https://www.rfc-editor.org/rfc/rfc7208.html#section-4.6.2),
[DKIM verification](https://www.rfc-editor.org/rfc/rfc6376.html#section-6)
and [DMARC alignment](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.4).

## 6. Compare three DNS reports

**How can a domain with a fully authenticated mail route earn a D?**
In the recursive QuReddy captures, every domain returned an MX answer.
The DNS QuScore combines seven controls. Read the route and the grade
side by side.

| Domain | MX trust | Gateways | Usable authenticated TLSA associations on those routes | Controls assessed | DNS QuScore |
| --- | --- | ---: | ---: | ---: | ---: |
| `ietf.org` | Secure | 1 | 2 | 7/7 | **506 D** |
| `cloudflare.com` | Secure | 4 | 38 | 7/7 | **850 A+** |
| `badssl.com` | Insecure | 5 | 0 | 7/7 | **300 F** |

[![QuReddy DNS report for ietf.org. DNSSEC and TLSA authenticated. QuReddy assessed all seven controls and reported a DNS QuScore of 506 D.](../images/dns/ietf-report.png)](../images/dns/ietf-report.png)

The IETF result earned **100 DNSSEC units** and **125 DANE units**.
The validator authenticated all 11 answers or proofs of absence. For
example, it verified that `_smtp._tls.ietf.org` had no TXT record. That
explains how the validator could succeed while the TLS reporting control
earned zero.

The bank’s mail team needs two decisions. **Where can each partner deliver?**
Look at the MX and TLSA evidence. **Which policies need attention?**
[Read the seven score factors](#9-explain-the-quscore-to-a-security-review-board).

**Another report shows 506 with no letter.** The [offline PDF](../samples/dns/five-controls.pdf)
has the same number of units as the IETF capture. Check which controls
earned them, then [compare the decisions](#why-506-can-be-provisional).

### Read a report in Docker

The [Docker image](../../Dockerfile) uses recursive Unbound by
default. Allow outbound UDP and TCP on port 53. Public records can change.
Check **Coverage** before comparing a new result with the table.

```sh
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest scan dns ietf.org --format rich
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest scan dns cloudflare.com --format rich
docker run --rm --pull=always docker.io/breachsafe/qureddy:latest scan dns badssl.com --format rich
```

An earlier Docker run assessed **5/7** controls. DNSSEC and DANE remained
open, so the IETF report had no letter grade. If those same two controls
are missing, inspect the [resolver’s validation results](../concepts/dnssec.md#resolver-selection).
The five direct controls can still yield a provisional score. To check
the route again, use a [trusted validator](../reference/email-profiles.md#use-a-trusted-dns-validator)
or the recursive setup below.

### Repeat with a validating resolver

<details>
<summary>Set up a fresh checkout, QuReddy and Unbound</summary>

Install [the project prerequisites](../getting-started/install.md#1-prerequisites)
and [Unbound](../getting-started/install.md#2-install-with-pipx). Allow outbound UDP and
TCP port 53. Recursive mode contacts external DNS servers. For internal
domains, review the [private DNS settings](../reference/email-profiles.md#use-a-trusted-dns-validator).

From the repository root in a POSIX shell, run the following commands.

```sh
uv venv
. .venv/bin/activate
uv pip install .
```

</details>

With the checkout’s CLI and Unbound available, run these commands in one
shell. Keep the shell open for the [evidence exercise](#10-trace-a-finding-through-kryptonite).

```sh
export QUREDDY_DNS_MODE=recursive
qureddy scan dns ietf.org --format rich
qureddy scan dns cloudflare.com --format rich
qureddy scan dns badssl.com --format rich
```

Look for these lines from the IETF capture.

```text
QuScore              506 (D) · DNS policy
DNS policy           Signed TLSA records on the mail route
Direct publication   0/375 units · 0/5 criteria fully met
Coverage             7/7 controls assessed
```

### How the resolver feeds the report

During the recursive runs the CLI started a temporary **Unbound**
validator on the same machine. QuReddy authenticated that local DNS
connection using a certificate created for the scan. Unbound queried
authoritative servers over UDP or TCP and validated the DNS records
starting at the root.

[![QuReddy asks local Unbound over DNS over TLS. Unbound checks authoritative answers. Source observations feed scoring and findings in ScanResult, then native reports, CycloneDX and finding exports.](../diagrams/masterclasses/dns-evidence-flow.svg)](../diagrams/masterclasses/dns-evidence-flow.svg)

Trace one answer through the [collector](../../src/qureddy/scanners/common/dns_query.py)
and [report builder](../../src/qureddy/scanners/dns/report.py).
The DNS observation records its source and validation result. A score
factor can cite the observation even when it produces no finding. A
finding can link back to that same evidence ID.

The next view compares the Cloudflare and BadSSL reports in BreachSAFE’s KRYPTONITE
graph. The DNS evidence establishes which routes have authenticated
TLSA records. The gateway still has to present a matching certificate.

[![KRYPTONITE compares the saved DNS assessments. Cloudflare scored 850 A+ and BadSSL scored 300 F with two findings.](../images/dns/kryptonite-comparison.png)](../images/dns/kryptonite-comparison.png)

## 7. Trace Cloudflare’s mail route

The bank’s partner uses an outside mail provider. Who controls the route
when the domain and the gateway are in different DNS zones?

Take one of Cloudflare’s four destinations,
`mxa.global.inbound.cf-emailsecurity.net`. Two DNS branches have to validate
before a sender can use DANE to authenticate the route for Cloudflare.

[![Cloudflare scored 850 A+ with signed TLSA records on all four mail routes and seven controls assessed.](../images/dns/cloudflare-report.png)](../images/dns/cloudflare-report.png)

[![The .com branch authenticates Cloudflare’s MX selection. The .net branch authenticates the TLSA associations for the selected host. A separate SMTP connection supplies the gateway key.](../diagrams/masterclasses/dns-route-branches.svg)](../diagrams/masterclasses/dns-route-branches.svg)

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

[![Captured DNS headers for ID 3C E9 and a byte map of the reply. Four MX records and one signature produce an answer count of five. OPT is in the additional section.](../diagrams/masterclasses/dnssec-message.svg)](../diagrams/masterclasses/dnssec-message.svg)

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

[![The .com key 65344 authenticates the DS set. Child key 2371 authenticates the DNSKEY set containing key 34505, which authenticates the MX records. The MX signature key tag is 86 C9 in hexadecimal.](../diagrams/masterclasses/dnssec-signatures.svg)](../diagrams/masterclasses/dnssec-signatures.svg)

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

[![KRYPTONITE matches the DS for key tag 2371 to Cloudflare’s DNSKEY through matchesKeyDigest.](../images/dns/cloudflare-delegation.png)](../images/dns/cloudflare-delegation.png)

The DNSKEY fingerprint shown in the graph hashes the key data alone.
Follow `matchesKeyDigest` to see how the DS, which also covers the name,
binds the key to this domain.

**Why does 2371 look familiar?** Compare the two captures. QuReddy found
the same full key fingerprint for tag 2371 in both zones. Each parent
published a different DS digest. Prefixes are shown here for readability.

| Zone | Key fingerprint | DS digest |
| --- | --- | --- |
| `ietf.org` | `098f7012a6bc…` | `b1ae88aff068…` |
| `cloudflare.com` | `098f7012a6bc…` | `32996839a6d8…` |

The domain name is part of the DS input. A shared tag alone would only
identify candidates. Compare the fingerprints and verify the full DS
against the correct owner. For the bank, include the **zone name** in
every DNS signing key inventory entry.

See the [DNSSEC trust chain](../concepts/dnssec.md),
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
and [QuReddy’s DANE coverage guide](../concepts/smtp-dane.md).

### When an A+ mail route fails authentication

Could the bank’s DNS team earn full credit while a partner still
queues mail? We ran a **separate single-gateway lab** twice to find out.
Each run used a fresh certificate
and one signed `3 1 1` association. We collected the gateway’s certificate
over SMTP STARTTLS and compared the full SHA-256 digests. The selector
`1` means the input is the certificate’s public key and algorithm
information (SubjectPublicKeyInfo, or SPKI) in its standard DER binary
encoding. The diagram shows the first 12 hexadecimal characters of each digest.

[![Both lab runs earned 850 A+. The first TLSA digest and peer key matched at 4ac532de57d4. The simulated stale digest d5480a702fe3 differed from the live key 8f75ad1d341b.](../diagrams/masterclasses/dane-key-match.svg)](../diagrams/masterclasses/dane-key-match.svg)

**Why the scores match.** Both DNS scans authenticated the MX answer and
found a usable, signed TLSA association. That earns all 125 DANE publication
units. The second handshake exposed a mismatch. [RFC 7672 §3.2](https://www.rfc-editor.org/rfc/rfc7672.html#section-3.2)
requires a sender enforcing DANE to withhold delivery through that gateway.
We measured the certificates and DNS answers. The delivery decision follows
from the standard.

### Rotate a gateway key without delaying mail

One partner cached yesterday’s signed TLSA answer. Another asks after
the change. **When can both accept the new key?** In this example the
TLSA time to live (TTL) stays at 3,600 seconds. A and B stand for the
SHA-256 digests of the old and new public key information. Both records
use `3 1 1` at the same gateway name.

[![At 09:00 all authorities publish both digests. The gateway keeps A for two one-hour TTLs. From 11:00 deploy B, verify every server, then remove A. A sender still caching only A would reject an early switch to B.](../diagrams/masterclasses/tlsa-rollover.svg)](../diagrams/masterclasses/tlsa-rollover.svg)

At **09:10**, an old cache may allow only A. A fresh lookup allows either
key. Keeping A on the gateway serves both senders. Count at least **two
TTLs** from the time every authoritative server publishes both digests.
Here that puts the earliest planned switch at **11:00**.

Leave both records in place during the rollout. Check the certificate
presented by **each server behind the MX name**, including backup instances.
Retire A only after every active server presents B and a DANE sender
authenticates the route. Repeat for each MX name. A single successful
delivery may have used a different gateway.

See [RFC 7671 §8.1](https://www.rfc-editor.org/rfc/rfc7671.html#section-8.1)
for a planned key change with fixed TLSA fields. Changing a selector,
usage or digest algorithm requires [a separate transition](https://www.rfc-editor.org/rfc/rfc7671.html#section-8.4).

## 8. Find the gap in the BadSSL mail route

The bank’s incident team has a certificate from the server a partner
reached. How can it establish that this was an authorized destination?

BadSSL’s MX answer listed five Google destinations. The first question for
a sender is whether it can authenticate **BadSSL’s choice of Google**.

[![BadSSL DNS report. Mail routing lacks DNSSEC protection. The score is 300 F with all seven controls assessed.](../images/dns/badssl-report.png)](../images/dns/badssl-report.png)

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

[![KRYPTONITE Evidence for MX badssl.com shows publication routes, response answer and DNSSEC insecure.](../images/dns/badssl-mx.png)](../images/dns/badssl-mx.png)

QuReddy recorded **verified NSEC3 Opt-Out**. The parent zone signed a
range that permits omission of unsigned delegations. The individual
delegation remains unproven. Investigating an actual change of destination
would require additional evidence, such as the sender’s delivery logs.
See [RFC 5155 §§6–7](https://www.rfc-editor.org/rfc/rfc5155.html#section-6).

[![With AD clear QuReddy asks for delegation evidence. An exact unsigned delegation or a verified Opt-Out span produces insecure. An inconclusive check leaves trust indeterminate. BadSSL followed the Opt-Out branch.](../diagrams/masterclasses/dnssec-denial.svg)](../diagrams/masterclasses/dnssec-denial.svg)

In the BadSSL report, the MX observation contains
`optout_span: "badssl.com"`. The [delegation check](../../src/qureddy/scanners/common/dns_delegation.py)
first looks for an exact denial. For an Opt-Out interval the
[proof verifier](../../src/qureddy/scanners/common/dns_optout.py)
checks the parent’s authenticated DNSKEY set and verifies signatures on
the SOA and NSEC3 records. The narrower claim is that the signed interval
covers this name. The `unsigned_delegation` field stays empty.

For the bank, compare the partner’s recorded destination with the
approved MX list at the time of delivery. A missing trust chain leaves
the selection open to question. To establish that a route actually
changed, obtain the historical answer or a delivery log.

### What would the sending server do?

| Evidence available to the sender | Delivery decision |
| --- | --- |
| Secure MX, usable secure TLSA, matching server key | A DANE sender can deliver over authenticated TLS. |
| Secure MX, usable secure TLSA, no matching server key | The DANE sender must reject that connection. It can try another eligible server or queue the message. |
| Secure MX, secure TLSA records, sender can use none of their formats | DANE still requires encryption. It cannot authenticate the gateway with those records. |
| Secure MX, authenticated proof that TLSA is absent | DANE imposes no TLS requirement on that route. Check other transport policies. |
| Insecure MX, valid cached MTA-STS policy in `enforce` mode | An MTA-STS sender checks the MX name against policy and requires a trusted certificate for that name. |
| Insecure MX, no enforced transport policy | The sender may use opportunistic TLS. Its own policy determines whether it can deliver without encryption. |
| Temporary DNS failure during DANE discovery | A DANE sender defers the affected route. A failed lookup cannot establish that no policy exists. |

**An unusable record and a mismatch have different consequences.** A sender
that understands `3 1 1` and computes a different digest has a mismatch.
It must skip that gateway if no usable association matches. It cannot
treat the record as an unsupported format and continue with encryption alone.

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

The bank’s review board asks how `ietf.org` could have an authenticated
route and still score **506 D**. Read down the IETF column. Both trust
controls earned full credit. The other five publication checks earned zero.

| Control | What QuReddy credited | IETF | Cloudflare | BadSSL |
| --- | --- | ---: | ---: | ---: |
| SPF | Hard-fail fallback after evaluating the preceding mechanisms | 0 | 100 | 0 |
| DMARC | Direct policy requests rejection | 0 | 150 | 0 |
| MTA-STS | Policy indicator published | 0 | 25 | 0 |
| TLS-RPT | Destination for TLS reports published | 0 | 50 | 0 |
| CAA | Direct certificate issuance restriction | 0 | 50 | 0 |
| DNSSEC | Resolver authenticated the policy responses | 100 | 100 | 0 |
| DANE | Usable authenticated TLSA records for every selected route | 125 | 125 | 0 |
| **Policy units** | | **225** | **600** | **0** |
| **DNS QuScore** | **All seven assessed** | **506 D** | **850 A+** | **300 F** |

QuReddy found no SPF hard-fail fallback for `ietf.org` and read a direct
DMARC policy of `none`. The MTA-STS indicator, TLS reporting destination
and direct CAA restriction were absent at the queried names. All five controls were assessed.

QuReddy maps 600 units onto a scale from 300 to 850. It rounds to the
nearest whole point, with halves rounded up.

```text
QuScore = 300 + round_half_up(550 × earned units / 600)
```

For the IETF capture, `550 × 225 / 600 = 206.25`. Adding 206 to the
base of 300 gives **506**. For the bank, decide which missing controls
matter to the change under review. An SPF change cannot repair a
gateway key mismatch.

### How can an A-rated domain authorize every sender?

We kept the other six controls at full credit and changed the SPF record
in the signed lab. The lab models a domain that receives mail and sends none.

| Published SPF policy | Which senders pass? | SPF units | DNS QuScore |
| --- | --- | ---: | --- |
| `v=spf1 -all` | None | 100 | **850 A+** |
| `v=spf1 +all` | Every sender | 0 | **758 A** |
| `v=spf1 ip4:0.0.0.0/0 ip6:::/0 -all` | Every IPv4 and IPv6 sender | 0 | **758 A** |

[![Signed lab report with a catch-all SPF pass, 758 A, 275 of 375 direct publication units and seven controls assessed.](../images/dns/spf-catch-all.png)](../images/dns/spf-catch-all.png)

SPF stops at the first match. In the last row every address matches a
`/0` rule before it reaches `-all`. An unauthorized sender could pass SPF
using the domain as its envelope sender. The six other controls still earn
500 units, enough for an A.

**Review the Medium finding `dns.spf.broad_pass` even when the grade is
high.** Inventory the services that send mail for the domain, replace the
catch-all with their authorized sources and check receiver results for each
service. [Replay the finding offline](../scans/dns.md#reproduce-a-catch-all-spf-finding).

### Why 506 can be provisional

**Coverage counts decisions, including zeroes.** Compare the
[recorded IETF report](../images/dns/ietf-report.png) with a
[synthetic report for `qureddy.test`](../samples/dns/five-controls.pdf).
Both earned 225 units. Only the IETF capture established trust in the mail route.

| Report | Full credit | Zero credit | Unresolved |
| --- | --- | --- | --- |
| **506 D · 7/7** | DNSSEC 100, DANE 125 | SPF, DMARC, MTA-STS, TLS-RPT, CAA | None |
| **506 provisional · 5/7** | DMARC 150, MTA-STS indicator 25, TLS-RPT 50 | SPF, CAA | DANE, DNSSEC |

Which rows in the second report call for a policy review, and which
need a live lookup?

[![QuReddy reports 5/7 assessed. Three controls earn full credit and two earn zero. DANE and DNSSEC have dashes. Completing them could raise the provisional score from 506 to 713.](../images/dns/provisional-controls.png)](../samples/dns/five-controls.pdf)

In the PDF, `evidence/0004` identifies the TXT answer for `qureddy.test`.
The [saved input](../samples/dns/five-controls.json) ends the SPF policy
with `~all`, a soft fail. The hard-fail control earns zero. The dashes on the DANE and
DNSSEC rows mean the offline replay could establish neither trust decision.

From the repository root, reproduce the second result in a fresh directory.

```sh
qureddy scan dns docs/samples/dns/five-controls.json --offline \
  --format pdf --format json -o dns-five
jq '.summary.quscore | {coverage, units, score, rating, gaps, completion_max}' dns-five/scan.json
```

The PDF shows **225/375** for the five direct publication checks and
**225/600** for [all seven controls](../concepts/dns-score.md#a-zero-and-a-gap).
The rating stays `null`. With the five measured results held fixed, full
credit on the two open controls would bring the total to 450 units and
the score to **713**. That is the upper bound for completing this report.
For a real domain, [verify the route live](#repeat-with-a-validating-resolver)
before changing DNS. Review authorized senders before tightening SPF and
check inherited CAA restrictions before changing certificate policy.

### What does an A+ mean for quantum security?

Cloudflare earned every DNS policy unit. Its captured MX signature
used **ECDSA P-256 with SHA-256**. The bank’s review board needs to
distinguish the risk of a forged route from the risk that recorded
mail traffic could be decrypted in the future.

[![DNSSEC signatures authenticate the published route. The SMTP certificate and handshake authenticate the gateway. The negotiated key exchange on each hop determines which sessions to review for long-term confidentiality.](../diagrams/masterclasses/dns-quantum-evidence.svg)](../diagrams/masterclasses/dns-quantum-evidence.svg)

- **Route authenticity.** Inventory each signing algorithm, the zone it
  protects and the provider responsible for changing it. A future ability
  to forge signatures would put the authenticity of new answers at risk.
- **Gateway identity.** Record the certificate key and handshake signature.
  A TLSA digest alone does not identify the negotiated key exchange.
- **Long-term confidentiality.** An adversary could retain encrypted
  sessions for later decryption. For each [recorded hop](email-security.md#check-a-live-smtp-connection),
  obtain the negotiated group and handshake mode from the actual delivery.
  Flag classical-only exchanges for migration review. A successful hybrid
  test today cannot establish how Friday’s messages travelled.

For the bank’s change ticket, record **which deliveries have session
evidence** and who can supply the remaining logs. See [NIST’s guidance on
post-quantum migration](https://csrc.nist.gov/faq#pqc)
and [TLS key establishment](https://www.rfc-editor.org/rfc/rfc9846.html#section-2).

## 10. Trace a finding through KRYPTONITE

**An auditor wants the DNS answer behind BadSSL’s zero DANE credit.**
Will the evidence point to the gateway’s key or the choice of gateway?
First establish what a validated path looks like, then follow the
failed decision to its source. The bank can use the same procedure
when a partner disputes the destination in a delivery log.

Use the shell from section 6 and a fresh folder for each domain. These
commands save a terminal report, JSON evidence, a CycloneDX cryptography
bill of materials (CBOM) and Nuclei findings. Use `jq` to inspect the JSON.
For a printable copy, [install the PDF converter](../reference/cli/documents.md#html-and-pdf-prerequisites)
and add `--format pdf` to the format list.

```sh
qureddy scan dns ietf.org \
  --format rich --format json --format cbom --format nuclei \
  -o ietf-dns

qureddy scan dns cloudflare.com \
  --format rich --format json --format cbom --format nuclei \
  -o cloudflare-dns

qureddy scan dns badssl.com \
  --format rich --format json --format cbom --format nuclei \
  -o badssl-dns
```

### Identify the signing keys

Start with the single IETF route. Which zone signed the TLSA set?
Compare these rows with the [DNSSEC sequence](#dnssec-on-the-wire).

```sh
jq -r '.evidence[].dns as $r
  | $r.details[]?
  | select(.rrtype == "RRSIG")
  | select(.type_covered | IN("DS", "DNSKEY", "MX", "TLSA"))
  | [.type_covered, .signer, .key_tag, $r.dnssec] | @tsv' ietf-dns/scan.json
```

```text
TLSA    ietf.org  34505  secure
DNSKEY  ietf.org  2371   secure
DS      org       11859  secure
MX      ietf.org  34505  secure
```

The same IETF zone signed the MX and TLSA sets. For Cloudflare, follow
the MX destination into a second zone before looking for TLSA signatures.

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

If the mail provider rotates one key, which gateways need a retest?
A digest published on several routes gives the team a list of candidates.
Check the live key on each before retiring an association.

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

With access to BreachSAFE CRYPT, [save each CBOM](../reports/sample-output.md#4-save-a-cbom-in-crypt)
from `scan.cdx.json`. In **Reporting**, open the Cloudflare assessment,
select **Explore in KRYPTONITE** and compare it with BadSSL. See the
[saved comparison](#how-the-resolver-feeds-the-report) or
[verify the findings from JSON](#verify-both-findings-from-the-command-line)
with the CLI files alone.

Choose Cloudflare in **Evidence** and filter for `selectedRoute`.
The four rows connect the MX answer to the TLSA lookups.

[![The selectedRoute filter shows all four TLSA owners linked to Cloudflare's MX record in KRYPTONITE.](../images/dns/cloudflare-routes.png)](../images/dns/cloudflare-routes.png)

Follow one route in **Explore** with **All relationships** selected.
The arrow labels below are the relationship names in the saved graph.

```text
DANE · 125 units
  └── mxSelection ──► MX cloudflare.com
       └── selectedRoute ──► TLSA _25._tcp.mxa.global.inbound.cf-emailsecurity.net
            └── associationDigest ──► SHA-256 10ba…71e0
```

Switch to BadSSL and filter **Evidence** for `basedOn`. Find the DANE row.

[![KRYPTONITE links seven BadSSL policy decisions to source records. DANE points to the MX answer, CAA to the CAA lookup.](../images/dns/badssl-controls.png)](../images/dns/badssl-controls.png)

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

### Trace a weak signature to a CWE

**Which signing methods need replacing?** An operator sees three signature methods
and two Medium findings in [this PDF](../samples/dns/mx-signatures.pdf).
All three methods appear as classical. Only two trigger a Common Weakness
Enumeration (CWE) classification. Each CWE names the type of weakness.

The [synthetic snapshot](../samples/dns/mx-signatures.json) contains one
RRSIG answer with three entries covering MX. The signer name and
signature bytes are placeholders. Replay reads the declared algorithms.
It cannot verify a signature or establish the state of a live domain.

[![Three MX signature entries share evidence/0000. DSA-SHA1 triggers CWE-327 and RSA-SHA1 triggers CWE-328. Ed25519 stays in the inventory. Two CBOM finding annotations cite the corresponding weaknesses in KRYPTONITE.](../diagrams/masterclasses/dnssec-findings.svg)](../diagrams/masterclasses/dnssec-findings.svg)

Start with the [IANA signing rules](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml).
For algorithm **5**, the [scanner](../../src/qureddy/scanners/common/dns_crypto_findings.py)
recognizes RSA with SHA-1. The [rule registry](../../src/qureddy/data/registry.json)
maps `dns.dnssec.weak_signature_hash` to [CWE-328](https://cwe.mitre.org/data/definitions/328.html).
For algorithm **3**, the obsolete DSA signing method itself triggers
[CWE-327](https://cwe.mitre.org/data/definitions/327.html). Algorithm **15**
(Ed25519) triggers neither rule. The report has two actionable findings
even though **0/7** policy controls could be assessed.

**Verify the path.** From the repository root, replay the snapshot into
a fresh output directory. The first query reads the signature metadata.
The second lists the rules, evidence and CWEs in the CycloneDX cryptographic
bill of materials (CBOM).

```sh
qureddy scan dns docs/samples/dns/mx-signatures.json --offline \
  --format json --format cbom --format pdf -o dns-signatures
jq -r '.evidence[].dns.details[] |
  [.type_covered, .algorithm, .algorithm_name] | @tsv' dns-signatures/scan.json
jq -r '.annotations[] | .text | split("\n")[] |
  select(test("^(Rule ID|Evidence IDs|CWE): "))' dns-signatures/scan.cdx.json
```

```text
MX    15    ED25519
MX    3     DSA
MX    5     RSASHA1
Rule ID: dns.dnssec.obsolete_signature
Evidence IDs: evidence/0000
CWE: CWE-327
Rule ID: dns.dnssec.weak_signature_hash
Evidence IDs: evidence/0000
CWE: CWE-328
```

In the [saved CBOM](../samples/dns/mx-signatures.cdx.json), find each
annotation’s `bom-ref`. We matched both references to `cites` relationships
in the saved KRYPTONITE graph. The finding hash starting with `01fe82e0`
links to `CWE-327` and `07f68512` links to `CWE-328`. Both findings refer to
`evidence/0000`.
The [registry](../reference/json-schema.md#finding-registry) leaves the
CVSS score unset. A timeout or a `bogus` verdict alone identifies no
signing method. A [SHA-1 delegation digest](../concepts/dnssec.md#which-algorithm-needs-replacing)
can also trigger CWE-328. Check the rule ID to identify which record to change.

**On a live zone**, ask the DNS operator to identify the active signer
and coordinate the [rollover](#diagnose-a-failed-key-rotation) with the
registrar. Confirm that the new chain validates and that fresh MX
answers have stopped carrying the old signatures. A standby DNSKEY
alone cannot tell you which key signed the MX records.

## 11. Close the gap and prove the fix

### Resolve the bank’s Monday incident

**Keep the old gateway under the bank’s control.** The test message
reached the backup and one authoritative server still advertises the
old host. Disconnecting it now could interrupt deliveries. Releasing a
destination while senders still select it puts confidential mail at risk.

[![In the bank exercise one authority still publishes mx1, the new mx3 key fails the TLSA check, and the successful test reached backup mx2. Check each route independently before retiring mx1.](../diagrams/masterclasses/dns-gateway-cutover.svg)](../diagrams/masterclasses/dns-gateway-cutover.svg)

Use the three observations to decide which failure each team can
reproduce and where the investigation still needs a partner’s log.

| Observation | Diagnosis | Proof of recovery |
| --- | --- | --- |
| One authoritative server still publishes `mx1`. The others publish `mx3`. | Clients can repopulate their caches with the old route. Compare the zone revision (SOA serial) and the actual MX sets on every server. | Each server publishes the approved set. Independent resolvers agree after the previous TTL expires. |
| The new gateway presents a key that matches none of its usable signed TLSA records. | Senders enforcing DANE skip that gateway. Check the partner’s queue log for its attempt to reach the backup. | The gateway presents an approved key matching a current association. A DANE sender authenticates a test delivery. |
| The bank’s own message arrived through `mx2`. | The successful test used the backup. The preferred route still needs a separate check. | Delivery logs identify the gateway and authentication result for each tested route. |

These observations are illustrative. The [signed lab](#when-an-a-mail-route-fails-authentication)
isolates the key mismatch and shows why the DNS score can stay at 850.

**One question remains.** Why did a partner queue the message when the
bank’s test reached `mx2`? Obtain the partner’s attempt log for `mx2`,
including the time, connection result and policy in force. Without it,
the team can explain the rejected primary but cannot close the queue incident.

### Assign each change

Ask the mail team for all gateways, including backups and any provider
that filters mail before it reaches a mailbox.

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

Test `mx2` separately from `mx3`. A successful connection to the preferred
gateway can hide a broken backup until the next outage. Confirm from the
partner’s log that a previously queued message reached an approved gateway.

For each gateway, verify the DNSSEC chain, match the active key against
the authenticated TLSA set and confirm a delivery through that route.
Save the new CBOM and compare both revisions in KRYPTONITE. Follow each
`selectedRoute` from the MX record and retain the corresponding SMTP log.

**Retire `mx1` only after** all authorities publish the approved routes,
the old MX TTL has elapsed, independent resolvers agree and partner logs
show successful delivery through the replacements. Check the remaining
queues and the old host’s traffic before releasing the address.

The final review should answer three questions.

1. **Who can receive our mail?** Show the authenticated MX set.
2. **How does the sender recognize each gateway?** Show the TLSA match or
   the enforced MTA-STS checks.
3. **How was this message protected in transit?** Show the negotiated TLS
   session for each hop you can document. The [email security masterclass](email-security.md)
   walks through a delivery.
