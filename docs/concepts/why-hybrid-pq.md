<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Understanding the quantum threat to recorded TLS traffic

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Concepts](README.md)

**A recorded TLS session can be opened years later.** We recorded one
in our lab and opened it: a single 32-byte private key turned the
traffic of an X25519 session into a request carrying a bearer token,
shown in [Figure 1](#fig-1). An adversary who records today and defeats
X25519 later needs nothing else.

**A post-quantum signature does not prevent this.** Our lab server
presented one ML-DSA-87 certificate and negotiated TLS 1.3 with
AES-256-GCM on every connection. Authentication and key exchange are
decided separately, and only the second one protects a recording.

> [!IMPORTANT]
> **TWO BYTES DECIDE IT.** 
>
> At offset **115** of the ServerHello, the server names the group it
> agreed to. Everything else in these two
> [recorded sessions](../samples/tls/fallback/tls-fallback.pcapng) matches.
>
> | Frame | Bytes | Group | A recording of it |
> | ---: | --- | --- | --- |
> | 7 | `11 ec` | X25519MLKEM768 | 🟢 Stays closed |
> | 33 | `00 1d` | X25519 | 🔴 **Opens** |
>
> One checkbox on a listener decides which side of that line a service
> sits on, and every recording it has already made.

Recordings already taken keep the exchange they were made with, so
upgrading later leaves them in an adversary’s hands. For financial
records, health information and other long-lived secrets, the
[harvest now, decrypt later risk](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography)
lasts as long as the information stays sensitive. The decision in front
of a service owner is whether to accept an X25519-only connection today.
[Follow the six steps](#25-open-the-recorded-x25519-session) that opened
ours.

<a id="fig-1"></a>
[![The same frames of stream 1, before and after one private key. As recorded, frames 41, 43 and 45 read Application Data. With the client X25519 private key added, frame 43 reads GET /statement.json and the dissection shows the Authorization bearer token.](../images/tls-fallback-before-after.png)](#25-open-the-recorded-x25519-session)

**Figure 1.** Stream 1 before and after one private key

[**Open the recorded session**](#25-open-the-recorded-x25519-session) ·
[Read the Wire Trace](#24-read-the-four-connections-in-qureddy-app) ·
[Compare the ServerHello fields](#26-read-the-serverhello-bytes) ·
[Hybrid required · 765 A (PDF)](../samples/tls/hybrid-required.pdf) ·
[Hybrid optional · 689 B (PDF)](../samples/tls/hybrid-optional.pdf)

## Contents

**[Part 1 · The threat and the decision](#part-1-the-threat-and-the-decision)**

- [1.1 What a recording keeps](#11-what-a-recording-keeps)
- [1.2 Where confidentiality fails](#12-where-confidentiality-fails)
  - [Passive collection on carrier networks](#passive-collection-on-carrier-networks)
  - [HTTPS interception in Kazakhstan](#https-interception-in-kazakhstan)
  - [What each peer observed](#what-each-peer-observed)
- [1.3 What a quantum adversary changes](#13-what-a-quantum-adversary-changes)
  - [Confidentiality of recorded sessions](#confidentiality-of-recorded-sessions)
  - [Authentication of new connections](#authentication-of-new-connections)
  - [What forward secrecy covers](#what-forward-secrecy-covers)
  - [Which sessions remain confidential](#which-sessions-remain-confidential)
- [1.4 How to establish the scope of exposure](#14-how-to-establish-the-scope-of-exposure)
  - [What a TLS metadata archive reveals](#what-a-tls-metadata-archive-reveals)
  - [Which requests crossed an exposed connection?](#which-requests-crossed-an-exposed-connection)
- [1.5 TLS termination and the origin connection](#15-tls-termination-and-the-origin-connection)
- [1.6 Migration and acceptance criteria](#16-migration-and-acceptance-criteria)
- [1.7 Continuous verification](#17-continuous-verification)
  - [Measuring usage and retest coverage](#measuring-usage-and-retest-coverage)
  - [Detecting a policy regression](#detecting-a-policy-regression)
**[Part 2 · The same thing on the wire](#part-2-the-same-thing-on-the-wire)**

- [2.1 The lab](#21-the-lab)
- [2.2 The hybrid session, step by step](#22-the-hybrid-session-step-by-step)
- [2.3 The classical session, step by step](#23-the-classical-session-step-by-step)
- [2.4 Read the four connections in QuReddy App](#24-read-the-four-connections-in-qureddy-app)
- [2.5 Open the recorded X25519 session](#25-open-the-recorded-x25519-session)
- [2.6 Read the ServerHello bytes](#26-read-the-serverhello-bytes)
  - [Where the visible handshake ends](#where-the-visible-handshake-ends)
- [2.7 Measuring hybrid enforcement with QuReddy](#27-measuring-hybrid-enforcement-with-qureddy)
  - [Three completed handshakes and one refusal](#three-completed-handshakes-and-one-refusal)
  - [Compare the saved handshakes in TShark](#compare-the-saved-handshakes-in-tshark)
  - [Reading the X25519MLKEM768 report](#reading-the-x25519mlkem768-report)

# Part 1 · The threat and the decision

## 1.1 What a recording keeps

A passive observer can copy encrypted traffic while both endpoints
report success. The copy keeps the exchange the peers negotiated at the
time of transmission, so a session recorded today is judged by the
group it agreed to then. Which records would stay confidential if the
classical exchange failed?

[Part 2](#part-2-the-same-thing-on-the-wire) answers that question on
the wire, with a lab capture and the keys we recovered from it. Part 1
sets out what the answer costs a service owner.

## 1.2 Where confidentiality fails

**A passive observer and a TLS intermediary leave different evidence.**
The first can retain ciphertext while the client still authenticates
the intended service. The second becomes a TLS peer. Compare those
paths with the restricted client in the last row.

<a id="fig-2"></a>
[![A direct TLS session, the same session copied at a fiber tap, two independent sessions terminated at an intermediary, and a lab client restricted to X25519.](../diagrams/explanation/tls-client-trust.svg)](../diagrams/explanation/tls-client-trust.svg)

**Figure 2.** Where a TLS connection can be observed

| Boundary | What changes | Evidence to examine |
| --- | --- | --- |
| Direct TLS | One handshake connects the client and service. | Compare group selection at both ends and check which server identity the client verified. |
| Passive fiber tap | An observer gets a copy. The bytes delivered to the peers can remain identical. | A valid handshake cannot rule out collection. Use independent carrier or incident evidence. |
| TLS interception | The client authenticates the intermediary. A new handshake reaches the origin. | Compare the client’s verified chain and peer with the expected deployment. Correlate both connections at the terminating proxy. |
| Restricted client | The original `ClientHello` offers a smaller set of groups. | Compare the captured offer with the approved client build, effective policy and change history. An X25519 selection alone cannot establish coercion. |

### Passive collection on carrier networks

The [European Court of Human Rights, §§18, 36 and 290](https://hudoc.echr.coe.int/eng?i=001-210078)
describes cross-border fiber collection in Sweden. A separate
[joint government advisory, pp. 10–11](https://www.ic3.gov/CSA/2025/250827.pdf#page=10)
documents state-sponsored packet collection from selected ISP customer
networks. The fiber branch above models the access boundary. Our lab
capture contains only local client and server traffic.

### HTTPS interception in Kazakhstan

In Kazakhstan, [ISPs instructed customers
to install a government root certificate](https://blog.mozilla.org/security/2019/08/21/protecting-our-users-in-kazakhstan/).
A browser trusting the root could show a padlock while an intermediary
read the TLS payload. The same destinations yielded different results
depending on the observation point.

<a id="fig-3"></a>
[![Probes to 6,736 TLS hosts observed injected certificates for 1,598 hosts from Kazakhstan and 459 from North America. The populations may overlap.](../diagrams/explanation/tls-interception-measurements.svg)](../diagrams/explanation/tls-interception-measurements.svg)

**Figure 3.** Injected certificates by observation point

[The measurements](https://censoredplanet.org/assets/Kazakhstan.pdf#page=4)
count hosts per location. In a separate test, [37 of 10,000 domain names](https://censoredplanet.org/assets/Kazakhstan.pdf#page=5)
triggered interception. [Figure 3](https://censoredplanet.org/assets/Kazakhstan.pdf#page=6)
shows a four-day pause. An external probe or a measurement during the
pause could have missed an affected path.

### What each peer observed

The intermediary established **two TLS sessions**. The client saw a
substituted certificate. The research server received a different
`ClientHello` from the intermediary. [The measurements in §§4.2.3–4.2.4](https://censoredplanet.org/assets/Kazakhstan.pdf#page=5)
support the reconstruction below.

<a id="fig-4"></a>
[![Two TLS sessions at the interceptor. The client receives a certificate with the original names and a different public key. The service observes a different ClientHello.](../diagrams/explanation/tls-interception-peers.svg)](../diagrams/explanation/tls-interception-peers.svg)

**Figure 4.** Two TLS sessions at an interceptor

The replacement certificate preserved the subject and Subject
Alternative Name (SAN) fields. The public key differed. On the
research server, the observed `ClientHello` fingerprint differed
from the probe’s. Certificate rotation can also change a key. Check
the expected chain and deployment record before attributing the change.

**Client policy and transcript integrity.** An edit to a hello in
transit leaves honest peers with different handshake transcripts. Correct
verification prevents that altered handshake from completing. A policy
change made at the client before the handshake leaves both transcripts
consistent. If the application itself is compromised, it can expose
plaintext before encryption or after decryption even over hybrid TLS.

## 1.3 What a quantum adversary changes

An organization can retire a server while **years of recorded traffic**
remain in an adversary’s archive. Each recording preserves the exchange
the peers negotiated *at the time of transmission*.

The [NSA reports that adversaries already collect encrypted information](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
for future decryption. [NIST urges faster migration for high-risk systems](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security).
The timing of a quantum capability remains uncertain. The exposure begins
with the **first recording** that will still have value when it arrives.

### Confidentiality of recorded sessions

The decisive evidence is **which exchange established the session keys**.

- **TLS 1.3 with X25519 alone.** In a full handshake *without a pre-shared
  key*, confidentiality depends on X25519. When an adversary can defeat
  that exchange, a complete recording of that session is **readable**.
- **TLS 1.2 with RSA key transport.** Recorded sessions become readable
  when the adversary defeats the RSA key that protected the exchange.

### Authentication of new connections

An **RSA signing key** serves a different purpose. The client checks the
certificate chain and [service name](https://www.rfc-editor.org/rfc/rfc9525.html#section-6).
The server’s [handshake signature](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.2)
proves possession of the corresponding private key.

When an adversary can forge that proof, a client can establish an
encrypted connection to an **impostor** even with *hybrid key exchange*.
Record **key transport** and **authentication** separately in the inventory.

> **Scope of both cases.** This model assumes ML-KEM, ML-DSA, the symmetric
> primitives and the endpoints remain secure. It covers the *TLS payload*.
> Data encrypted *separately by the application* retains that additional
> protection.

### What forward secrecy covers

**Forward secrecy limits the damage from later theft of a long-term
authentication key.** After both peers erase their ephemeral private
keys, traffic keys and other session secrets, stealing the server’s
signing key alone leaves the earlier sessions in A and B protected. [RFC 9846 Appendix F.1](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-F.1)
defines that guarantee.

**The recovery above used a different key.** It started from an
ephemeral X25519 private key, which forward secrecy assumes erased.
A quantum adversary recomputes that key from the public share in the
recording, so erasing it at the endpoints leaves the X25519-only
session exposed.

**A dashboard can give false assurance.** Both sessions can show
`TLS 1.3`, `AES-256-GCM`, a verified certificate and forward secrecy.
Which exchange protected the data? [Figure 19](#fig-19) answers it for
our two sessions.

Record the selected group for each connection. Test the listener with
a classical-only client as well. The first measurement tells you which
sessions used ML-KEM. The second tells you whether the next client
can omit it.

### Which sessions remain confidential

Use the negotiated exchange to classify a recording. The TLS 1.2 rows
describe the protocol. Frames 7 and 33 are our lab handshakes, and the
last row comes from a *separate lab report*.

| | Exchange | Exposure under the stated assumption |
| :---: | --- | --- |
| 🔴 | TLS 1.2 · static RSA transport | **Exposed when the RSA transport key fails.** [RFC 10015 §4](https://www.rfc-editor.org/rfc/rfc10015.html#section-4) prohibits this mode. |
| 🔴 | TLS 1.2 · ECDHE with X25519 and RSA authentication | **Exposed when X25519 fails.** A later compromise of the RSA signing key alone would leave the earlier exchange protected. |
| 🔴 | TLS 1.3 · X25519 alone, frame 33 | **Exposed.** AES-256-GCM relies on keys established through X25519 in this session. We [opened a recording](#25-open-the-recorded-x25519-session) of this exchange. |
| 🟢 | TLS 1.3 · X25519MLKEM768, frame 7 | **Protected while ML-KEM holds.** The exchange includes an independent ML-KEM secret. In our lab, the same attack ended in a rejected tag. |
| 🟢 | TLS 1.3 · [ML-KEM-1024 and ML-DSA-87](../samples/tls/pqc-lab.pdf) | **Protected under the stated assumptions.** ML-KEM-1024 established the secret. ML-DSA-87 authenticated the server under local trust. |

🔴 A recording of this exchange opens when the classical key fails.
🟢 A recording stays confidential while ML-KEM holds.

> [!TIP]
> **How to stay protected.** Three settings move a service from a red
> row to a green one.
>
> 1. **Require a group with ML-KEM** on every listener, such as
>    X25519MLKEM768. Offering it is the first half. Refusing the
>    classical-only client is the second.
> 2. **Retire TLS 1.2 key exchange** for data that must stay
>    confidential. Static RSA and classical ECDHE both sit in red rows.
> 3. **Prove it with two clients.** A hybrid client must connect and a
>    classical-only client must receive an alert, as on port 4444.
>
> Recordings made before the change stay in the row they were made in.
> The date of the change bounds what an adversary can later read.

Prioritize the archive and the live service separately. Use the
**negotiated group and session type** to classify recorded traffic. Inspect
**certificate chains and handshake signatures** to identify which services
will need new credentials and which clients will need new trust anchors.

## 1.4 How to establish the scope of exposure

**One classical handshake. How many sensitive requests crossed it?**
Our [lab trace](#24-read-the-four-connections-in-qureddy-app) gives an exact
answer. One request crossed the X25519-only connection, and we
[read it](#25-open-the-recorded-x25519-session). A production connection can carry many
requests, and a gateway can reuse one origin connection for many clients.
The incident team needs a request count and a confidentiality lifetime
for each class of data.

Two dates bound the risk for each record. The first is when it crossed
the network. The second is when disclosure would cease to cause harm.
A connection log can establish the first. The data owner supplies the
second.

<details>
<summary>Historical example · Delayed access to diplomatic traffic</summary>

The [US National Archives](https://www.archives.gov/files/iwg/declassified-records/rg-263-cia-records/)
holds translations of intercepted Soviet diplomatic telegrams. The
[NSA’s VENONA history](https://www.nsa.gov/Helpful-Links/NSA-FOIA/Declassification-Transparency-Initiatives/Historical-Releases/Venona/)
records nearly two years of analysis before the first successes.
The delay still left intelligence analysts with material worth translating.

</details>

### What a TLS metadata archive reveals

The [NDSS interception study](https://www.icir.org/vern/papers/tls-interception-ndss17.pdf#page=4) examined
**4.36 billion connections** to a Firefox update
server from February 14 to 26, 2016. The authors compared observed hellos with
those expected from the Firefox versions using the service.

<a id="fig-5"></a>
[![Historical interception estimates from three independent samples. Firefox updates 4.0 percent, e-commerce 6.2 percent and US Cloudflare sessions 10.9 percent.](../diagrams/explanation/tls-interception-cohorts.svg)](../diagrams/explanation/tls-interception-cohorts.svg)

**Figure 5.** Interception estimates from three samples

The [published estimates](https://www.icir.org/vern/papers/tls-interception-ndss17.pdf#page=6)
include security products that terminate TLS. A mismatch can flag
possible interception. Attributing it to a particular actor requires
independent evidence. Each percentage belongs to its own population.

### Which requests crossed an exposed connection?

| Evidence retained | Defensible conclusion | Missing evidence |
| --- | --- | --- |
| ClientHello alone | Groups and shares the observed client offered | Final server selection and completion |
| Both hellos | Selected version, suite and group for that exchange | Endpoint verification and request delivery |
| Full encrypted packet trace | Record boundaries, timing and ciphertext retained | Inner content and transaction identity |
| Endpoint and gateway logs | Completed connections and their verified peers | Which requests traversed each leg unless the logs correlate them |

Correlate **opaque request IDs** with both connection IDs at the gateway.
[Classify each request once](../masterclasses/tls-security.md#75-count-each-request-once)
as *verified*, *exposed* or *unresolved*. A confirmed prohibited exchange
on any leg makes the request **exposed**, even if another leg lacks evidence.

If a gateway itself was compromised, include the requests it handled
during the compromise window in the investigation. Retain timestamps,
route IDs and policy revisions. Exclude payloads, session secrets and
authentication tokens from the inventory.

## 1.5 TLS termination and the origin connection

A reverse proxy acts as a TLS server on the inbound connection and a
TLS client on the outbound connection. The two sessions can select
different groups, trust different issuers and carry the same request.
The diagram identifies the two measurement points.

<a id="fig-6"></a>
[![A TLS gateway accepts a hybrid connection and opens an independent connection to the origin. The selected group, peer identity and trust checks belong to each leg.](../diagrams/masterclasses/tls-trust-boundaries.svg)](../diagrams/masterclasses/tls-trust-boundaries.svg)

**Figure 6.** A gateway terminates two TLS legs

The [archived Cloudflare Research scan](../samples/tls/pq.cloudflareresearch.com.json)
measured the public listener at `pq.cloudflareresearch.com:443`.
It recorded both X25519MLKEM768 and standalone X25519 on **separate
inbound connections**. Neither observation establishes the group on
the origin connection. The diagram’s second leg is a reference
architecture. [Cloudflare documents origin policy separately](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/).

For each request, **join the ingress and origin connection IDs** at the
terminator. Record the negotiated group, peer identity, TLS version,
resumption state and time for each connection. Connection pooling can
map many inbound requests to one outbound TLS session. Preserve that
relationship when counting affected requests.

A cached response raises another possibility. The edge can serve a
request without opening an origin connection. In Cloudflare logs,
[`OriginTLSKeyExchangeGroup = UNK`](../masterclasses/tls-security.md#73-interpret-missing-origin-evidence)
also covers a fetch whose exchange is unknown. Confirm whether a fetch
occurred before assigning a missing origin record to the incident.

## 1.6 Migration and acceptance criteria

**Approve key establishment and authentication independently.** In
the [Cloudflare Research PDF](../samples/tls/pq.cloudflareresearch.com.pdf),
`evidence/0000` records hybrid key exchange and an ECDSA P-256 handshake
signature. `evidence/0069` describes the leaf certificate. In the
[local PQC report](../samples/tls/pqc-lab.pdf), the measured exchange
used ML-KEM-1024 and the signature used ML-DSA-87 under local trust.

<a id="fig-7"></a>
[![X25519 and ML-KEM-768 contribute to a single negotiated group. The certificate issuer signature is a separate observation.](../diagrams/explanation/hybrid-session.svg)](../diagrams/explanation/hybrid-session.svg)

**Figure 7.** Key establishment and authentication are separate

| Decision | Evidence required before approval |
| --- | --- |
| Require hybrid exchange | The two bytes at ServerHello offset 115 read `11 ec` on every listener. A supported client completes an approved full handshake on each one. Confirm explicit rejection for each disallowed classical group and protocol version. |
| Verify the service identity | Check the hostname, validated chain, trust anchor and live handshake signature. Record the issuer signature separately. |
| Cover every termination point | Match ingress and origin observations for each supported route, including alternate regions and disaster recovery. |
| Handle resumed sessions | Record [resumption](https://www.rfc-editor.org/rfc/rfc9846.html#section-2.2) and [early data](https://www.rfc-editor.org/rfc/rfc9846.html#section-2.3) separately. The early keys depend on the pre-shared key. A subsequent hybrid selection cannot protect bytes already sent. |
| Investigate exceptions | Capture the client build, effective policy, owner, affected data class and retirement date. Repeat both controls after removal. |

**Was the refusal deliberate?** A timeout leaves that question open.
A fatal alert alongside a successful approved handshake narrows the
cause. Confirm the rejection reason against the listener policy or
the server log.

A successful exchange check can also hide a failed identity check. In
a [separate lab assessment](../masterclasses/tls-security.md#76-a-higher-score-with-a-failed-trust-check),
the listener refused X25519 and scored **710 B+**. The client still
could not verify the chain. Keep the trust decision open until an
intended client authenticates the service.

## 1.7 Continuous verification

**Cloudflare reported that 99.2% of its post-quantum TLS 1.3
connections to the studied origins completed without a retry.** An
adoption dashboard that displays 99.2% would give the wrong answer.
The [rollout report](https://blog.cloudflare.com/automatic-key-exchange-for-origins/)
used a different population for each measurement.

<a id="fig-8"></a>
[![Cloudflare initially preferred X25519 for about 64 percent of domains, X25519MLKEM768 for 33 percent and other classical curves for 3 percent. Among post-quantum TLS 1.3 origin connections, 99.2 percent completed without a retry.](../diagrams/explanation/tls-origin-rollout.svg)](../diagrams/explanation/tls-origin-rollout.svg)

**Figure 8.** Cloudflare rollout figures by population

| Published observation | Population | What changed |
| --- | --- | --- |
| About **33%** preferred X25519MLKEM768 | Domains in the initial rollout | Cloudflare selected a hybrid preference for about one domain in three. |
| About **25 billion → 45 billion** per day | Post-quantum connections to the studied origins | Daily volume grew by roughly 20 billion connections. |
| **0% → 99.2%** completed without a retry | Post-quantum TLS 1.3 connections to those origins | Almost all completed without a `HelloRetryRequest`, saving a round trip. |

Measure each connection leg over the same interval. Count pure
post-quantum groups separately from hybrid groups. To estimate
the effect on confidential data, switch the unit from handshakes
to requests.

### Measuring usage and retest coverage

| Signal | Numerator | Denominator |
| --- | --- | --- |
| Hybrid use | Full handshakes selecting an approved hybrid group | All completed full handshakes on the same leg |
| Exposure to classical exchange | Distinct requests with a confirmed classical-only leg | All in-scope requests |
| Missing evidence | Distinct requests lacking a required connection record | All in-scope requests |
| Policy regression | Previously enforcing listeners now accepting a prohibited control | Previously enforcing listeners with conclusive retests |
| Retest coverage | Previously enforcing listeners with conclusive retests | All previously enforcing listeners scheduled for retest |

Assign [one status per request](#which-requests-crossed-an-exposed-connection).
A request with one prohibited classical leg and one unknown leg counts
as **exposed**. It also contributes to the *missing evidence* rate.
Count distinct request IDs when combining the two metrics.

### Detecting a policy regression

Treat a **newly accepted prohibited group** as a regression even if the
primary handshake still selects X25519MLKEM768. Repeat both controls
after client, certificate, proxy or routing changes. A timeout reduces
coverage and leaves that listener’s status unresolved.

Return to our [four lab attempts](#24-read-the-four-connections-in-qureddy-app).
Both listeners accepted the hybrid client. Counting only successful
hybrid checks gives **2 of 2**. Counting listeners that also refused
the X25519-only client gives **1 of 2**. The second measure identifies
the policy difference that the first one misses.

# Part 2 · The same thing on the wire

Every number in Part 1 came from one loopback capture. This part shows
the lab that produced it, the two sessions side by side, and the keys
we recovered from the recording.

## 2.1 The lab

One server answers both kinds of client, and a packet capture keeps
everything it says.

**Our lab.** Everything runs on loopback on one machine.
[`run_lab.sh`](../samples/tls/fallback/run_lab.sh) starts the capture,
two OpenSSL 3.5 listeners and four client connections. [Figure 9](#fig-9)
shows what each client offered and what each listener answered.

<a id="fig-9"></a>
[![The lab: a client connects four times over loopback while dumpcap records every packet. Port 4443 completes a hybrid session in frames 5 and 7 and accepts X25519 alone in frames 31 and 33. Port 4444 completes a hybrid session in frames 57 and 59 and answers the X25519-only offer in frame 83 with a fatal alert in frame 85.](../diagrams/explanation/tls-fallback-lab.svg)](../diagrams/explanation/tls-fallback-lab.svg)

**Figure 9.** The lab: two listeners, four connections

| Stream | Client offers | Listener | Result | Hellos and request |
| ---: | --- | --- | --- | --- |
| 0 | X25519MLKEM768 | 4443 | 🟢 Handshake and request | 5 → 7, request 17 |
| **1** | **X25519** | **4443** | 🔴 **Handshake and request** | **31 → 33, request 43** |
| 2 | X25519MLKEM768 | 4444 | 🟢 Handshake and request | 57 → 59, request 69 |
| 3 | X25519 | 4444 | 🟢 Fatal alert 40 | 83 → 85 |

Both listeners present the same ML-DSA-87 certificate and offer only
`TLS_AES_256_GCM_SHA384`. Each completed connection sends one request
for a fabricated account record, carrying a fabricated bearer token.
Our lab client verifies the server `Finished` MAC and skips certificate
validation. Run the lab yourself with OpenSSL 3.5, Wireshark’s `dumpcap`,
Python 3.15 and `cryptography`.

```sh
sh run_lab.sh /tmp/tls-fallback-lab
```

The [capture](../samples/tls/fallback/tls-fallback.pcapng) holds **90
loopback packets**, and every frame number on this page refers to it.

**Frame 7 is where the decision lands.** `dumpcap` numbers each packet
it writes, 1 to 90. Frame 7 is the seventh: **4,152 bytes** from port
**4443** back to the hybrid client, carrying the ServerHello that names
the group for the rest of that session. Frame 33 is the same reply to
the X25519-only client, the same length, with two bytes changed.

| Frame | Direction | Carries | Session |
| ---: | --- | --- | --- |
| 5 | client → 4443 | ClientHello offering X25519MLKEM768 | Stream 0 |
| **7** | **4443 → client** | **ServerHello selecting `0x11EC`** | **Stream 0** |
| 31 | client → 4443 | ClientHello offering X25519 alone | Stream 1 |
| **33** | **4443 → client** | **ServerHello selecting `0x001D`** | **Stream 1** |

Sections A and B follow those two sessions. Later we
[read one of their requests](#25-open-the-recorded-x25519-session) from
the recording.

## 2.2 The hybrid session, step by step

In frame 7, the server selects one group that combines two mechanisms.
[Figure 10](#fig-10) follows that session from the offer to the recording.
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) supplies the
post-quantum contribution. X25519 supplies the classical contribution.

<a id="fig-10"></a>
[![Hybrid handshake on port 4443. Frames 5 and 7 carry public shares. Each peer combines two 32-byte secrets locally, authenticates the handshake and derives separate traffic keys for each direction.](../diagrams/masterclasses/tls-handshake.svg)](../diagrams/masterclasses/tls-handshake.svg)

**Figure 10.** Hybrid handshake on port 4443, steps A1 to A5

**A1 · Group selection.** The client lists the hybrid group in `supported_groups`
and supplies its public material in `key_share`. Frame 7 selects
**group `0x11EC`** and **cipher suite `0x1302`** in separate fields.

**A2 · Shared secret.** The server uses the client’s ML-KEM
public key to generate a secret and a ciphertext. The client uses its
private key to obtain the same secret from that ciphertext. Each peer
also combines its own ephemeral X25519 private key with the other
peer’s public share. Both assemble the same **64 bytes locally**, with
the 32-byte ML-KEM secret first and the 32-byte X25519 secret second.
[RFC 10024 §4.3](https://www.rfc-editor.org/rfc/rfc10024.html#section-4.3)
defines this order for X25519MLKEM768.

**A3 · Server authentication.** The [TLS key schedule](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1)
uses the shared secret and the handshake transcript to derive handshake
keys. Under that protection, the client checks the certificate chain,
service name and server signature. Each peer verifies the other’s
`Finished` message.

**A4 · Record protection.** TLS derives separate application traffic secrets
for each direction. A sender’s AES-256-GCM write key protects
its records until the next key update or the end of the connection.

**A5 · Confidentiality of the recording.** When X25519 fails, ML-KEM
still protects this exchange, assuming secure implementations, symmetric cryptography
and ML-KEM. [RFC 9958 §13.1](https://www.rfc-editor.org/rfc/rfc9958.html#section-13.1)
describes the hybrid confidentiality property.

## 2.3 The classical session, step by step

In our lab, we configured the client to offer **X25519 alone**. The handshake
succeeded. The server still presented its **ML-DSA-87** certificate.
[Figure 11](#fig-11) is the same walkthrough for that session.

*Threat model.* Assume an adversary can influence the client’s policy
before it connects and independently retain a copy of the traffic.
The client reaches the intended server. The observer has no access
to application memory or private keys.

<a id="fig-11"></a>
[![A restricted client offers X25519 in frame 31. The server accepts in frame 33. Each endpoint has one 32-byte exchange secret. In the threat model a passive tap copies public messages and ciphertext while both peers verify the handshake.](../diagrams/masterclasses/tls-handshake-exposure.svg)](../diagrams/masterclasses/tls-handshake-exposure.svg)

**Figure 11.** Classical handshake on port 4443, steps B1 to B6

**B1 · Client offer.** Frame 31 offers only X25519. In frame 33 the
server selects **group `0x001D`** on the *first attempt*. The version
remains TLS 1.3 and the cipher suite remains `0x1302`.

**B2 · Shared secret.** Each endpoint uses its ephemeral
private key and the peer’s 32-byte public share to compute the same
X25519 secret. That 32-byte secret is the **sole key exchange input**.
The public shares travel on the wire. The secret stays *at the endpoints*.

**B3 · Handshake verification.** The original offer already reflected the restricted
policy. Both peers verify the same transcript. A successful
[`Finished` check](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.3)
can coexist with an unauthorized client configuration.

**B4 · Passive collection.** In the model, the observer retains the handshake and
encrypted records without changing a byte. AES-256-GCM protects
the traffic with keys derived from this connection’s secrets.

**B5 · Forward secrecy.** When an adversary can defeat X25519, the TLS
records in a complete capture of this session lose confidentiality. We
[open such a recording](#25-open-the-recorded-x25519-session) below.

**B6 · Server enforcement.** The listener on **port 4444** rejected
the X25519-only client in frame 85, before it could send application data.

## 2.4 Read the four connections in QuReddy App

**Four ClientHellos, three ServerHellos.** Where did the fourth
connection end? These screenshots follow our [saved lab capture](../samples/tls/fallback/tls-fallback.pcapng)
in BreachSAFE QuReddy App’s Wire Trace viewer. We loaded a copy into
an isolated run directory for offline review.

**1. Find the missing reply.** The `hello` filter shows seven of the 90
packets. Pair each client port with the server reply in the opposite
direction. The client on port **54281** sent frame **83** to the listener
on **4444**. Its reply falls outside this filter.

<a id="fig-12"></a>
[![QuReddy App Wire Trace filtered to seven hello packets. Frame 83 is the fourth Client Hello. Only three Server Hello rows appear.](../images/tls-wire-hellos.png)](../images/tls-wire-hellos.png)

**Figure 12.** Four ClientHellos and three ServerHellos in Wire Trace

**2. Match the return path.** The `alert` filter shows one row. Frame
**85** travels from **4444** back to **54281**. That response rules out
a timeout for this attempt.

<a id="fig-13"></a>
[![Wire Trace shows frame 85 from localhost port 4444 to client port 54281. The alert is fatal and the description is Handshake Failure.](../images/tls-wire-alert.png)](../images/tls-wire-alert.png)

**Figure 13.** The reply to the fourth offer: frame 85

**3. Read the alert.** The expanded entry identifies TCP stream **3**,
fatal severity **2** and [handshake failure **40**](https://www.rfc-editor.org/rfc/rfc9846.html#section-6.2).
The server could not agree on acceptable parameters. The alert leaves
the specific parameter unnamed.

<a id="fig-14"></a>
[![QuReddy App dissection of frame 85. The TLS record version is 0x0303. The two-byte alert reports fatal handshake failure, code 40.](../images/tls-wire-detail.png)](../images/tls-wire-detail.png)

**Figure 14.** Frame 85 dissected: fatal handshake failure 40

**Why does Wire Trace say TLSv1.2?** The decoder displays the
[record header’s legacy version](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.1),
`0x0303`. This attempt ended before a ServerHello selected a protocol
version. Counting it as a successful TLS 1.2 connection would create
a false finding.

**4. Check what changed on the successful connections.** Frames **7**
and **33** both show TLS 1.3, a length of **4,152 bytes** and the same
summary. Their [selected groups differ](#26-read-the-serverhello-bytes).
The words *Application Data* in those rows refer to the
[outer record type](#where-the-visible-handshake-ends). Counting them
as HTTP requests would also give the wrong result.

The [listener comparison](#three-completed-handshakes-and-one-refusal) explains why
the fourth connection failed. To establish who authorized the client’s group list, review
[the client policy and change history](../masterclasses/tls-security.md#did-a-downgrade-occur).

## 2.5 Open the recorded X25519 session

**B5 makes a claim: a recording of an X25519-only session loses its
confidentiality.** This section tests it. We recorded stream 1, gave the
observer the single number a quantum computer would compute, and read
the traffic.

**1. The observer holds a complete recording.** Every protected frame
in stream 1 reads `Application Data`. Frames 31 and 33 also carry the
two 32-byte X25519 public shares in the clear. The screenshots filter
Wire Trace on client port `54279`.

<a id="fig-15"></a>
[![QuReddy App Wire Trace showing stream 1 as recorded. Frames 35, 36, 37, 41 and 43 are labelled Application Data. Frame 43 is selected.](../images/tls-fallback-recorded.png)](../images/tls-fallback-recorded.png)

**Figure 15.** Stream 1 as the observer recorded it

**2. One number is missing.** The session keys follow from the private
key behind either public share. Recovering it classically takes about
2^126 operations. [Shor’s algorithm](https://csrc.nist.gov/pubs/ir/8105/final)
on a large quantum computer recovers it in polynomial time. The
[lab client](../samples/tls/fallback/lab_client.py) stands in for that
attack: we had it save its ephemeral private key to [a file](../samples/tls/fallback/client-x25519.json).
A production client erases it. This is our one departure from
the threat model in B, where the observer holds only the capture.

**3. Every other input is public.** The [recovery script](../samples/tls/fallback/recover_session.py)
takes the capture, the stream number and the private key. It confirms
that the key matches the share in frame 31, then runs the
[TLS 1.3 key schedule](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1).

```sh
python recover_session.py tls-fallback.pcapng 1 \
  9834a99298999965edf8cfc6d33fb81c22abc704e02124019205d6ac54fb0273 recovered.keylog
```

<a id="fig-16"></a>
[![From one private key to the recorded request. Public key shares from frames 31 and 33, then the client X25519 private key the attack supplies, then the shared secret, handshake secret and two AES-256-GCM write keys the key schedule produces, then the request read from frame 43.](../diagrams/explanation/tls-fallback-values.svg)](../diagrams/explanation/tls-fallback-values.svg)

**Figure 16.** From one private key to the recorded request

<details>
<summary>The same values as a table</summary>

| | Value | Where it comes from |
| --- | --- | --- |
| 🔵 Client share | `8752a239…6b595c75` | Frame 31, in the capture |
| 🔵 Server share | `2af12b25…3a9a0d06` | Frame 33, in the capture |
| 🔴 Client private key | `9834a992…54fb0273` | The attack. In our lab, the key file |
| 🟠 X25519 shared secret | `5948fb5f…1ba3ee0d` | Private key and frame 33 share |
| 🟠 Handshake secret | `9117c920…7947df07` | HKDF-SHA384 over the shared secret |
| 🟠 Client AES-256-GCM key | `9803f0eb…8562672f` | Key schedule and the transcript |
| 🟠 Server AES-256-GCM key | `88d34867…b91b495f` | Key schedule and the transcript |

</details>

**4. The recording opens.** With the recovered keys, the same frames
read Certificate, Certificate Verify, Finished and an HTTP request.

<a id="fig-17"></a>
[![QuReddy App Wire Trace showing stream 1 with the recovered keys. Frames 35 to 41 are Certificate, Certificate Verify and Finished. Frame 43 is an HTTP GET for statement.json.](../images/tls-fallback-recovered.png)](../images/tls-fallback-recovered.png)

**Figure 17.** Stream 1 with the recovered keys applied

Frame 43 still carries the same ciphertext. Below it, the dissection
shows what the client sent: the request path and a bearer token.

<a id="fig-18"></a>
[![QuReddy App dissection of frame 43. The TLS record holds encrypted application data. The decrypted HTTP request shows GET /statement.json and an Authorization bearer token.](../images/tls-fallback-request.png)](../images/tls-fallback-request.png)

**Figure 18.** Frame 43 dissected: the request and its bearer token

> [!CAUTION]
> **The session is compromised, and its cipher held throughout.** The
> observer computed the keys the endpoints used, so AES-256-GCM
> decrypted for a third key holder. A 256-bit cipher protects a session
> only as far as the exchange that produced its key.

**5. The same attack stops at the hybrid session.** Stream 0 used
X25519MLKEM768 on the same listener, and its X25519 private key is in
the same key file. The script accepts the key, computes the X25519
secret and fails at the first protected record.

<a id="fig-19"></a>
[![What one recovered private key opens. The lab capture holds four loopback sessions. The same attack recovers the client X25519 private key for both streams. Stream 1 yields the whole 32-byte key exchange secret and the request in frame 43. Stream 0 yields 32 of 64 bytes, and AES-256-GCM rejects the authentication tag.](../diagrams/explanation/tls-fallback-key-chain.svg)](../diagrams/explanation/tls-fallback-key-chain.svg)

**Figure 19.** The same attack on stream 1 and stream 0

| | 🔴 Stream 1 · X25519 | 🟢 Stream 0 · X25519MLKEM768 |
| --- | --- | --- |
| Secret the adversary recovers | **32 of 32 bytes** | 32 of 64 bytes |
| Server `Finished` MAC | Verified | Decryption stops first |
| First protected record | Decrypted | **Tag rejected** |
| Recorded request and response | **Readable** | Ciphertext |

**6. The listener decides which recording an observer gets.** Port
4443 accepted the X25519-only client, and that session is the one that
opened. Port 4444 refused the same client in frame 85.

> [!TIP]
> **Refuse the classical offer.** A listener that requires
> X25519MLKEM768 leaves an observer with ciphertext only after X25519
> falls, while ML-KEM holds.

<details>
<summary>How we know the derivation is correct</summary>

- The private key multiplied by the X25519 base point equals the share
  in frame 31.
- The server `Finished` MAC verifies under the derived handshake keys.
- The four traffic secrets equal the four lines OpenSSL logged for this
  connection with `s_server -keylogfile`.
- TShark accepts the [recovered key log](../samples/tls/fallback/recovered-stream1.keylog)
  and decodes frame 43 as HTTP.

```sh
tshark -n -r tls-fallback.pcapng -o tls.keylog_file:recovered-stream1.keylog \
  -Y 'tcp.stream == 1 && (tls || http)'
python recover_session.py tls-fallback.pcapng 0 \
  788857c7caab4ab3bd9b144977e1448494692fd5089c6040a3cecd1884421852   # exits 1
```

To reproduce the screenshots, [load the capture](../samples/tls/fallback/load_wiretrace.py)
into QuReddy App twice: once as recorded and once with the recovered
key log embedded. [`run_lab.sh`](../samples/tls/fallback/run_lab.sh)
regenerates the capture with fresh keys, so the values above change on
each run.

</details>

## 2.6 Read the ServerHello bytes

[Download the four-stream PCAP](../samples/tls/fallback/tls-fallback.pcapng).
All four connections used the server name `localhost`. The
[Wire Trace overview](#24-read-the-four-connections-in-qureddy-app) pairs
each offer with its reply. The capture itself contains no key log.

**This is the fork in the road, byte for byte.** In Wireshark, decode
TCP ports `4443` and `4444` as TLS if needed. Select the two replies
with this display filter.

```text
frame.number == 7 || frame.number == 33
```

<a id="fig-20"></a>
[![Annotated bytes from two ServerHello records. Both select TLS 1.3 and TLS_AES_256_GCM_SHA384. At frame offset 115 the hybrid group is 11 ec and standalone X25519 is 00 1d.](../diagrams/explanation/tls-adversary-exposure.svg)](../diagrams/explanation/tls-adversary-exposure.svg)

**Figure 20.** ServerHello bytes of frames 7 and 33

| Decimal offset in these frames | Wireshark field | Frame 7 | Frame 33 |
| ---: | --- | --- | --- |
| 65 | `tls.handshake.version` | `03 03` | `03 03` |
| 100 | `tls.handshake.ciphersuite` | `13 02` | `13 02` |
| 109 | `tls.handshake.extensions.supported_version` | `03 04` | `03 04` |
| **115** | **`tls.handshake.extensions_key_share_group`** | **`11 ec` · X25519MLKEM768** | **`00 1d` · X25519** |
| 117 | `tls.handshake.extensions_key_share_key_exchange_length` | `04 60` · 1,120 bytes | `00 20` · 32 bytes |

**Read the negotiated version from extension 43.** TLS 1.3 preserves
`03 03` in the *legacy field*. The **selected version** is `03 04`. The offsets
include the loopback, IP and TCP headers in these frames. Use the
[Wireshark field names](https://www.wireshark.org/docs/dfref/t/tls.html)
across captures because header and extension lengths vary.

**Read the selected group from [extension 51](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.8).** Frame 5 offered a
1,216-byte hybrid share. Frame 7 returned 1,088 bytes of ML-KEM
ciphertext and a 32-byte X25519 share. Frames 31 and 33 each carried
only the 32-byte X25519 share. These lengths measure *public material*.
The [IANA registries](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)
identify the groups and cipher suite.

### Where the visible handshake ends

In frame 7, offset 1,239 starts a compatibility `ChangeCipherSpec`
record. The next five bytes at offset 1,245 are `17 03 03 00 17`.
Here the first `17` is the **outer content type** and the final `00 17`
is the **length**. Both decode to decimal 23.

<a id="fig-21"></a>
[![The record header in frame 7 advertises 23 protected bytes. The inner message type is encrypted. The client verifies the peer and handshake signature locally.](../diagrams/explanation/tls-record-boundary.svg)](../diagrams/explanation/tls-record-boundary.svg)

**Figure 21.** Where the visible handshake ends in frame 7

Wireshark can display **Application Data** during the handshake because
[TLS 1.3 uses outer type 23 for protected records](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.2).
The *inner type* distinguishes handshake messages, alerts and application
data. Our lab trace shows the label on 24 frames and carried **three**
requests, so counting the label would overstate them.

## 2.7 Measuring hybrid enforcement with QuReddy

The server on **4444** refused one client and accepted another. The
[lab configuration](#21-the-lab)
explains the difference: one certificate, one cipher suite, and a group
list that differs between the two listeners.

### Three completed handshakes and one refusal

[Figure 9](#fig-9) shows the four attempts. QuReddy scored each
listener separately: **689 B** for port 4443 and **765 A** for port 4444.

**We held the client offer constant.** Frames 31 and 83 offer X25519 alone.
Port 4443 **accepts** it in frame 33. Port 4444 **rejects** it in frame 85.
Frames 57 and 59 show that the second listener accepts the hybrid
group. This control distinguishes a working listener from an outage.

**Read the alert in context.** Frame 85 carries
`15 03 03 00 02 02 28`. The final two bytes are fatal severity
(`02`) and `handshake_failure` (`28`, decimal 40). The alert alone
does not identify the cause. The known listener policy, single-group
offers and successful hybrid control isolate the difference here.

### Compare the saved handshakes in TShark

Run this offline from the repository root. Group IDs appear in decimal.
`4588` is X25519MLKEM768 and `29` is X25519.

```sh
tshark -n -r docs/samples/tls/fallback/tls-fallback.pcapng \
  -d tcp.port==4443,tls -d tcp.port==4444,tls \
  -Y 'tls.handshake.type == 1 || tls.handshake.type == 2 || tls.alert_message' \
  -T fields -E header=y \
  -e frame.number -e tcp.stream -e tls.handshake.type \
  -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group \
  -e tls.handshake.extensions_key_share_key_exchange_length -e tls.alert_message.desc
```

### Reading the X25519MLKEM768 report

QuReddy reproduced **689 B** and **765 A** in separate scans of the
two listeners. The linked PDFs and CBOMs come from the [earlier
single-listener experiment](../masterclasses/tls-security.md#6-from-post-quantum-support-to-enforcement)
with the same policies. Evidence IDs belong to each report. Frame
numbers belong to the PCAP.

<a id="fig-22"></a>
[![QuReddy PDF showing X25519MLKEM768, rejection of standalone X25519, an ML-DSA-87 certificate and a score of 765 A.](../images/hybrid-required-pdf.png)](../samples/tls/hybrid-required.pdf)

**Figure 22.** The QuReddy report for the hybrid-required listener

| Evidence | [Hybrid required · PDF](../samples/tls/hybrid-required.pdf) | [Hybrid optional · PDF](../samples/tls/hybrid-optional.pdf) |
| --- | --- | --- |
| `evidence/0000` · Selected group | X25519MLKEM768 | X25519MLKEM768 |
| `evidence/0006` · Standalone X25519 | **Rejected** | **Accepted** |
| `evidence/0013` · Leaf issuer key | ML-DSA-87 | ML-DSA-87 |
| CBOM · Harvest-now exposure | [`protected`](../samples/tls/hybrid-required.cdx.json) | [`protected_defeasible`](../samples/tls/hybrid-optional.cdx.json) |
| QuScore | **765 A** | **689 B** |

The primary handshakes earned **765 points** each. The accepted classical
control cost **30 points**, leaving 735. The [B ceiling](../reports/quscore-methods.md#why-735-points-can-produce-689-b)
limited the published score to **689**. A 76-point difference came from
one policy decision.

The [TLS probe plan](../../src/qureddy/scanners/tls/_collection.py)
also tests other hybrid groups and pure ML-KEM groups. Its standalone
X25519 control covers one classical alternative. A policy banning all
classical groups needs evidence for the remaining groups and protocol
versions too. Record each untested alternative as a gap in coverage.
