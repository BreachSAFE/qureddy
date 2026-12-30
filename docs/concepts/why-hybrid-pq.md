<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# How hybrid key exchange protects TLS traffic

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Concepts](README.md)

**Two TLS 1.3 connections used the same certificate and AES-256-GCM.
Only one negotiated post-quantum protection.** Two bytes in the server’s
reply identify the selected group. In the
[capture](../samples/tls/tls-policy.pcap), frame 7 selected
`X25519MLKEM768`. Frame 31 selected `X25519` alone.

For data that must remain confidential for years, the decision is
whether to accept the second connection. An upgrade protects future
sessions. An adversary can retain earlier recordings for as long as the
data has value. [NIST calls this risk *harvest now, decrypt later*](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography).

[Open the packet analysis](#3-if-a-quantum-adversary-can-defeat-rsa-and-x25519) ·
[Hybrid required · 765 A (PDF)](../samples/tls/hybrid-required.pdf) ·
[Hybrid optional · 689 B (PDF)](../samples/tls/hybrid-optional.pdf)

## Contents

1. [Why combine two mechanisms](#1-why-combine-two-mechanisms)
   - [Where AES fits](#where-aes-fits)
2. [Where confidentiality fails](#2-where-confidentiality-fails)
3. [If a quantum adversary can defeat RSA and X25519](#3-if-a-quantum-adversary-can-defeat-rsa-and-x25519)
   - [Read the ServerHello bytes](#read-the-serverhello-bytes)
   - [Where the visible handshake ends](#where-the-visible-handshake-ends)
4. [How to establish the scope of exposure](#4-how-to-establish-the-scope-of-exposure)
5. [Measuring hybrid enforcement with QuReddy](#5-measuring-hybrid-enforcement-with-qureddy)
   - [Reading the X25519MLKEM768 report](#reading-the-x25519mlkem768-report)
6. [TLS termination and the origin connection](#6-tls-termination-and-the-origin-connection)
7. [Migration and acceptance criteria](#7-migration-and-acceptance-criteria)
8. [Continuous verification](#8-continuous-verification)

## 1. Why combine two mechanisms

**A. Hybrid handshake.** The client offers X25519MLKEM768 and the
server selects it. Follow the solid arrows between the peers. In
`ServerHello`, the group is `0x11EC` and the cipher suite is `0x1302`.

[![Full TLS 1.3 handshake. ClientHello offers groups and shares. ServerHello selects a group and cipher. Handshake encryption protects the certificate, signature and Finished messages. Each direction uses its own application traffic keys.](../diagrams/masterclasses/tls-handshake.svg)](../diagrams/masterclasses/tls-handshake.svg)

**B. Restricted client under surveillance.** Assume an adversary
controls the client’s TLS policy and independently has access to a
copy of the network traffic. The client offers only X25519. The
server’s compatibility policy accepts it. Follow the dashed red
arrows to see what the observer retains.

[![Threat model. A restricted client offers X25519 alone. The server accepts. A separate passive fiber tap copies the hellos and encrypted records to an adversary’s archive. Both endpoints verify the original handshake.](../diagrams/masterclasses/tls-handshake-exposure.svg)](../diagrams/masterclasses/tls-handshake-exposure.svg)

**Why verification still succeeds.** The restriction was in effect
before the client sent its first message. Both peers authenticate the
same transcript. Here **fallback** means the server permits a classical
alternative. It selects `0x001D` (X25519) on the first attempt, with
the same TLS version and AES suite as in A. A passive observer can
record either session. Only A has the independent ML-KEM contribution
protecting the recording.

**What the lab reproduced.** [Frames 29 and 31](#read-the-serverhello-bytes)
show the classical offer and acceptance. [Frame 79](#5-measuring-hybrid-enforcement-with-qureddy)
shows the hybrid-only listener rejecting the equivalent offer.
The diagrams model client compromise, passive collection and
application traffic. The capture establishes the negotiation outcomes.

**Key establishment.** The client lists groups in `supported_groups`
and sends public contributions in `key_share`. The final `ServerHello`
identifies the selected group. In the hybrid group `X25519MLKEM768`,
X25519 and [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final)
contribute to a single exchange. The design preserves confidentiality
if either contribution remains secure, assuming a correct implementation.
[RFC 10024 §4](https://www.rfc-editor.org/rfc/rfc10024.html#section-4)
specifies the group. [RFC 9958 §13.1](https://www.rfc-editor.org/rfc/rfc9958.html#section-13.1)
explains its security objective.

**Authentication.** The client checks the certificate chain and service
name. `CertificateVerify` proves possession of the signing key over the
handshake transcript. Each peer verifies the other’s `Finished`.
A [failed verification terminates the handshake](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.3).

### Where AES fits

**Record protection.** `TLS_AES_256_GCM_SHA384` identifies the authenticated
cipher and the hash used by the TLS key schedule. The group is a separate
selection. The two sessions below both use AES-256-GCM.

[![In full certificate-authenticated TLS 1.3 handshakes without a pre-shared key, X25519 alone provides one key establishment contribution. The hybrid exchange retains ML-KEM protection if X25519 fails.](../diagrams/explanation/tls-record-protection.svg)](../diagrams/explanation/tls-record-protection.svg)

The public share, shared secret and AES traffic key are three different
values. Each endpoint uses the [TLS key schedule](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1) to produce separate
handshake and application secrets bound to the transcript. A traffic key
protects records for one direction and one key generation. The capture
contains the public shares. The endpoints keep the secrets locally.

## 2. Where confidentiality fails

**A passive observer and a TLS intermediary leave different evidence.**
The first can retain ciphertext while the client still authenticates
the intended service. The second becomes a TLS peer. Compare those
paths with the restricted client in the last row.

[![A direct TLS session, the same session copied at a fiber tap, two independent sessions terminated at an intermediary, and a lab client restricted to X25519.](../diagrams/explanation/tls-client-trust.svg)](../diagrams/explanation/tls-client-trust.svg)

| Boundary | What changes | Evidence to examine |
| --- | --- | --- |
| Direct TLS | One handshake connects the client and service. | Match the selected group and verified peer identity at the two endpoints. |
| Passive fiber tap | An observer gets a copy. The bytes delivered to the peers can remain identical. | A valid handshake cannot rule out collection. Use independent carrier or incident evidence. |
| TLS interception | The client authenticates the intermediary. A new handshake reaches the origin. | Compare the client’s verified chain and peer with the expected deployment. Correlate both connections at the terminating proxy. |
| Restricted client | The original `ClientHello` offers a smaller set of groups. | Compare the captured offer with the approved client build, effective policy and change history. An X25519 selection alone cannot establish coercion. |

**Evidence of collection.** The [European Court of Human Rights, §§18, 36 and 290](https://hudoc.echr.coe.int/eng?i=001-210078)
describes cross-border fiber collection in Sweden. A separate
[joint government advisory, pp. 10–11](https://www.ic3.gov/CSA/2025/250827.pdf#page=10)
documents state-sponsored packet collection from selected ISP customer
networks. The fiber branch above models the access boundary. The lab
capture contains only local client and server traffic.

**Evidence of interception.** In Kazakhstan, [ISPs instructed customers
to install a government root certificate](https://blog.mozilla.org/security/2019/08/21/protecting-our-users-in-kazakhstan/).
A browser trusting the root could show a padlock while an intermediary
read the TLS payload. The same destinations yielded different results
depending on the observation point.

[![Probes to 6,736 TLS hosts observed injected certificates for 1,598 hosts from Kazakhstan and 459 from North America. The populations may overlap.](../diagrams/explanation/tls-interception-measurements.svg)](../diagrams/explanation/tls-interception-measurements.svg)

[The measurements](https://censoredplanet.org/assets/Kazakhstan.pdf#page=4)
count hosts per location. In a separate test, [37 of 10,000 domain names](https://censoredplanet.org/assets/Kazakhstan.pdf#page=5)
triggered interception. [Figure 3](https://censoredplanet.org/assets/Kazakhstan.pdf#page=6)
shows a four-day pause. An external probe or a measurement during the
pause could have missed an affected path.

**What did each endpoint observe?** The [researchers documented
certificate substitution and the intermediary’s TLS fingerprint](https://censoredplanet.org/assets/Kazakhstan.pdf#page=5)
in §§4.2.3–4.2.4. This reconstruction compares their observations with
a direct session.

[![Two TLS sessions at the interceptor. The client receives a certificate with the original names and a different public key. The service observes a different ClientHello.](../diagrams/explanation/tls-interception-peers.svg)](../diagrams/explanation/tls-interception-peers.svg)

The replacement certificate preserved the subject and Subject
Alternative Name (SAN) fields. The public key differed. On the
research server, the observed `ClientHello` fingerprint differed
from the probe’s. Certificate rotation can also change a key. Check
the expected chain and deployment record before attributing the change.

**Interference and endpoint compromise.** An edit to a hello in transit
leaves honest peers with different handshake transcripts. Correct
verification prevents that altered handshake from completing. A policy
change made at the client before the handshake leaves both transcripts
consistent. If the application itself is compromised, it can expose
plaintext before encryption or after decryption even over hybrid TLS.

## 3. If a quantum adversary can defeat RSA and X25519

**Recorded X25519-only sessions lose confidentiality under that assumption.**
In a full TLS 1.3 handshake without a pre-shared key, X25519 alone supplies
the key exchange secret. If that secret becomes known to an adversary
with the complete exchange, the traffic keys that depend on it lose
their secrecy. AES-256-GCM still operates correctly. In the hybrid
case, ML-KEM supplies an independent secret.

This assessment assumes secure ML-KEM, symmetric primitives and endpoint
implementations. It concerns the TLS payload. Independent application
encryption has its own keys and exposure.

### Read the ServerHello bytes

[Download the four-stream PCAP](../samples/tls/tls-policy.pcap).
The capture contains 84 packets from two TLS listeners on loopback,
with SNI `localhost`. Three handshakes completed. The fourth ended in
an alert. No application requests were sent. The file contains no key log.
In Wireshark, decode TCP ports `4443` and `4444` as TLS if needed.
Select the two replies with this display filter.

```text
frame.number == 7 || frame.number == 31
```

[![Annotated bytes from two ServerHello records. Both select TLS 1.3 and TLS_AES_256_GCM_SHA384. At frame offset 115 the hybrid group is 11 ec and standalone X25519 is 00 1d.](../diagrams/explanation/tls-adversary-exposure.svg)](../diagrams/explanation/tls-adversary-exposure.svg)

| Decimal offset in these frames | Wireshark field | Frame 7 | Frame 31 |
| ---: | --- | --- | --- |
| 65 | `tls.handshake.version` | `03 03` | `03 03` |
| 100 | `tls.handshake.ciphersuite` | `13 02` | `13 02` |
| 109 | `tls.handshake.extensions.supported_version` | `03 04` | `03 04` |
| **115** | **`tls.handshake.extensions_key_share_group`** | **`11 ec` · X25519MLKEM768** | **`00 1d` · X25519** |
| 117 | `tls.handshake.extensions_key_share_key_exchange_length` | `04 60` · 1,120 bytes | `00 20` · 32 bytes |

**Read the negotiated version from extension 43.** TLS 1.3 preserves
`03 03` in the legacy field. The selected version is `03 04`. The offsets
include the loopback, IP and TCP headers in these frames. Use the
[Wireshark field names](https://www.wireshark.org/docs/dfref/t/tls.html)
across captures because header and extension lengths vary.

**Read the selected group from extension 51.** Frame 5 offered a
1,216-byte hybrid share. Frame 7 returned 1,088 bytes of ML-KEM
ciphertext and a 32-byte X25519 share. Frames 29 and 31 each carried
only the 32-byte X25519 share. These lengths measure public material.
The [IANA registries](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)
identify the groups and cipher suite.

### Where the visible handshake ends

In frame 7, offset 1,239 starts a compatibility `ChangeCipherSpec`
record. The next five bytes at offset 1,245 are `17 03 03 00 17`.
Here the first `17` is the outer content type and the final `00 17`
is the length. Both decode to decimal 23.

[![The record header in frame 7 advertises 23 protected bytes. The inner message type is encrypted. The client verifies the peer and handshake signature locally.](../diagrams/explanation/tls-record-boundary.svg)](../diagrams/explanation/tls-record-boundary.svg)

Wireshark can display **Application Data** during the handshake because
[TLS 1.3 uses outer type 23 for protected records](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.2).
The inner type distinguishes handshake messages, alerts and application
data. An analyst counting HTTP requests from this label would count
requests in a trace that carried **zero**.

**Separate historical confidentiality from future impersonation.**

| Exchange | Exposure under the stated assumption |
| --- | --- |
| TLS 1.2 · static RSA transport | Recordings using an affected RSA transport key lose confidentiality. [RFC 10015 §4](https://www.rfc-editor.org/rfc/rfc10015.html#section-4) prohibits this mode. |
| TLS 1.2 · ECDHE with X25519 and RSA authentication | X25519 established the ephemeral secret. Losing the RSA signing key alone leaves that exchange intact. |
| TLS 1.3 · X25519 alone, frame 31 | The classical exchange loses confidentiality. The selected AES suite provides no independent key establishment. |
| TLS 1.3 · X25519MLKEM768, frame 7 | ML-KEM protects the recorded session under the stated assumptions. |
| TLS 1.3 · [ML-KEM-1024 and ML-DSA-87](../samples/tls/pqc-lab.pdf) | Both measured roles use post-quantum mechanisms under local trust. |

A future failure of RSA authentication presents a separate risk to
**new** connections. A client that accepts a forged peer identity can
establish a valid hybrid session with the wrong peer. That peer sees
the plaintext. Earlier hybrid sessions retain their confidentiality
under the [hybrid security assumptions](https://www.rfc-editor.org/rfc/rfc9958.html#section-13.1).

## 4. How to establish the scope of exposure

**What does the archive actually contain?** The [US National Archives](https://www.archives.gov/files/iwg/declassified-records/rg-263-cia-records/)
holds annotated translations of intercepted Soviet diplomatic telegrams.
The [NSA’s VENONA archive](https://www.nsa.gov/Helpful-Links/NSA-FOIA/Declassification-Transparency-Initiatives/Historical-Releases/Venona/)
dates the program’s start to February 1943. Analysts spent nearly two
years before they could read some of the intercepted messages. The
first public release came in 1995. Six releases eventually made about
3,000 translations public. For an exposure review, compare the useful
life of the information with the interval between collection and access.

**A TLS metadata archive answers a narrower question.** In the
[NDSS interception study](https://www.icir.org/vern/papers/tls-interception-ndss17.pdf#page=4),
researchers observed 4.36 billion connections to a Firefox update
server from February 14 to 26, 2016. The authors compared observed hellos with
those expected from the Firefox versions using the service.

[![Historical interception estimates from three independent samples. Firefox updates 4.0 percent, e-commerce 6.2 percent and US Cloudflare sessions 10.9 percent.](../diagrams/explanation/tls-interception-cohorts.svg)](../diagrams/explanation/tls-interception-cohorts.svg)

The [published estimates](https://www.icir.org/vern/papers/tls-interception-ndss17.pdf#page=6)
include security products that terminate TLS. A mismatch can identify
an intermediary. Attributing it to a particular actor requires
independent evidence. Each percentage belongs to its own population.

| Evidence retained | Defensible conclusion | Missing evidence |
| --- | --- | --- |
| ClientHello alone | Groups and shares the observed client offered | Final server selection and completion |
| Both hellos | Selected version, suite and group for that exchange | Endpoint verification and request delivery |
| Full encrypted packet trace | Record boundaries, timing and ciphertext retained | Inner content and transaction identity |
| Endpoint and gateway logs | Completed connections and their verified peers | Which requests traversed each leg unless the logs correlate them |

Correlate opaque request IDs with both connection IDs at the gateway.
Count a request once even when it crosses several classical connections.
Report requests with a confirmed classical leg, requests with hybrid
protection on every leg and requests with missing evidence separately.
A gateway with plaintext access changes the scope to the requests it
handled during the exposure window. Exclude payloads, session secrets
and authentication tokens from that inventory.

## 5. Measuring hybrid enforcement with QuReddy

The [lab PCAP](../samples/tls/tls-policy.pcap) records four independent
client connections. Both listeners used the same ML-DSA-87 certificate,
TLS 1.3 and `TLS_AES_256_GCM_SHA384`. Port 4443 allowed standalone
X25519. Port 4444 required X25519MLKEM768. Each client offered one group.

[![Frames 5 and 7 show hybrid success on port 4443. Frames 29 and 31 show X25519 accepted. Frames 53 and 55 show hybrid success on port 4444. Frame 79 rejects the offer in frame 77.](../diagrams/explanation/tls-policy-frames.svg)](../diagrams/explanation/tls-policy-frames.svg)

**The decisive pair is frames 55 and 79.** The endpoint log confirms
the hybrid client completed its handshake. Frame 79 carries
`15 03 03 00 02 02 28`. The final two bytes are fatal severity
(`02`) and `handshake_failure` (`28`, decimal 40). The alert alone
does not identify the cause. The known listener policy, single-group
offers and successful hybrid control isolate the difference here.

To reproduce the frame comparison offline, run this from the repository
root with TShark. Group IDs appear in decimal. `4588` is X25519MLKEM768
and `29` is X25519.

```sh
tshark -n -r docs/samples/tls/tls-policy.pcap \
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
single-listener experiment](../masterclasses/tls-security.md#6-enforcing-hybrid-key-exchange)
with the same policies. Evidence IDs belong to each report. Frame
numbers belong to the PCAP.

[![QuReddy PDF showing X25519MLKEM768, rejection of standalone X25519, an ML-DSA-87 certificate and a score of 765 A.](../images/hybrid-required-pdf.png)](../samples/tls/hybrid-required.pdf)

| Evidence | [Hybrid required · PDF](../samples/tls/hybrid-required.pdf) | [Hybrid optional · PDF](../samples/tls/hybrid-optional.pdf) |
| --- | --- | --- |
| `evidence/0000` · Selected group | X25519MLKEM768 | X25519MLKEM768 |
| `evidence/0006` · Standalone X25519 | **Rejected** | **Accepted** |
| `evidence/0013` · Leaf issuer key | ML-DSA-87 | ML-DSA-87 |
| CBOM · Harvest-now exposure | [`protected`](../samples/tls/hybrid-required.cdx.json) | [`protected_defeasible`](../samples/tls/hybrid-optional.cdx.json) |
| QuScore | **765 A** | **689 B** |

The primary handshakes earned 765 points each. The accepted classical
control cost 30 points, leaving 735. The [B ceiling](../reports/quscore-methods.md#why-735-points-can-produce-689-b)
limited the published score to 689. A 76-point difference came from
one policy decision.

The [TLS probe plan](../../src/qureddy/scanners/tls/_collection.py)
also tests other hybrid groups and pure ML-KEM groups. Its standalone
X25519 control covers one classical alternative. A policy banning all
classical groups needs evidence for the remaining groups and protocol
versions too. [SSH](../scans/ssh.md#4-read-the-verdict) has a different
evidence boundary. The scanner records the server’s `KEXINIT` offers
before a client selects an algorithm.

## 6. TLS termination and the origin connection

A reverse proxy acts as a TLS server on the inbound connection and a
TLS client on the outbound connection. The two sessions can select
different groups, trust different issuers and carry the same request.
The diagram identifies the two measurement points.

[![A TLS gateway accepts a hybrid connection and opens an independent connection to the origin. The selected group, peer identity and trust checks belong to each leg.](../diagrams/masterclasses/tls-trust-boundaries.svg)](../diagrams/masterclasses/tls-trust-boundaries.svg)

The [archived Cloudflare Research scan](../samples/tls/pq.cloudflareresearch.com.json)
measured the public listener at `pq.cloudflareresearch.com:443`.
It recorded both X25519MLKEM768 and standalone X25519 on **separate
inbound connections**. Neither observation establishes the group on
the origin connection. The diagram’s second leg is a reference
architecture. [Cloudflare documents origin policy separately](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/).

For each request, join the ingress and origin connection IDs at the
terminator. Record the negotiated group, peer identity, TLS version,
resumption state and time for each connection. Connection pooling can
map many inbound requests to one outbound TLS session. Preserve that
relationship when counting affected requests.

## 7. Migration and acceptance criteria

**Approve key establishment and authentication independently.** In
the [Cloudflare Research PDF](../samples/tls/pq.cloudflareresearch.com.pdf),
`evidence/0000` records hybrid key exchange and an ECDSA P-256 handshake
signature. `evidence/0069` describes the leaf certificate. In the
[local PQC report](../samples/tls/pqc-lab.pdf), the measured exchange
used ML-KEM-1024 and the signature used ML-DSA-87 under local trust.

[![X25519 and ML-KEM-768 contribute to a single negotiated group. The certificate issuer signature is a separate observation.](../diagrams/explanation/hybrid-session.svg)](../diagrams/explanation/hybrid-session.svg)

| Decision | Evidence required before approval |
| --- | --- |
| Require hybrid exchange | A supported client completes an approved full handshake on each listener. Classical-only controls fail consistently for each disallowed group. |
| Verify the service identity | Check the hostname, validated chain, trust anchor and live handshake signature. Record the issuer signature separately. |
| Cover every termination point | Match ingress and origin observations for each supported route, including alternate regions and disaster recovery. |
| Handle resumed sessions | Record resumption and [early data](https://www.rfc-editor.org/rfc/rfc9846.html#section-2.2) separately. Early data can precede the new key share. |
| Investigate exceptions | Capture the client build, effective policy, owner, affected data class and retirement date. Repeat both controls after removal. |

A timeout leaves the control unresolved. A fatal alert alongside a
successful approved handshake narrows the cause. Confirm the server’s
policy or rejection log before attributing a production failure to a
specific group.

## 8. Continuous verification

**What proportion of production connections actually negotiated hybrid
exchange?** A configured preference and a handshake retry rate answer
different questions. [Cloudflare’s origin rollout](https://blog.cloudflare.com/automatic-key-exchange-for-origins/)
reported both across its initial deployment.

[![Cloudflare initially preferred X25519 for about 64 percent of domains, X25519MLKEM768 for 33 percent and other classical curves for 3 percent. Among post-quantum TLS 1.3 origin connections, 99.2 percent completed without a retry.](../diagrams/explanation/tls-origin-rollout.svg)](../diagrams/explanation/tls-origin-rollout.svg)

The **33%** figure counted domains with a hybrid preference. **99.2%**
counted connections already using post-quantum TLS 1.3 that completed
without a `HelloRetryRequest`. To measure actual adoption, use one
reporting interval and count completed handshakes by selected group.

| Signal | Numerator | Denominator |
| --- | --- | --- |
| Hybrid use | Full handshakes selecting an approved hybrid group | All completed full handshakes on the same leg |
| Exposure to classical exchange | Distinct requests with a confirmed classical-only leg | All in-scope requests |
| Missing evidence | Distinct requests lacking a required connection record | All in-scope requests |
| Policy regression | Previously enforcing listeners now accepting a prohibited control | Previously enforcing listeners retested successfully |

Track pure post-quantum groups separately from hybrid groups. A request
with one known classical leg and another unknown leg belongs in both
relevant counts. Keep failed controls visible alongside the regression
rate. Repeat the comparison after client, certificate, proxy or routing
changes. If a listener that previously rejected the classical control starts
accepting it, investigate the policy change even when the primary
handshake still selects X25519MLKEM768.
