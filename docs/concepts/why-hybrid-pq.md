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

**Two TLS 1.3 sessions negotiated X25519MLKEM768 and AES-256-GCM.
Only one server policy required hybrid key exchange.** A separate
connection from an X25519-only client revealed the difference.

[Hybrid required · 765 A (PDF)](../samples/tls/hybrid-required.pdf) ·
[Hybrid optional · 689 B (PDF)](../samples/tls/hybrid-optional.pdf)

## Contents

1. [Why combine two mechanisms](#1-why-combine-two-mechanisms)
   - [Where AES fits](#where-aes-fits)
   - [Reading the X25519MLKEM768 report](#reading-the-x25519mlkem768-report)
2. [Where confidentiality can fail](#2-where-confidentiality-can-fail)
3. [If a quantum adversary can defeat RSA and X25519](#3-if-a-quantum-adversary-can-defeat-rsa-and-x25519)
4. [How to establish the scope of exposure](#4-how-to-establish-the-scope-of-exposure)
5. [What the TLS and SSH scans establish](#5-what-the-tls-and-ssh-scans-establish)
6. [Key exchange and authentication](#6-key-exchange-and-authentication)

## 1. Why combine two mechanisms

A hybrid TLS group combines a classical exchange with a post-quantum key
encapsulation mechanism. For example, `X25519MLKEM768` pairs X25519 with
ML-KEM-768, one of the [FIPS 203 parameter sets](https://csrc.nist.gov/pubs/fips/203/final).
The goal is to preserve the session secret if either contribution remains
secure. [RFC 10024, sections 2–4](https://www.rfc-editor.org/rfc/rfc10024.html#section-2)
explain the choice of groups and how TLS 1.3 combines the contributions.

[![X25519 and ML-KEM-768 contribute to the same hybrid group. A separate certificate observation records the issuer signature algorithm.](../diagrams/explanation/hybrid-session.svg)](../diagrams/explanation/hybrid-session.svg)

### Where AES fits

A full, certificate-authenticated TLS 1.3 connection without a pre-shared
key depends on three mechanisms.

1. **Identity.** The client validates the service identity and the
   server proves possession of the signing key. The handshake binds
   those checks to the parameters the peers selected.
2. **Key establishment.** The selected group determines which secrets
   contribute to the connection. With `X25519MLKEM768`, both X25519 and
   ML-KEM-768 contribute. With `X25519` alone, the confidentiality of
   the exchange depends entirely on the classical mechanism.
3. **Record protection.** The endpoints use separate traffic keys for
   requests and responses. AES-256-GCM encrypts and authenticates records
   under those keys. A party with the relevant traffic key material can
   read the corresponding records even if AES remains secure.

A later loss of the X25519 contribution alone leaves the hybrid
connection protected as long as ML-KEM and the implementation remain
secure. The [two-session illustration](../diagrams/explanation/tls-record-protection.svg)
shows why identical AES cipher names can conceal different exposures.
See [RFC 9846 §5.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.2)
and [RFC 9958 §13.1](https://www.rfc-editor.org/rfc/rfc9958.html#section-13.1).

### Reading the X25519MLKEM768 report

In the [hybrid-only lab run](../samples/tls/hybrid-required.pdf),
the client and server contributed both X25519 and ML-KEM-768 to the
same key exchange. The separate classical control tested whether a
client could still connect without ML-KEM.

[![QuReddy PDF, page one. The listener negotiated X25519MLKEM768, rejected X25519 alone and verified the ML-DSA-87 lab certificate. QuScore 765 A.](../images/hybrid-required-pdf.png)](../samples/tls/hybrid-required.pdf)

| Evidence in each PDF | [Hybrid required · 765 A](../samples/tls/hybrid-required.pdf) | [Hybrid optional · 689 B](../samples/tls/hybrid-optional.pdf) |
| --- | --- | --- |
| `evidence/0000` · Selected group | X25519MLKEM768 | X25519MLKEM768 |
| `evidence/0006` · Standalone X25519 | **Rejected** | **Accepted** |
| `evidence/0013` · Leaf issuer | ML-DSA-87 | ML-DSA-87 |
| Harvest-now exposure in the CBOM | [`protected`](../samples/tls/hybrid-required.cdx.json) | [`protected_defeasible`](../samples/tls/hybrid-optional.cdx.json) |

**Start with the classical control.** The two primary handshakes earned
the same points. The compatibility policy let an X25519-only client
complete a second handshake. That observation triggered the 30-point
deduction and the [689-point ceiling](../reports/quscore-methods.md#why-735-points-can-produce-689-b).

The lab trusted the same local certificate in both runs. ML-DSA-87
authenticated the handshake. The selected group identifies the key
exchange. In the [pure ML-KEM-1024 run](../masterclasses/tls-security.md#reading-the-ml-kem-1024-lab-report),
the certificate stayed fixed while the key exchange changed.

## 2. Where confidentiality can fail

[![A compromised application can expose plaintext. Edited handshake messages fail verification. A legitimate X25519-only offer can succeed. A trusted inspection proxy handles two independent sessions.](../diagrams/explanation/tls-client-trust.svg)](../diagrams/explanation/tls-client-trust.svg)

**1. Application compromise.** A process that handles an unencrypted
request can expose it before TLS protects it. The same process can read
a response after TLS decrypts it. The exposure can be immediate. Scope
the incident to the affected processes, identities and access period.
Requiring hybrid exchange at the server still leaves the endpoint in
possession of the plaintext.

**2. On-path modification.** An intermediary that changes the offered
groups in flight leaves the two honest peers with different views of
the handshake. TLS authenticates that history. Correct verification
prevents completion of the altered handshake.
[RFC 9846 §4.5.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.3)
requires termination if the peer’s `Finished` check fails. A connection
failure by itself has many possible causes.

**3. A client restricted to classical exchange.** Assume a compromised
client policy suppresses hybrid support while the endpoint remains
otherwise functional. The peers agree on the offer the client actually
sent. A server that still accepts X25519 for compatibility can complete
a classical handshake. A server requiring an approved hybrid group
rejects that client. Both outcomes are possible without changing the
TLS version, certificate or configured AES cipher.

An older library, an intentional exception and an unauthorized policy
change can produce the same negotiation. Establish the cause from
client build provenance, effective policy, change history and the
connection record. Reserve the term **forced downgrade** for cases
with evidence of interference.

**4. Interception through a trusted certificate authority.** A trusted
TLS proxy can authenticate to the client and establish its own TLS
session with the origin. Each connection has a valid transcript.
The proxy receives the TLS plaintext. Separate application encryption
can still protect the contents from the proxy.

This trust failure has a documented precedent. [Mozilla reported](https://blog.mozilla.org/security/2019/08/21/protecting-our-users-in-kazakhstan/)
that ISPs in Kazakhstan instructed customers to install a government
root certificate used for interception. [Researchers measured
interception involving 37 domains in their sample](https://censoredplanet.org/assets/Kazakhstan.pdf#page=5).
The measurements document the intermediary’s access to live traffic.

## 3. If a quantum adversary can defeat RSA and X25519

**Assumption for contingency planning.** An adversary holds recordings
of full TLS handshakes and the corresponding application traffic.
The adversary now has sufficient quantum capability to defeat the
relevant RSA and X25519 deployments. ML-KEM, AES and the endpoint
implementations remain secure. The table considers previously completed
sessions without pre-shared keys or independent payload encryption.

| Recorded session | What the classical algorithm did | Exposure under this assumption |
| --- | --- | --- |
| TLS 1.2 · `TLS_RSA_WITH_AES_128_GCM_SHA256` | RSA transported key material. | Affected recordings could become readable. Several sessions may share the same long-term RSA key. |
| TLS 1.2 · `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` with X25519 | RSA authenticated the server. X25519 established ephemeral key material. | The assumed loss of X25519 puts the recorded session at risk. Loss of the RSA signing key alone would leave the ephemeral exchange intact. |
| TLS 1.3 · X25519 and an RSA signature | X25519 established key material. RSA authenticated the handshake. | Recordings of these classical sessions could become readable even with AES-256-GCM. |
| TLS 1.3 · X25519MLKEM768 and an RSA signature | ML-KEM also contributed to the exchange. | The ML-KEM contribution protects previously recorded traffic. The ability to forge RSA signatures threatens authentication of new connections. |
| TLS 1.3 · ML-KEM-1024 and ML-DSA-87 | The [PQC lab](../masterclasses/tls-security.md#reading-the-ml-kem-1024-lab-report) used post-quantum key establishment and authentication. | Neither RSA nor X25519 supplied the security of this measured exchange. |

TLS 1.3 removed static RSA key transport.
[RFC 10015 §4](https://www.rfc-editor.org/rfc/rfc10015.html#section-4)
also prohibits it in TLS 1.2. An RSA issuer signature on a certificate
does not identify the key exchange. For the assumptions behind forward
secrecy, see [RFC 9846, Appendix F.1](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-F.1).

**Active impersonation changes the risk for new sessions.** Even if a
client requires hybrid exchange, a forged identity that the client
accepts could place an impostor at the other end of that exchange.
The impostor would receive the request as a TLS peer. Protecting
against this scenario requires quantum-resistant authentication across
the relevant trust path as well as quantum-resistant key establishment.
The [lab PDF](../samples/tls/pqc-lab.pdf) shows both algorithms under
a local trust decision.

**How quickly could a recording become readable?** Collection can
precede decryption by years. If the capability already exists,
confidentiality could fail while the information still has immediate
operational value. For planning, evaluate the impact of disclosure
within the transaction window. The actual delay depends on processing
capacity and the recorded material. QuReddy has no measurement of an
adversary’s capability or throughput.

**How much traffic is at risk?** A single compromised session can carry
many requests over a pooled connection. Other sessions have independent
keys. A systemic failure of classical exchange could affect a large
archive of susceptible sessions, while a single traffic-key disclosure
has a narrower scope. Treat historical access to a server signing key,
exposure of one connection and a general failure of key exchange as
separate incident categories.

## 4. How to establish the scope of exposure

| Step | Evidence | Decision |
| --- | --- | --- |
| 1. Establish the approved policy | Effective client and listener configurations, authorized exceptions and deployment dates | Which clients and services should have required an approved group? |
| 2. Identify actual connections | Timestamp, connection ID, negotiated group, protocol, session reuse and early-data state | Which sessions actually carried sensitive requests under classical exchange? |
| 3. Resolve every TLS boundary | Correlated inbound and outbound records at each gateway, with the peer identity each side verified | Which intermediaries saw plaintext and which downstream connections used classical groups? |
| 4. Investigate unexpected changes | Managed client build, trust store, issuer history and policy changes compared with an unaffected peer | Is there evidence of compromise, a compatibility exception or a deployment regression? |
| 5. Verify enforcement | An approved connection succeeds and a classical-only connection receives an explicit rejection | Did the listener close the tested alternative while preserving service for approved clients? |

For example, an API can multiplex thousands of requests on a single
connection. Count affected transactions by correlating opaque request
and connection identifiers. Report the number of transactions with a
confirmed classical leg, the number protected on every leg and the
number with gaps. A missing origin record leaves that leg unresolved.

**Example incident scope.** A gateway carried 10,000 sensitive requests
during a client policy incident. In this illustrative example, 9,600
requests have evidence of hybrid protection on every hop, 300 crossed
at least one X25519-only connection and 100 lack a complete route
record. Under the passive collection scenario, prioritize the 300 and
investigate the 100. If the adversary had plaintext access on the
gateway itself, all 10,000 requests could be in scope. The scope
changes with the adversary’s access, even though the TLS logs are
identical.

Keep resumed connections and early data separate in the analysis.
[Early data](https://www.rfc-editor.org/rfc/rfc9846.html#section-2.2)
can precede the server’s fresh key share. Record metadata for the
review and exclude payloads, session secrets and authentication tokens.

## 5. What the TLS and SSH scans establish

The [TLS scanner](../scans/tls.md) requests `X25519MLKEM768` in
its primary readiness probe. The [probe plan](../../src/qureddy/scanners/tls/_collection.py)
also tests other hybrid groups, pure ML-KEM groups and a classical
X25519 control. A negotiated group identifies the choice for one
connection. It cannot establish a remote module's FIPS validation.

The [SSH scanner](../scans/ssh.md) reads the server's advertised
algorithm lists. A hybrid offer describes an option available to clients.
The scanner stops before it can observe a client's selection.

The [posture model](posture-status-model.md#1-the-status-circuit) gives
a hybrid finding backed by negotiated or observed evidence priority
over a separate classical weakness. With only an advertised hybrid
option, a `classically_weak` finding takes priority. In both cases the
weakness keeps its severity.

## 6. Key exchange and authentication

Read the certificate issuer signature separately from the signature the
server uses in the live TLS handshake. A hybrid exchange establishes
neither the certificate's trust path nor the type of signing key in use.
SSH host keys can also remain classical.

The [recorded delivery](hndl.md#2-read-a-real-delivery-report) illustrates
the same distinction for mail. One SMTP hop used hybrid key exchange
while the message carried an RSA signature. The transport and message
signature require separate migration decisions.
