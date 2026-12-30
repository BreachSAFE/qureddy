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
2. [Where confidentiality fails](#2-where-confidentiality-fails)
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

## 2. Where confidentiality fails

**HTTPS interception has already happened at scale.** In Kazakhstan,
[ISPs instructed customers to install a government root certificate](https://blog.mozilla.org/security/2019/08/21/protecting-our-users-in-kazakhstan/).
A browser that trusted that root could show a padlock while an
intermediary read the traffic.

[![On July 22, 2019, probes to the same 6,736 TLS hosts observed injected certificates for 1,598 hosts from Kazakhstan and 459 from North America.](../diagrams/explanation/tls-interception-measurements.svg)](../diagrams/explanation/tls-interception-measurements.svg)

The [study measured certificate injection from each location](https://censoredplanet.org/assets/Kazakhstan.pdf#page=4).
In a separate test, [37 of the 10,000 domain names tested](https://censoredplanet.org/assets/Kazakhstan.pdf#page=5)
triggered interception. [Figure 3 in the study](https://censoredplanet.org/assets/Kazakhstan.pdf#page=6)
shows a four-day pause before interception resumed. A single clean
measurement during that pause would have missed the incident.

**Where does the adversary have access?** An application can expose
plaintext immediately. A compromised policy can leave a recording
vulnerable for the life of the data.

[![An adversary with application access reads plaintext. TLS detects in-flight edits. In case 3 the adversary controls client policy and the server accepts standalone X25519. A trusted proxy reads traffic between two TLS sessions.](../diagrams/explanation/tls-client-trust.svg)](../diagrams/explanation/tls-client-trust.svg)

**1. Application compromise.** An adversary with access to application
plaintext can read requests before encryption and responses after
decryption, even over hybrid TLS. Scope the incident to the affected
processes, identities and access period.

**2. On-path modification.** An intermediary that changes the offered
groups in flight leaves the two honest peers with different views of
the handshake. TLS authenticates that history. Correct verification
prevents completion of the altered handshake.
[RFC 9846 §4.5.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.3)
requires termination if the peer’s `Finished` check fails.

**3. An adversary controls client policy.** Assume the adversary can
restrict the client’s key exchange choices and record the connection,
but has no access to application memory. The client offers only X25519.
A server that permits classical compatibility accepts the offer. Both
peers agree on the handshake and use TLS 1.3 with AES-256-GCM. The
session relies entirely on X25519 for key establishment.

Requiring X25519MLKEM768 closes this path. In the [hybrid-required
lab report](../samples/tls/hybrid-required.pdf), the listener rejected
the standalone X25519 connection and accepted the hybrid one.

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

**Passive collection leaves the handshake intact.** A
[joint government advisory (pp. 10–11)](https://www.ic3.gov/CSA/2025/250827.pdf#page=10)
documents state-sponsored actors capturing packets from selected ISP
customer networks. An adversary can keep those recordings long after a
bank upgrades its servers. [NIST calls the long-term risk *harvest now, decrypt later*](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography).

## 3. If a quantum adversary can defeat RSA and X25519

**A bank can replace a certificate overnight. It cannot recall years of
recorded customer transactions.** Consider a nation-state adversary
that holds complete TLS handshakes and the associated encrypted traffic.
Assume it can now defeat RSA and X25519. ML-KEM, ML-DSA, symmetric
cryptography and the implementations remain secure. These sessions
used full handshakes without pre-shared keys or separate application
encryption.

[![A nation-state adversary holds years of recorded customer traffic. If RSA and X25519 fail, RSA key transport and standalone X25519 sessions lose confidentiality. The hybrid recordings remain protected while ML-KEM holds.](../diagrams/explanation/tls-adversary-exposure.svg)](../diagrams/explanation/tls-adversary-exposure.svg)

**What changes for the bank?** In the [illustrative client policy incident](#4-how-to-establish-the-scope-of-exposure),
300 requests crossed an X25519-only connection. Under these assumptions,
an adversary who recorded those sessions can read the requests, including
any account numbers, balances and payment instructions they carried.
AES-256-GCM still works as designed. Once the adversary has the session’s
traffic keys, the corresponding records lose confidentiality.

| Recorded session | Role of the classical algorithm | Impact on recorded data |
| --- | --- | --- |
| TLS 1.2 · `TLS_RSA_WITH_AES_128_GCM_SHA256` | RSA transported key material. | Every recorded session that used the affected RSA transport key loses confidentiality. |
| TLS 1.2 · `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` with X25519 | RSA authenticated the server. X25519 established ephemeral key material. | The loss of X25519 exposes these sessions. Loss of the RSA signing key alone leaves the ephemeral exchange intact. |
| TLS 1.3 · X25519 and an RSA signature | X25519 established key material. RSA authenticated the handshake. | The adversary can read recorded requests and responses, including those encrypted with AES-256-GCM. |
| TLS 1.3 · X25519MLKEM768 and an RSA signature | ML-KEM also contributed to the exchange. | The recorded contents remain confidential while ML-KEM holds. |
| TLS 1.3 · ML-KEM-1024 and ML-DSA-87 | The [PQC lab](../masterclasses/tls-security.md#reading-the-ml-kem-1024-lab-report) used post-quantum key establishment and authentication. | The recorded contents remain confidential. The measured authentication method also withstands the assumed threat. |

TLS 1.3 removed static RSA key transport.
[RFC 10015 §4](https://www.rfc-editor.org/rfc/rfc10015.html#section-4)
also prohibits it in TLS 1.2. An RSA issuer signature on a certificate
does not identify the key exchange. For the assumptions behind forward
secrecy, see [RFC 9846, Appendix F.1](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-F.1).

**The next payment faces a different threat.** In Kazakhstan, the
installed root let a browser trust an intermediary. In the bank scenario,
a client that accepts a forged RSA signature as proof of the bank’s
identity makes the same mistake. It can complete a hybrid handshake
with an impostor and send that impostor the customer’s next payment
instruction. Earlier hybrid sessions [retain their confidentiality](https://www.rfc-editor.org/rfc/rfc9958.html#section-13.1).

**Reduce exposure on new connections.** Require
post-quantum key establishment on each TLS leg carrying long-lived
data. Review server authentication separately, including the certificate
chain and client trust anchors. The [lab PDF](../samples/tls/pqc-lab.pdf)
shows ML-KEM-1024 and ML-DSA-87 under a local trust decision.

**Time to disclosure matters.** Archived identity records may retain
value for decades. A payment can settle in minutes.
For historical exposure, identify which records still have value and
which connections carried them. For active fraud, verify high-risk
payment instructions through an independent channel. The time between
capture and disclosure depends on the adversary’s capabilities and
the size of the archive.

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

**Illustrative bank incident.** A bank gateway carried 10,000 sensitive
requests during a client policy incident. Of those, 9,600 requests
have evidence of hybrid protection on every hop, 300 crossed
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
