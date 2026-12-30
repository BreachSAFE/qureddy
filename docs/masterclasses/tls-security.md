<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Understanding TLS security as threats to classical cryptography evolve

<a href="../../README.md">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md)

*How advances in quantum computing could put today’s encrypted traffic at risk.*

Nation-state adversaries have compromised telecommunications infrastructure
and [captured traffic from targeted customer networks](https://www.ic3.gov/CSA/2025/250827.pdf#page=10).
Diplomatic communications, financial records and proprietary research
can retain their intelligence value long after the cryptography protecting
them becomes obsolete.

**An adversary could read traffic recorded today even if AES-256 remains
secure.** In a full TLS 1.3 handshake using X25519 alone, a future
cryptographically relevant quantum computer capable of defeating X25519
could expose the session’s traffic keys. Those keys would let the adversary
decrypt the corresponding AES-GCM records.

**Require post-quantum key exchange on every TLS leg that carries long-lived secrets.**
A public gateway can negotiate hybrid TLS with clients and forward the same
data to an origin over a classical connection. An adversary who records the
second connection has a separate copy. Upgrading the gateway later leaves
that recording intact.

[PQC lab PDF · 820 A+](../samples/tls/pqc-lab.pdf) ·
[Cloudflare Research PDF · 600 C](../samples/tls/pq.cloudflareresearch.com.pdf) ·
[BadSSL PDF · 398 F](../samples/tls/badssl.com.pdf) ·
[Controlled configuration change](#6-enforcing-hybrid-key-exchange)

## Contents

1. [Nation-state collection and the exposure window](#1-nation-state-collection-and-the-exposure-window)
2. [Interception and the software supply chain](#2-interception-and-the-software-supply-chain)
3. [TLS key establishment and forward secrecy](#3-tls-key-establishment-and-forward-secrecy)
   - [Client compromise and classical fallback](#client-compromise-and-classical-fallback)
   - [Handshake integrity](#handshake-integrity)
   - [Wire evidence](#wire-evidence)
   - [Authentication and resumption](#authentication-and-resumption)
4. [Cloudflare Research and classical fallback](#4-cloudflare-research-and-classical-fallback)
5. [TLS reports from the PQC lab, Cloudflare and BadSSL](#5-tls-reports-from-the-pqc-lab-cloudflare-and-badssl)
6. [Enforcing hybrid key exchange](#6-enforcing-hybrid-key-exchange)
   - [Reading the ML-KEM-1024 lab report](#reading-the-ml-kem-1024-lab-report)
7. [Production verification](#7-production-verification)

## 1. Nation-state collection and the exposure window

The [FBI’s Salt Typhoon investigation](https://www.ic3.gov/PSA/2025/PSA250424-2)
documented the theft of call records and a limited number of private
communications after intrusions into US telecommunications providers.
The [joint advisory, pages 10–11](https://www.ic3.gov/CSA/2025/250827.pdf#page=10), describes passive packet collection.
The public evidence establishes access and collection. Whether the
operators retained TLS traffic for future decryption remains unknown.

**Physical access to fiber.** The European Court of Human Rights
[documented signals intelligence collection on cross-border fiber links](https://hudoc.echr.coe.int/eng?i=002-11985)
in Sweden. In London, the [Royal Mint Court decision, paragraphs 61–63](https://assets.publishing.service.gov.uk/media/696f5853f6aa424b452e334b/260120_Combined_DL_IR_RtoC_-_Royal_Mint_Court_London__3353754_and_3353755_.pdf#page=12)
records concerns about telecommunications cables near the site of China’s
embassy project. The UK reviewed cable proximity as a planning
concern. The decision documents no interception at the site.

[NIST describes the long-term threat as **harvest now, decrypt later**](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography).
Passive collection can leave the TLS handshake, certificate checks and
application response entirely normal. A network tap can copy encrypted
traffic without causing either endpoint to log a failure.

[![A copy of encrypted traffic enters an archive while the original connection continues. A future quantum computer could put the archived session at risk.](../images/harvest-now-decrypt-later.svg)](../images/harvest-now-decrypt-later.svg)

**Plan for the lifetime of the last record sent over classical TLS.**
If an organization needs two years to migrate all partners and its
records require ten years of confidentiality, the last records sent
over classical TLS may still be sensitive twelve years from today.
[RFC 9958 §7](https://www.rfc-editor.org/rfc/rfc9958.html#section-7)
describes this calculation. [NIST recommends accelerating migration](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
for critical systems and high-risk applications.

## 2. Interception and the software supply chain

An adversary who controls a client, a trusted intermediary or a TLS
implementation may obtain plaintext while the transaction is live.
Hybrid key exchange protects the link between peers. The peers themselves
still have access to the data.

| Documented incident | Security boundary that failed | Architecture review |
| --- | --- | --- |
| [SolarWinds Orion](https://www.microsoft.com/en-us/security/blog/2020/12/18/analyzing-solorigate-the-compromised-dll-file-that-started-a-sophisticated-cyberattack-and-how-microsoft-defender-helps-protect/) | The vendor signed a component containing malicious code. | Verify build provenance and restrict the services and secrets an update can access. |
| [DigiNotar](https://blog.mozilla.org/security/2011/09/02/diginotar-removal-follow-up/) | A compromised certificate authority issued fraudulent certificates. Mozilla received reports of their use in the wild. | Monitor issuance for protected names and verify that clients remove distrusted roots promptly. |
| [Superfish and Komodia](https://www.kb.cert.org/vuls/id/529496/) | Client software installed a trusted root and intercepted HTTPS. The proxy’s certificate validation could fail. | Inventory trust anchors and local inspection software. Investigate unexpected issuers on managed clients. |
| [Heartbleed · CVE-2014-0160](https://openssl-library.org/news/secadv/20140407.txt) | A flaw in OpenSSL exposed process memory to a connected peer. | Locate affected libraries in running services, replace them and rotate potentially exposed secrets after remediation. |
| [POODLE and SSL 3.0 fallback](https://www.rfc-editor.org/rfc/rfc7568.html) | Compatibility behavior exposed connections to obsolete SSL record protection. | Disable SSL 3.0 and [retire TLS 1.0 and 1.1](https://www.rfc-editor.org/rfc/rfc8996.html) on every listener. Verify how clients handle negotiation failures. |

A TLS inspection proxy acts as a trusted man-in-the-middle. It
authenticates to the client, reads the request
and opens a separate connection to the origin. A reverse proxy or API
gateway also terminates TLS, typically using the service’s own certificate.
In both designs the intermediary can read the application data unless
the application encrypts it separately.

[![A managed client negotiates hybrid TLS to a gateway. The gateway handles plaintext and opens an independent X25519-only session to the origin. The client, gateway and transport links each require different controls.](../diagrams/masterclasses/tls-trust-boundaries.svg)](../diagrams/masterclasses/tls-trust-boundaries.svg)

**The origin connection is a separate exposure.** The diagram shows a
reference deployment. A recording of leg B alone could expose the entire
request if X25519 falls. The hybrid key exchange on A protects only the
records sent on A. A device that forwards TLS bytes without terminating
the connection preserves the original handshake.

[Cloudflare documents origin key exchange separately](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/).
A measurement from the Internet ends at the public TLS terminator. To
assess the next connection, obtain the group negotiated by the gateway’s
outbound client or by the origin. For intermediaries that have no business
need to read the payload, consider TLS passthrough or application-layer
encryption with keys held by the intended recipient.

## 3. TLS key establishment and forward secrecy

TLS 1.3 separates the cipher that protects application records from the
exchange that establishes key material. Two connections can both use
`TLS_AES_256_GCM_SHA384` and present the same certificate while providing
different protection against future quantum attacks.

[![Both sessions use AES-256-GCM. If X25519 fails, the classical session is at risk. The hybrid session retains the ML-KEM contribution while that mechanism and the implementation remain secure.](../diagrams/explanation/tls-record-protection.svg)](../diagrams/explanation/tls-record-protection.svg)

**AES-256-GCM has no independent secret that can rescue an exposed
traffic key.** Each direction uses its own key. If an adversary obtains
the keying material for one direction and key period, the corresponding
records lose confidentiality. Exposure of a client’s outbound records
alone leaves the server’s response under a different key.

Both cases assume certificate authentication without a pre-shared key.
The exposure is specific to the recorded connection. Acceptance of a
classical group on another connection leaves the hybrid session’s keys
unchanged. See the [TLS key schedule](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1),
[record protection](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.2)
and [hybrid confidentiality](https://www.rfc-editor.org/rfc/rfc9958.html#section-13.1).

**Forward secrecy** limits the damage from later compromise of the
server’s long-term signing key when the peers have erased ephemeral
secrets. A quantum attack on the ephemeral key exchange threatens a
different part of the protocol. Replacing the certificate cannot change
the group that protected a recorded session.
[RFC 9846, Appendix F.1](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-F.1)
defines the assumptions behind forward secrecy.

### Client compromise and classical fallback

Consider a service that prefers `X25519MLKEM768` and accepts `X25519`
for compatibility. An adversary has control over the effective TLS
policy on a subset of clients. Those clients now offer only X25519.
The server accepts the offer. TLS 1.3, AES-256-GCM and certificate
verification can all remain unchanged. **The missing control is a
server policy that rejects classical-only connections.**

Client compromise is the assumption in this scenario. The
[controlled lab](#6-enforcing-hybrid-key-exchange) tests the server’s
response to a classical-only client.

| Adversary access | When confidentiality could fail |
| --- | --- |
| Access to application plaintext on a compromised endpoint | During the transaction, even with hybrid TLS |
| Control of the client’s group policy, plus a recording of an accepted X25519-only session | When the adversary can defeat that exchange and recover the session’s traffic keys |
| A trusted intermediary that terminates TLS | While processing the data between the two TLS sessions |

If a capable quantum system already exists when collection starts,
the interval between collection and disclosure could shrink. Processing
time and capacity determine whether that interval approaches real time.
A scan measures neither. The affected population consists of sessions
that actually used the exposed path.

[Trace the exposure step by step](../concepts/why-hybrid-pq.md#2-where-confidentiality-fails),
including [the different consequences of losing RSA and X25519](../concepts/why-hybrid-pq.md#3-if-a-quantum-adversary-can-defeat-rsa-and-x25519).

### Handshake integrity

**A. Hybrid handshake.** The server selects X25519MLKEM768. Follow the
negotiated group and the cipher suite through the first exchange.

[![The client offers parameters. The server selects a group and cipher. Handshake keys protect the certificate, signature and Finished messages. Application traffic uses separate keys.](../diagrams/masterclasses/tls-handshake.svg)](../diagrams/masterclasses/tls-handshake.svg)

**B. Restricted client under surveillance.** The same service accepts
standalone X25519. An adversary with separate access to the network
path retains a copy of the traffic. The red branches show passive
collection. The server remains the client’s authenticated peer.

[![Threat model. A restricted client offers X25519 alone. The server accepts. A separate passive fiber tap copies the hellos and encrypted records to an adversary’s archive. Both endpoints verify the original handshake.](../diagrams/masterclasses/tls-handshake-exposure.svg)](../diagrams/masterclasses/tls-handshake-exposure.svg)

The [lab capture](../concepts/why-hybrid-pq.md#5-measuring-hybrid-enforcement-with-qureddy)
tests the two group policies. The observer is part of the threat model.
Compare what the peers verify in each phase.

1. **ClientHello.** The client lists versions, cipher suites, signature
   algorithms and supported groups. A group names a key exchange method.
   The `key_share` extension carries public material for groups the client
   is ready to use immediately.
2. **ServerHello.** The server selects a version, a cipher suite and,
   in this exchange, a group. It sends its share. Both sides can now
   derive handshake keys. If the peers share a group but the client
   omitted its share, the server can request one with `HelloRetryRequest`.
3. **EncryptedExtensions and Certificate.** The server sends further
   parameters and its certificate chain under handshake encryption.
   The client checks trust, validity and the intended service name.
4. **CertificateVerify and Finished.** The server signs the handshake
   transcript to prove possession of the certificate’s private key.
   Each side verifies its peer’s `Finished` message to confirm the keys
   and check the handshake history.
5. **Application data.** Each direction uses its own traffic key.
   AES-GCM encrypts each record and supplies an authentication tag
   that lets the recipient detect tampering.

**A forced downgrade requires more evidence than a successful X25519
connection.** If an on-path adversary edits the group list in
`ClientHello`, the peers see different transcripts. Correct handshake
verification detects that change. If client software offers only X25519
and the listener permits it, the peers can complete a valid classical
handshake. A trusted inspection proxy can also negotiate different groups
on its two connections. Both transcripts can verify.

To investigate suspected interference, correlate the client’s advertised
groups, selected group, certificate issuer, retry history and effective
client policy with the TLS terminator’s record of the same connection.
A change in client policy or trust anchors can explain a change in the
observed group even when the service configuration stayed constant.

See [RFC 9846 §2](https://www.rfc-editor.org/rfc/rfc9846.html#section-2),
[authentication messages](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5)
and [service identity checks](https://www.rfc-editor.org/rfc/rfc9525.html#section-6).

### Wire evidence

[Inspect the lab capture, frames 7 and 31](../concepts/why-hybrid-pq.md#read-the-serverhello-bytes)
to compare the two group encodings in Wireshark. The lab used local TLS
listeners. The following table maps the same fields to the separate
Cloudflare assessment.

The final `ServerHello` identifies the selected version, cipher suite and
group in each [negotiation](#4-cloudflare-research-and-classical-fallback).

| ServerHello field | Hybrid connection | Classical connection |
| --- | --- | --- |
| `legacy_version` | `0x0303` | `0x0303` |
| `supported_versions` selection | `0x0304` · TLS 1.3 | `0x0304` · TLS 1.3 |
| `cipher_suite` | `0x1302` · AES-256-GCM | `0x1302` · AES-256-GCM |
| **`key_share.group`** | **`0x11EC` · X25519MLKEM768** | **`0x001D` · X25519** |

TLS 1.3 retains `0x0303` in
`legacy_version` for compatibility. The selected version is in
[`supported_versions`](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.1).
The suite `TLS_AES_256_GCM_SHA384` specifies record protection and
the hash used by the TLS key schedule. Read the group separately in
the [IANA TLS registries](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml).

**Hybrid share sizes affect connection reliability.**

| X25519MLKEM768 share | ML-KEM-768 portion | X25519 portion | Share bytes |
| --- | ---: | ---: | ---: |
| Client → server | 1,184-byte encapsulation key | 32 | **1,216** |
| Server → client | 1,088-byte ciphertext | 32 | **1,120** |

These counts cover the share payload. The full hello includes extension
headers and other fields. A deployment that passes small classical
handshakes can still encounter a size limit on a proxy. If a hybrid
connection stalls, compare the handshake progress on both sides of
that proxy before classifying the group as rejected.

The server encapsulates a secret using the client’s ML-KEM public key.
The client recovers that secret using its private key. Both peers also
compute the X25519 secret. TLS combines the two 32-byte secrets and
uses the handshake transcript during key derivation.
[RFC 10024 §4](https://www.rfc-editor.org/rfc/rfc10024.html#section-4)
defines the shares and their order. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
defines ML-KEM.

### Authentication and resumption

The [Cloudflare Research assessment](../samples/tls/pq.cloudflareresearch.com.json)
records classical authentication alongside a hybrid exchange. A future
ability to forge an ECDSA signature would threaten authentication of new
connections. Key exchange and certificate migration therefore need
separate acceptance criteria.

| Evidence | Recorded value | What it tells you |
| --- | --- | --- |
| Leaf public key | EC, 256 bits | Which public key the server certificate binds to the service |
| Issuer signature | `ecdsa-with-SHA256` | How the issuer signed that certificate |
| Handshake signature | `ecdsa_secp256r1_sha256` | How the server proved possession of its private key in this connection |

[NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) specifies
ML-DSA for digital signatures. A signing migration also depends on
support across the issuer, server, client and trust store.

**Resumption changes the evidence required.** A resumed connection can
use a pre-shared key alone or combine it with a fresh exchange.
[TLS 1.3 early data](https://www.rfc-editor.org/rfc/rfc9846.html#section-2.2)
uses keys established before the fresh server share arrives. A hybrid
group later in that handshake cannot establish hybrid protection for
the early bytes. Require completion of the authenticated handshake for
sensitive writes and enforce application-level replay protection.
See [RFC 9846 §8](https://www.rfc-editor.org/rfc/rfc9846.html#section-8).

## 4. Cloudflare Research and classical fallback

The [saved assessment of pq.cloudflareresearch.com](../samples/tls/pq.cloudflareresearch.com.pdf)
records two group-specific TLS 1.3 handshakes. QuReddy requested the hybrid
group in one connection and standalone X25519 in the control. Both
negotiated AES-256-GCM. Both used ECDSA P-256 for authentication.

| PDF reference | Selected group | Security implication |
| --- | --- | --- |
| `evidence/0000` | **X25519MLKEM768** | This connection included the ML-KEM-768 contribution. |
| `evidence/0006` | **X25519** | The listener also completed a classical handshake. Clients on that path have exposure to future quantum decryption. |

[![Separate connections to the same listener establish hybrid support and classical acceptance.](../diagrams/reporting/tls-control-probes.svg)](../diagrams/reporting/tls-control-probes.svg)

QuReddy classified [harvest now, decrypt later exposure](../concepts/hndl.md#3-interpret-a-tls-fallback)
as `protected_defeasible`.
The service supported hybrid exchange and permitted clients to connect
without it. Determining how often that happened in production requires
connection telemetry. These observations cover the research endpoint
during the recorded assessment. Other Cloudflare deployments can have
different policies.

**Reproduce the finding offline.** Run from the repository root with
`jq`. The [saved JSON](../samples/tls/pq.cloudflareresearch.com.json)
contains the negotiations and coverage records behind the PDF.

```sh
jq -r '.evidence[] |
  select(.evidence_type == "tls.negotiation" and
         .observation_type == "negotiated" and .expected_group != null) |
  [.probe_role, .protocol_version, .negotiated_group, .cipher_suite] | @tsv
' docs/samples/tls/pq.cloudflareresearch.com.json
```

```text
hybrid_readiness   TLSv1.3  X25519MLKEM768  TLS_AES_256_GCM_SHA384
classical_control  TLSv1.3  X25519          TLS_AES_256_GCM_SHA384
```

**The 3DES warning came from a third connection.** In the same report,
`evidence/0046` records `DES-CBC3-SHA` on TLS 1.0. The legacy probe
established that the listener still accepted 3DES. The two TLS 1.3
connections above used AES throughout.

## 5. TLS reports from the PQC lab, Cloudflare and BadSSL

**All three reports show AES-256-GCM.** The PQC lab negotiated
**ML-KEM-1024** and rejected standalone X25519. Cloudflare Research
negotiated a hybrid exchange and also accepted X25519 alone. BadSSL’s
score rests on an accepted TLS 1.2 cipher offer. The cipher name alone
cannot distinguish those three outcomes.

| [PQC lab · 820 A+](../samples/tls/pqc-lab.pdf) | [Cloudflare Research · 600 C](../samples/tls/pq.cloudflareresearch.com.pdf) | [BadSSL · 398 F](../samples/tls/badssl.com.pdf) |
| :---: | :---: | :---: |
| [![Lab PDF showing ML-KEM-1024 key exchange, ML-DSA-87 signatures and rejection of standalone X25519.](../images/pqc-lab-pdf.png)](../samples/tls/pqc-lab.pdf) | [![Cloudflare report showing hybrid TLS 1.3, a separate classical control and three legacy deductions.](../images/cloudflare-pq-pdf.png)](../samples/tls/pq.cloudflareresearch.com.pdf) | [![BadSSL report showing an accepted TLS 1.2 offer, a verified certificate and three legacy deductions.](../images/badssl-pdf.png)](../samples/tls/badssl.com.pdf) |
| [PQC lab CBOM](../samples/tls/pqc-lab.cdx.json) | [Cloudflare CBOM](../samples/tls/pq.cloudflareresearch.com.cdx.json) | [BadSSL CBOM](../samples/tls/badssl.com.cdx.json) |

The [full-page lab report](#reading-the-ml-kem-1024-lab-report)
separates ML-KEM-1024 key establishment from ML-DSA-87 authentication.
The certificates in both public reports carried classical signatures.
Both assessments also recorded 3DES support on separate connections.

[BreachSAFE’s TLS scoring rules](../reports/quscore-methods.md#negotiated-paths-and-offers)
use a complete alternate negotiation when the primary probe lacks a
scorable session. The lab earned full cipher credit on that alternate
probe. BadSSL’s cipher offer earned 80% of the cipher points and zero
exchange points because it lacked a qualifying exchange measurement.

| Contribution | PQC lab · alternate probe | Cloudflare · session | BadSSL · offer |
| --- | ---: | ---: | ---: |
| Base | 300 | 300 | 300 |
| Key exchange | ML-KEM-1024 · +180 | X25519MLKEM768 · +125 | 0 |
| Protocol | TLS 1.3 · +140 | TLS 1.3 · +140 | TLS 1.2 · +70 |
| AES-256-GCM | +110 | +110 | +88 |
| Leaf issuer | ML-DSA-87 · +90 | ECDSA-256 · +35 | RSA-2048 · +20 |
| **Subtotal** | **820** | **710** | **478** |
| Deprecated TLS | 0 | −20 | −20 |
| 3DES | 0 | −35 | −35 |
| TLS 1.2 static RSA | 0 | −25 | −25 |
| Standalone X25519 | Rejected · 0 | Accepted · −30 | No deduction |
| **QuScore** | **820 A+** | **600 C** | **398 F** |

**PQC lab and Cloudflare Research differ by 220 points.** The lab earned
55 more points for key exchange and 55 more for the certificate issuer.
Cloudflare lost 30 points for standalone X25519 and 80 for legacy
exposures. The protocol and cipher contributed identical points.

**Cloudflare Research and BadSSL differ by 202 points.** Cloudflare earned
125 more points for the measured exchange, 70 for the protocol, 22 for
the cipher evidence and 15 for the issuer, less the 30-point classical
fallback deduction. Both reports lost 80 points to the same three legacy
categories. BadSSL’s offer score alone cannot establish whether the
listener rejected standalone X25519.

The Cloudflare JSON records seven completed coverage checks. This
command prints the coverage counts and the factors that contributed to
the session score.

```sh
jq -r '(.coverage | group_by(.state)[] | [.[0].state, length] | @tsv),
  (.summary.quscore.factors[] | [.factor, .points] | @tsv),
  (.summary.quscore | [.scope, .score, .rating] | @tsv)
' docs/samples/tls/pq.cloudflareresearch.com.json
```

The [BadSSL PDF](../samples/tls/badssl.com.pdf) links the TLS 1.2
offer to `evidence/0086`. QuReddy counts each exposure category once.
[Two separate findings refer to the same 3DES algorithm](../reports/trace-a-finding.md#match-two-findings-to-one-algorithm).

For TLS 1.2, distinguish `TLS_RSA_WITH_AES_128_GCM_SHA256`, which uses
RSA key transport, from `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, which
uses ephemeral elliptic-curve key exchange and RSA authentication.
[RFC 10015 §4](https://www.rfc-editor.org/rfc/rfc10015.html#section-4)
prohibits offering or selecting static RSA suites in TLS 1.2.
An RSA certificate alone cannot tell you which suite succeeded.

## 6. Enforcing hybrid key exchange

**Requiring a hybrid exchange blocks a classical-only client before it
can send application data in a full handshake.** We ran QuReddy against one isolated TLS 1.3 listener
with three group policies. The address, port, ML-DSA-87 certificate,
trust configuration and AES-256-GCM cipher stayed fixed. All seven
coverage checks completed in each run.

| Listener policy | Selected group | X25519-only control | QuScore and PDF | Inventory |
| --- | --- | --- | ---: | --- |
| Hybrid preferred, X25519 allowed | `X25519MLKEM768` | Negotiated | [**689 B**](../samples/tls/hybrid-optional.pdf) | [CBOM](../samples/tls/hybrid-optional.cdx.json) |
| Hybrid required | `X25519MLKEM768` | Rejected | [**765 A**](../samples/tls/hybrid-required.pdf) | [CBOM](../samples/tls/hybrid-required.cdx.json) |
| Pure ML-KEM required | `ML-KEM-1024` | Rejected | [**820 A+**](../samples/tls/pqc-lab.pdf) | [CBOM](../samples/tls/pqc-lab.cdx.json) |

**The first two runs isolate the effect of allowing standalone X25519.** Both primary
probes negotiated the same group, protocol and cipher. In the first run, the separate X25519 control succeeded. QuReddy
deducted 30 points from 765 and applied the
[B ceiling](../reports/quscore-methods.md#why-735-points-can-produce-689-b)
to the raw score of 735. Requiring the hybrid group removed both
adjustments. A client restricted to X25519 could no longer connect.
The published score rose 76 points even though the primary connection
already used hybrid exchange.

**The third run changes the exchange itself.** The alternate probe
negotiated ML-KEM-1024. QuReddy awarded 180 exchange points in place
of 125. The 55-point increase reflects the product’s scoring policy.
Deployment also depends on support in the client population.

### Reading the ML-KEM-1024 lab report

[![Page one of the local TLS lab PDF. QuScore 820 A+, ML-KEM-1024 key establishment, X25519 rejected and ML-DSA-87 handshake and certificate signatures.](../images/pqc-lab-pdf.png)](../samples/tls/pqc-lab.pdf)

[Open the full PDF](../samples/tls/pqc-lab.pdf) ·
[Inspect the CycloneDX inventory](../samples/tls/pqc-lab.cdx.json)

1. **Post-quantum exchange · `evidence/0005`.** The TLS 1.3 handshake
   selected ML-KEM-1024 for key establishment. AES-256-GCM protected
   application records. The handshake signature used ML-DSA-87.
2. **Classical fallback · `evidence/0006`.** The server explicitly
   rejected the standalone X25519 control. A timeout would leave this
   question open. The report also records rejection of TLS 1.0–1.2.
3. **Certificate and trust · `evidence/0013`.** The leaf public key and
   issuer signature both used ML-DSA-87. The scanner trusted the local
   certificate for these runs and verified `localhost`. Compare the leaf
   SHA-256 fingerprint across all three PDFs to confirm the certificate
   stayed fixed.

An offline certificate assessment can establish the signing algorithm.
Only the TLS observations establish which exchange succeeded and which
alternative the server refused.

## 7. Production verification

**Match the test to the application protocol.** HTTPS over TCP begins with a TLS
ClientHello. In the [PostgreSQL upgrade flow](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-SSL),
the client sends an SSLRequest and waits for `S` before sending ClientHello.
An SMTP client uses EHLO and STARTTLS. QuReddy supports
[14 upgrade modes](../reference/starttls-profiles.md#3-profile-catalog).

[![Direct TLS, PostgreSQL SSLRequest and SMTP STARTTLS reach the TLS handshake through different opening messages.](../images/tls-scan-reports.svg)](../images/tls-scan-reports.svg)

For an authorized endpoint, the following command saves the PDF, JSON,
Rich output and CycloneDX inventory from a single assessment.

```bash
{
  printf 'Authorized TLS hostname and port (host:port) > '
  IFS= read -r target &&
    docker pull docker.io/breachsafe/qureddy:latest &&
    mkdir -p reports &&
    docker run --rm --pull=never -v "$PWD/reports:/reports" \
      docker.io/breachsafe/qureddy:latest scan tls "$target" \
      --format pdf --output-dir /reports/baseline
}
```

Use a directory the container can write to. For a PostgreSQL listener
using SSLRequest, add `--starttls postgres` after the target. Record the
[image digest](../getting-started/docker.md#7-record-the-image-digest),
then repeat with the same image, hostname, port, client settings and
network route. Repeat the `docker run` command with `/reports/after`
as the destination, then compare the control and its supporting notes.

```sh
jq -r '.summary.quscore as $q | .evidence[] |
  select(.probe_role == "classical_control") |
  [input_filename, $q.score, $q.rating, .observation_type,
   .negotiated_group, (.notes // [] | join(" "))] | @tsv
' reports/baseline/scan.json reports/after/scan.json
```

**Correlate the result with real connections.** For example, on an
[NGINX TLS terminator](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#variables),
`$ssl_curve` identifies the negotiated group where supported.
`$ssl_curves` lists client capabilities. Treat an empty or unrecognized
value as a telemetry gap. Confirm the field against a known hybrid
connection before using it in a compliance report.

| Control | Evidence for approval |
| --- | --- |
| Client integrity | Approved client build, trust anchors, effective TLS policy and expected certificate issuer |
| Peer authentication | Successful chain and hostname verification using the production client’s trust store |
| Exchange enforcement | Successful approved handshake and explicit rejection of each prohibited alternative on the same listener |
| Gateway and origin | Correlated inbound and outbound connection records with a negotiated group for each TLS leg |
| Reconnection | Full and resumed handshakes assessed separately, with early data excluded from sensitive operations |
| Older clients and routes | Results across regional edges, legacy listeners and supported STARTTLS modes, including connection failures |

For a service that requires post-quantum confidentiality, report the
number of sensitive transactions that used an approved group on **every
TLS leg**. Count transactions with a confirmed classical leg separately
from those with missing evidence. Correlate opaque request IDs with
connection IDs to account for pooled connections. Keep payloads and
session secrets out of the logs.

**Release criterion.** An authorized client must complete the transaction
with verified peer identity and an approved exchange across the full
route. A confirmed classical leg violates that policy. A timeout or an
unobserved origin connection leaves the decision open. Preserve the
[before and after reports](../reports/compare-scans.md) with the effective
policy and a sanitized transaction trace.
