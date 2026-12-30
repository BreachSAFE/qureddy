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
3. [How TLS policy changes the risk to recorded traffic](#3-how-tls-policy-changes-the-risk-to-recorded-traffic)
   - [A. Hybrid key exchange protects the recording](#a-hybrid-key-exchange-protects-the-recording)
      - [A1. The server selects a group](#a1-the-server-selects-a-group)
      - [A2. Each endpoint establishes the same secret](#a2-each-endpoint-establishes-the-same-secret)
      - [A3. The client authenticates the server](#a3-the-client-authenticates-the-server)
      - [A4. Each sender protects its records](#a4-each-sender-protects-its-records)
      - [A5. An adversary retains a copy](#a5-an-adversary-retains-a-copy)
   - [B. A restricted client gets through on X25519 alone](#b-a-restricted-client-gets-through-on-x25519-alone)
      - [B1. The original offer excludes hybrid groups](#b1-the-original-offer-excludes-hybrid-groups)
      - [B2. One secret carries the risk](#b2-one-secret-carries-the-risk)
      - [B3. The handshake passes verification](#b3-the-handshake-passes-verification)
      - [B4. The observer collects encrypted traffic](#b4-the-observer-collects-encrypted-traffic)
      - [B5. Forward secrecy has a specific guarantee](#b5-forward-secrecy-has-a-specific-guarantee)
      - [B6. Enforce the policy on the server](#b6-enforce-the-policy-on-the-server)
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

## 3. How TLS policy changes the risk to recorded traffic

Both lab clients verified the server’s ML-DSA-87 signature and
negotiated TLS 1.3 with AES-256-GCM. A service owner monitoring only
those fields would miss the difference that matters to an adversary
collecting traffic. Only one client used ML-KEM.

Both diagrams follow full TLS 1.3 handshakes on port 4443 without a
pre-shared key. The [packet capture](../samples/tls/tls-policy.pcap)
contains the handshakes. Application traffic and passive collection
illustrate the threat model.

### A. Hybrid key exchange protects the recording

**What reaches the wire?**
Frame 5 carries the client’s public material. Frame 7 carries the
server’s reply. The two endpoints use private keys that stay local.

[![The server selects X25519MLKEM768 in frame 7. The two peers establish independent ML-KEM and X25519 secrets, verify the handshake and protect each direction with its own AES key.](../diagrams/masterclasses/tls-handshake.svg)](../diagrams/masterclasses/tls-handshake.svg)

#### A1. The server selects a group

The client advertises groups in `supported_groups` and sends public
material in `key_share`. The server selects X25519MLKEM768. If a client
lists an acceptable group without supplying its share, the server can
request that share with `HelloRetryRequest`.

#### A2. Each endpoint establishes the same secret

The server encapsulates a 32-byte ML-KEM secret using the client’s
public key and sends the resulting ciphertext. The client decapsulates
it using its private key. Separately, each peer computes a 32-byte
X25519 secret from its ephemeral private key and the other peer’s
public share.

Each endpoint places the ML-KEM secret first and the X25519 secret
second. This 64-byte value enters the [TLS key schedule](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1)
locally. The [share sizes on the wire](#wire-evidence) describe public
material and ciphertext. The shared secret itself never crosses the link.

#### A3. The client authenticates the server

Handshake keys protect `EncryptedExtensions`, `Certificate`,
`CertificateVerify` and `Finished`. The client validates the chain and
[service name](https://www.rfc-editor.org/rfc/rfc9525.html#section-6).
The server proves possession of its signing key by signing the
handshake transcript. Both peers check the other’s `Finished` message.

#### A4. Each sender protects its records

TLS derives separate application traffic secrets for the two directions.
The client and server each use their own AES-256-GCM write key. Each
record carries an authentication tag that the receiver verifies.

#### A5. An adversary retains a copy

If a future adversary defeats X25519, the independent ML-KEM secret
still protects this recording under the [hybrid security assumptions](https://www.rfc-editor.org/rfc/rfc9958.html#section-13.1).
The remaining question for the service owner is whether the server
lets another client omit ML-KEM entirely.

### B. A restricted client gets through on X25519 alone

**The attacker’s objective is a recording whose confidentiality depends
on classical key exchange alone.** Assume an adversary can influence the
group policy on a client and independently obtain a copy of the traffic.
The client still authenticates the intended server. The adversary has
no access to application memory or private keys.

[![The client offers only X25519. The service accepts. In the threat model a passive fiber tap copies the hello messages and encrypted records. The two endpoints establish one X25519 secret and authenticate the same transcript.](../diagrams/masterclasses/tls-handshake-exposure.svg)](../diagrams/masterclasses/tls-handshake-exposure.svg)

#### B1. The original offer excludes hybrid groups

In frame 29 the client offers X25519 alone. Frame 31 selects it on
the first attempt. Here **fallback** means the listener allows a
classical alternative. Both connections negotiated TLS 1.3.
The [lab](#6-enforcing-hybrid-key-exchange) imposed the restriction
deliberately. Establishing interference in production requires the
client’s effective policy, approved configuration and change history.

#### B2. One secret carries the risk

Each peer uses its own ephemeral X25519 private key and the other
peer’s public share. The resulting 32-byte secret supplies the entire
key exchange input. AES-256-GCM uses keys derived by TLS. Selecting
AES-256 adds no independent key exchange.

[![X25519 alone supplies one secret. The hybrid exchange adds an independent ML-KEM secret. The AES cipher suite is identical.](../diagrams/explanation/tls-record-protection.svg)](../diagrams/explanation/tls-record-protection.svg)

#### B3. The handshake passes verification

The policy took effect before `ClientHello`. Both peers saw the same
offer and selection. An unauthorized edit to the offer in transit would
leave honest peers with different transcripts and cause
[handshake verification to fail](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.3).
A valid transcript can reflect an unauthorized client configuration.

#### B4. The observer collects encrypted traffic

A passive tap can copy the exchange and encrypted records while the
transaction completes normally. A trusted inspection proxy has different
access. It terminates one connection and starts another, handling the
TLS plaintext between them. An adversary who already controls application
memory may see data during the transaction, even over hybrid TLS.

#### B5. Forward secrecy has a specific guarantee

After both peers erase their ephemeral secrets, later theft of the
server’s signing key alone leaves both recorded exchanges protected.
That is the [forward secrecy guarantee](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-F.1).
**Treating it as a guarantee against a future failure of X25519 creates
a false sense of security.**

If a cryptographically relevant quantum computer can defeat X25519,
the recording in B loses confidentiality under the stated assumptions.
AES-256-GCM can remain secure as an algorithm while the keys for this
session lose their secrecy. The hybrid connection in A retains its
independent ML-KEM protection. [Compare the consequences for RSA and X25519](../concepts/why-hybrid-pq.md#3-if-a-quantum-adversary-can-defeat-rsa-and-x25519).

#### B6. Enforce the policy on the server

**Reject classical-only connections.** Require an approved
post-quantum exchange wherever the service carries long-lived secrets.
In the [four-connection experiment](../concepts/why-hybrid-pq.md#5-measuring-hybrid-enforcement-with-qureddy),
port 4444 accepts the hybrid client and refuses the X25519-only client.
Clients limited to X25519 lose connectivity on that listener.
Identify them in connection logs before enforcement and assign an
owner to each client upgrade.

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
