<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# TLS security masterclass — Which connections protect long-lived data?

<a href="../../README.md">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md)

A bank sends a payroll file to a partner every Friday. The transfer takes
seconds. The account numbers may stay sensitive for years. Both teams
report **TLS 1.3 and AES-256-GCM**. Can the bank require post-quantum
protection for every transfer?

In a [saved QuReddy assessment of breachsafe.io](../samples/tls/breachsafe.io.pdf),
two connections used that exact protocol and cipher. **Only one used ML-KEM.**
The difference is visible in a single field in the server’s reply.

The bank is a fictional exercise. The four public and lab examples use
saved reports. You can read them offline with `jq`. Section 7 covers an
isolated before-and-after test and a check for your own service.

## Contents

1. [Follow the payroll file](#1-follow-the-payroll-file)
2. [Read the TLS handshake](#2-read-the-tls-handshake)
3. [Decode the key share](#3-decode-the-key-share)
4. [Separate authentication from confidentiality](#4-separate-authentication-from-confidentiality)
5. [Compare two recorded handshakes](#5-compare-two-recorded-handshakes)
6. [Explain the four QuScores](#6-explain-the-four-quscores)
7. [Verify the change](#7-verify-the-change)

## 1. Follow the payroll file

An adversary can record encrypted transfers today and retain them until
a future capability makes decryption practical. NIST calls this
[harvest now, decrypt later](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography).
Tomorrow’s configuration change protects future connections. Copies of
Friday’s traffic retain the protection negotiated on Friday.

Where does the file travel in plaintext? In this design, the gateway
terminates TLS, inspects the request and opens a second connection.

```text
Bank transfer client        Partner gateway         Payroll service
        │                         │                        │
        │── TLS A · hybrid ──────▶│                        │
        │                         │ Decrypt and inspect    │
        │                         │── TLS B · X25519 ─────▶│
        │                         │                        │
        └─ Internet connection ───┘                        │
                                  └─ Internal connection ──┘
```

The gateway can read the file unless the application encrypted it
separately. An observer on the internal network can record connection B.
A scan of the public hostname measures connection A. Ask the gateway
operator for the **upstream negotiated group** to evaluate B.

Record the hostname, port, client population, TLS termination point
and required confidentiality period for each leg. A proxy that forwards
encrypted bytes without terminating TLS preserves a single handshake
across that hop.

## 2. Read the TLS handshake

Transport Layer Security (TLS) lets two peers agree on keys, authenticate
the peer they expect and protect application data. In this full TLS 1.3
handshake, the client authenticates the server with a certificate.
Resumption, client certificates and early data are outside this example.

**Where does encryption start?** Follow the arrows through `ServerHello`.

[![The client offers parameters. The server selects a group and cipher. Handshake keys protect the certificate, signature and Finished messages. Application traffic uses separate keys.](../diagrams/masterclasses/tls-handshake.svg)](../diagrams/masterclasses/tls-handshake.svg)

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

An observer who edits the client’s advertised groups in transit changes
the transcript. Correct transcript verification detects the mismatch.
A client that offers only X25519 can complete a valid classical handshake
when the server permits it. That distinction matters when investigating
a suspected downgrade.

See [RFC 9846 §2](https://www.rfc-editor.org/rfc/rfc9846.html#section-2),
[authentication messages](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5)
and [service identity checks](https://www.rfc-editor.org/rfc/rfc9525.html#section-6).

## 3. Decode the key share

In a packet viewer, open the final `ServerHello`. Read the selected version,
the cipher suite and the group in `key_share`. These are illustrative wire
values for the two measured negotiations.

| ServerHello field | Hybrid connection | Classical connection |
| --- | --- | --- |
| `legacy_version` | `0x0303` | `0x0303` |
| `supported_versions` selection | `0x0304` · TLS 1.3 | `0x0304` · TLS 1.3 |
| `cipher_suite` | `0x1302` · AES-256-GCM | `0x1302` · AES-256-GCM |
| **`key_share.group`** | **`0x11EC` · X25519MLKEM768** | **`0x001D` · X25519** |

Two fields often mislead reviewers. TLS 1.3 retains `0x0303` in
`legacy_version` for compatibility. The selected version is in
[`supported_versions`](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.1).
The suite `TLS_AES_256_GCM_SHA384` specifies record protection and
the hash used by the TLS key schedule. Read the group separately in
the [IANA TLS registries](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml).

**What changes on the wire when the client adds ML-KEM?**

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

## 4. Separate authentication from confidentiality

**If both connections use AES-256, why does the group matter?**
AES protects records with keys derived during the handshake. In a full
X25519-only exchange, a future quantum computer capable of defeating
that exchange could allow an adversary with a sufficient recording to
recover the session’s traffic keys. AES can remain secure throughout.

Hybrid key exchange combines two independent contributions so that
the resulting secret is designed to remain protected if either component
stays secure. A client that negotiated X25519 alone received no ML-KEM
contribution. See [hybrid key exchange in TLS](https://www.rfc-editor.org/rfc/rfc9954.html)
and the [TLS key schedule](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1).

**What did the certificate protect?** The saved BreachSAFE report
contains three distinct facts.

| Evidence | Recorded value | What it tells you |
| --- | --- | --- |
| Leaf public key | EC, 256 bits | Which public key the server certificate binds to the service |
| Issuer signature | `ecdsa-with-SHA256` | How the issuer signed that certificate |
| Handshake signature | `ecdsa_secp256r1_sha256` | How the server proved possession of its private key in this connection |

A future ability to forge classical signatures threatens authentication
of new connections. Forging a signature later does not reveal the
ephemeral secret of a past session. Plan the signing migration separately
from the key exchange migration. [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
specifies ML-DSA for digital signatures.

**What about repeat connections?** A resumed session can use a pre-shared
key alone or combine it with a fresh exchange. Record the resumption mode
alongside the selected group. TLS 1.3 early data, called **0-RTT**, can be
replayed. For payroll submissions, wait for the authenticated handshake
before accepting a transfer and enforce transaction uniqueness in the
application. See [RFC 9846 §2.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-2.2)
and [§8](https://www.rfc-editor.org/rfc/rfc9846.html#section-8).

## 5. Compare two recorded handshakes

Open the [saved PDF](../samples/tls/breachsafe.io.pdf). The report shows
a verified chain, a matching hostname and a warning about long-term
confidentiality. Which connection triggered the warning?

[![QuReddy recorded a hybrid handshake and accepted standalone X25519 on a second connection. The TLS session scored 680 B.](../images/breachsafe-tls-pdf.png)](../samples/tls/breachsafe.io.pdf)

Run from the repository root with `jq`. The command reads the
[saved JSON](../samples/tls/breachsafe.io.json) without contacting the service.
It selects successful, group-specific handshakes. The separate cipher
sweeps test a different question.

```sh
jq -r '.evidence[] |
  select(.evidence_type == "tls.negotiation" and
         .observation_type == "negotiated" and .expected_group != null) |
  [.probe_role, .protocol_version, .negotiated_group, .cipher_suite] | @tsv
' docs/samples/tls/breachsafe.io.json
```

```text
hybrid_readiness   TLSv1.3  X25519MLKEM768  TLS_AES_256_GCM_SHA384
classical_control  TLSv1.3  X25519          TLS_AES_256_GCM_SHA384
```

The report links the hybrid handshake to `evidence/0000` and the
classical connection to `evidence/0006`. The first establishes hybrid
support. The second establishes that a client could still connect
without ML-KEM. **Hybrid protection was optional on the tested route.**

[![Two independent connections to the same endpoint. The hybrid probe negotiates X25519MLKEM768. The control negotiates X25519 alone.](../diagrams/reporting/tls-control-probes.svg)](../diagrams/reporting/tls-control-probes.svg)

The bank needs the actual transfer record to determine which path
protected Friday’s file. Look up the negotiated group in the client
or TLS terminator logs. A successful control alone cannot establish
that an attacker influenced a real session.

**Did the scanner complete every check?** Read the coverage receipts
before deciding which older clients the listener will refuse.

```sh
jq -r '.coverage[] | select(.state != "complete") |
  [.runtime, .scope, .state, .reason] | @tsv
' docs/samples/tls/breachsafe.io.json
```

The legacy helper timed out before observing a result for **TLS 1.1**
and **TLS 1.2**. The primary runtime completed its sweeps. Keep the two
successful TLS 1.3 observations and repeat the missing checks before
signing off on [legacy cipher coverage](../concepts/legacy-openssl.md#coverage-and-limits).

## 6. Explain the four QuScores

QuScore is BreachSAFE’s grading policy. First identify the subject.
A **session** describes a measured connection. An **offer** grades
observed protocol and cipher support. An **alternate probe** records
a separately tested exchange. The [TLS rules](../reports/quscore-methods.md#2-tls-and-starttls)
define the credit and deductions for each path.

| Recorded assessment | Subject | QuScore | Decisive evidence |
| --- | --- | ---: | --- |
| [PQC lab](../samples/tls/pqc-lab.pdf) | Alternate probe | **820 A+** | ML-KEM-1024 negotiated. The separate X25519 control was rejected. |
| [BreachSAFE](../samples/tls/breachsafe.io.pdf) | Session | **680 B** | Hybrid negotiated. Standalone X25519 also succeeded. |
| [Cloudflare PQ research endpoint](../samples/tls/pq.cloudflareresearch.com.pdf) | Session | **600 C** | Hybrid and classical paths succeeded. Additional probes found deprecated TLS, 3DES and static RSA. |
| [BadSSL](../samples/tls/badssl.com.pdf) | TLS offer | **398 F** | TLS 1.2 and AES-256-GCM earned credit. Three exposure categories cost 80 points. |

**Why did two sessions with the same hybrid group and cipher finish 80 points apart?**
Compare the two saved assessments side by side.

| Factor | BreachSAFE | Cloudflare PQ research |
| --- | ---: | ---: |
| Base | 300 | 300 |
| X25519MLKEM768 | +125 | +125 |
| TLS 1.3 | +140 | +140 |
| AES-256-GCM | +110 | +110 |
| Leaf issuer signature | +35 | +35 |
| Standalone X25519 accepted | −30 | −30 |
| Deprecated TLS accepted | — | −20 |
| 3DES accepted | — | −35 |
| TLS 1.2 static RSA accepted | — | −25 |
| **Published QuScore** | **680 B** | **600 C** |

A dash means the report applied no deduction for that category.
The 80-point difference comes from additional connections. The
[Cloudflare report](../samples/tls/pq.cloudflareresearch.com.json)
records the hybrid handshake and the older paths separately.

Read both calculations directly from the saved files.

```sh
jq -r '.target.locator, (.summary.quscore.factors[] |
  [.factor, .points] | @tsv), (.summary.quscore |
  [.scope, .score, .rating] | @tsv)
' docs/samples/tls/breachsafe.io.json docs/samples/tls/pq.cloudflareresearch.com.json
```

**How can a service with a valid certificate earn 398 F?** In the
[BadSSL breakdown](../reports/quscore.md#badssl-398-f), the base, protocol,
cipher and issuer contributed `300 + 70 + 88 + 20 = 478`. Three deductions
reduced the result to `478 − 20 − 35 − 25 = 398`. Multiple 3DES findings
contributed one category deduction. [Trace two of them to the same CBOM algorithm](../reports/trace-a-finding.md#match-two-findings-to-one-algorithm).

For TLS 1.2, distinguish `TLS_RSA_WITH_AES_128_GCM_SHA256`, which uses
RSA key transport, from `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, which
uses ephemeral elliptic-curve key exchange and RSA authentication.
[RFC 10015 §4](https://www.rfc-editor.org/rfc/rfc10015.html#section-4)
prohibits offering or selecting static RSA suites in TLS 1.2.
An RSA certificate alone cannot tell you which suite succeeded.

## 7. Verify the change

Return to the bank. Its proposed policy requires a fresh approved
post-quantum or hybrid exchange on each transfer connection. A compatible
client must still deliver the file. A classical-only client must fail
before any payroll data crosses the connection.

**What changes when the server requires hybrid exchange?** In an isolated
Docker lab, we ran QuReddy twice against the same TLS 1.3 listener.
We kept the same certificate, cipher and scanner image and changed only
the server’s allowed groups. All seven coverage checks completed in each run.

| Measurement | Before | After |
| --- | --- | --- |
| Allowed groups | `X25519MLKEM768:X25519` | `X25519MLKEM768` |
| Hybrid handshake | Negotiated | Negotiated |
| X25519 control | Negotiated | Server declined the group |
| Classical deduction | −30 | 0 |
| **TLS session QuScore** | **680 B** | **710 B+** |
| Certificate trust | Self-signed leaf | Self-signed leaf |

The control changed from `negotiated` to `not_offered`. Its evidence
notes recorded `server declined offered group X25519`. The same leaf
fingerprint appeared in both runs. The lab demonstrated group enforcement.
Both reports still flagged the untrusted certificate, so a client using
that trust store would reject the service.

**First locate the TLS listener.** HTTPS normally begins with a TLS
ClientHello. In the [PostgreSQL upgrade flow](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-SSL),
the client sends an SSLRequest and waits for `S` before sending ClientHello.
An SMTP client uses EHLO and STARTTLS. QuReddy supports
[14 upgrade modes](../reference/starttls-profiles.md#3-profile-catalog).

[![Direct TLS, PostgreSQL SSLRequest and SMTP STARTTLS reach the TLS handshake through different opening messages.](../images/tls-scan-reports.svg)](../images/tls-scan-reports.svg)

For a fresh assessment, use an authorized hostname and port. Pull the
image once. The bundle includes JSON, Rich and CycloneDX. Request PDF
to add the document to the same directory.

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

| Acceptance check | Evidence to retain | Decision |
| --- | --- | --- |
| Approved client | Negotiated group, verified service identity and successful test transfer | The partner can deliver using the required protection. |
| Classical-only client | Explicit rejection during group negotiation on the same listener | This tested alternative is closed. A timeout leaves the test open. |
| Other routes | Results for other allowed groups, older protocol versions, regional edges and upstream connections | Apply the policy at each termination point. |
| Resumed transfer | Session mode, fresh group when required and early-data policy | Verify that reconnecting clients meet the same business requirement. |
| Production transfer | Correlated transfer ID, route, selected group and outcome for both legs | Confirm which protection the actual transfer received. |

Use [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html) to retire
TLS 1.0 and 1.1. For new protocols, [RFC 9852 §4](https://www.rfc-editor.org/rfc/rfc9852.html#section-4)
requires TLS 1.3 as the default. The bank’s requirement to enforce an
approved exchange on every payroll connection is an additional policy.

**The release decision.** Keep the change open if the hybrid test succeeds
and the X25519 control times out. If the server explicitly rejects X25519,
check the other permitted groups and the upstream connection. Approve
the route when the partner’s transfer succeeds and each leg meets the
policy. Preserve the [before and after evidence](../reports/compare-scans.md)
with the transfer record.
