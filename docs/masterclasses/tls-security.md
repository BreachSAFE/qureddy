<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Understanding TLS security in an era of accelerating cryptographic threats

<a href="../../README.md">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Masterclasses](README.md)

> “The problem is that you think you have time.”
>
> — Adapted from [Jack Kornfield, *Buddha’s Little Instruction Book*](https://www.wildmind.org/blogs/on-practice/jack-kornfield-the-trouble-is-you-think-you-have-time)

**Both clients verified the same TLS server. Only one used post-quantum
key exchange.** We held the certificate, protocol and cipher suite
constant and changed the key exchange group each client offered.

| Lab observation | First connection | Second connection |
| --- | --- | --- |
| TLS version | TLS 1.3 | TLS 1.3 |
| Record cipher | AES-256-GCM | AES-256-GCM |
| Handshake signature | ML-DSA-87 | ML-DSA-87 |
| Certificate validation | Lab trust store · passed | Lab trust store · passed |
| **Selected group** | **X25519MLKEM768** | **X25519** |

[Two bytes in each server reply](#wire-evidence) distinguish those
connections. The first establishes **hybrid support**. The second
shows that **the server permits classical key exchange**. The clients
verified the server’s identity locally. The public handshake fields
identify the group each connection used.

The [US National Security Agency](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
reports that adversaries already collect encrypted information for
future decryption. [Canada’s Cyber Centre](https://www.cyber.gc.ca/sites/default/files/national-cyber-threat-assessment-2027-2028.pdf#page=44)
identifies information with lasting intelligence value as a priority
for state actors. [NIST urges faster migration](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security),
starting with critical and high-risk systems.

For a service carrying sensitive records, start with the **least
protected connection the service will accept**. Then measure how often
requests use that connection and how long the information must stay
confidential.

[PQC lab PDF · 820 A+](../samples/tls/pqc-lab.pdf) ·
[Cloudflare Research PDF · 600 C](../samples/tls/pq.cloudflareresearch.com.pdf) ·
[BadSSL PDF · 398 F](../samples/tls/badssl.com.pdf) ·
[Controlled configuration change](#6-from-post-quantum-support-to-enforcement)

## Contents

1. [Nation-state collection and the exposure window](#1-nation-state-collection-and-the-exposure-window)
2. [A history of attacks on cryptography and trust](#2-a-history-of-attacks-on-cryptography-and-trust)
   - [2.1 Heartbleed and POODLE](#21-heartbleed-and-poodle)
   - [2.2 A chronology of SSL, TLS and trust failures](#22-a-chronology-of-ssl-tls-and-trust-failures)
   - [2.3 Key generation and compression](#23-key-generation-and-compression)
   - [2.4 Shared keys and client behavior](#24-shared-keys-and-client-behavior)
   - [2.5 Certificate trust and HTTPS interception](#25-certificate-trust-and-https-interception)
   - [2.6 Signed software and build integrity](#26-signed-software-and-build-integrity)
   - [2.7 AI research and migration decisions](#27-ai-research-and-migration-decisions)
   - [2.8 Where TLS terminates](#28-where-tls-terminates)
3. [How TLS protects confidentiality and integrity](#3-how-tls-protects-confidentiality-and-integrity)
4. [When TLS 1.3 and AES-256 are insufficient for long-term confidentiality](#4-when-tls-13-and-aes-256-are-insufficient-for-long-term-confidentiality)
5. [Measuring cryptographic exposure in real deployments](#5-measuring-cryptographic-exposure-in-real-deployments)
6. [From post-quantum support to enforcement](#6-from-post-quantum-support-to-enforcement)
7. [Establishing assurance across the infrastructure](#7-establishing-assurance-across-the-infrastructure)

<details>
<summary>Jump to a case study, handshake phase or lab report</summary>

- [What the collector keeps](#what-the-collector-keeps)
- [Why the migration moved from years to months](#why-the-migration-moved-from-years-to-months)
- [A. Hybrid key exchange protects the recording](#a-hybrid-key-exchange-protects-the-recording)
  - [A1. The server selects a group](#a1-the-server-selects-a-group)
  - [A2. Each endpoint establishes the same secret](#a2-each-endpoint-establishes-the-same-secret)
  - [A3. The client authenticates the server](#a3-the-client-authenticates-the-server)
  - [A4. Each sender protects its records](#a4-each-sender-protects-its-records)
  - [A5. An adversary retains a copy](#a5-an-adversary-retains-a-copy)
- [B. The server accepts X25519 alone](#4-when-tls-13-and-aes-256-are-insufficient-for-long-term-confidentiality)
  - [B1. The original offer excludes hybrid groups](#b1-the-original-offer-excludes-hybrid-groups)
  - [B2. One secret carries the risk](#b2-one-secret-carries-the-risk)
  - [B3. The handshake passes verification](#b3-the-handshake-passes-verification)
  - [B4. The observer collects encrypted traffic](#b4-the-observer-collects-encrypted-traffic)
  - [B5. Forward secrecy has a specific guarantee](#b5-forward-secrecy-has-a-specific-guarantee)
  - [B6. Enforce the policy on the server](#b6-enforce-the-policy-on-the-server)
- [Wire evidence](#wire-evidence)
- [Resumption and early data](#resumption-and-early-data)
- [Cloudflare Research and classical fallback](#cloudflare-research-and-classical-fallback)
- [How the server proved its identity](#how-the-server-proved-its-identity)
- [Where the 3DES warning came from](#where-the-3des-warning-came-from)
- [Why three reports show the same cipher](#why-three-reports-show-the-same-cipher)
- [Reading the ML-KEM-1024 lab report](#reading-the-ml-kem-1024-lab-report)
- [Where a TLS policy takes effect](#where-a-tls-policy-takes-effect)
- [A rejected X25519 connection still leaves a question](#a-rejected-x25519-connection-still-leaves-a-question)
- [Key exchange from the client to the origin](#key-exchange-from-the-client-to-the-origin)
- [What changes at an inspection proxy](#what-changes-at-an-inspection-proxy)

</details>

## 1. Nation-state collection and the exposure window

### What the collector keeps

During [Operation Ivy Bells](https://seapower.navy.gov.au/sites/default/files/2023-02/SPC-A_2021_Annual_3.pdf#page=178),
US intelligence crews returned to an undersea telephone cable in the
Sea of Okhotsk to collect tapes and leave fresh ones. The tapes held
Soviet naval conversations about ship maintenance and submarine
operations. By the time analysts heard the voices, the calls were over.

Decades later, the [FBI’s Salt Typhoon investigation](https://www.ic3.gov/PSA/2025/PSA250424-2)
documented the theft of call records and private communications from
telecommunications providers. A [joint government advisory, pp. 10–11](https://www.ic3.gov/CSA/2025/250827.pdf#page=10)
describes state-sponsored packet capture targeting particular customers
of internet service providers.

TLS changes what a collector takes away. On a passively monitored
link, an observer sees public handshake messages and encrypted records.
The client authenticates the server and the session proceeds normally.
Neither endpoint receives a TLS alert when an observer copies the traffic.

[![A passive tap copies encrypted traffic to an archive while the original TLS connection continues between the two endpoints.](../images/harvest-now-decrypt-later.svg)](../images/harvest-now-decrypt-later.svg)

An organization can delete its own logs and retire the service. An
adversary who retained the encrypted traffic can keep it for future
decryption. [NIST calls this strategy
*harvest now, decrypt later*](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography).

The value of that recording depends on what it contains and how long
the information remains sensitive.

- **National security** — diplomatic communications, intelligence
  sources and defense capabilities.
- **Intellectual property** — pharmaceutical research, semiconductor
  designs and proprietary manufacturing processes.
- **Personal information** — medical histories, genomic data and
  identity records.
- **Critical infrastructure** — engineering drawings, operational
  dependencies and industrial control architectures.
- **Commercial intelligence** — acquisition plans, negotiations
  and confidential research.

A service can go through several generations of hardware, software
and certificates while the information it once carried remains
sensitive.

<details>
<summary>Evidence of fiber interception and the Royal Mint Court inquiry</summary>

The European Court of Human Rights describes [Sweden’s interception
of communications on cross-border fiber, §§25–26 and 290](https://hudoc.echr.coe.int/eng?i=001-210078).
The [Royal Mint Court decision, §§61–63](https://assets.publishing.service.gov.uk/media/696f5853f6aa424b452e334b/260120_Combined_DL_IR_RtoC_-_Royal_Mint_Court_London__3353754_and_3353755_.pdf#page=12)
examined concerns over telecommunications cables near China’s proposed
embassy in London. The UK government found no basis to conclude that
the development would interfere with those cables.

</details>

### Why the migration moved from years to months

**Another quarter of classical fallback means three more months
of traffic available for collection.** A security team reviewing
that exception needs to know how many sensitive requests still
use the classical path and how long the information in those
requests must remain confidential.

NIST [began its public effort in 2016 and selected the first four
algorithms in July 2022](https://www.nist.gov/news-events/news/2022/07/nist-announces-first-four-quantum-resistant-cryptographic-algorithms).
It [published the first three standards in August 2024](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards).

On December 2, 2026, the [NSA urged immediate action on US national security
systems](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).
The next day, [NIST called for faster migration of high-risk and
critical systems](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security).
On December 5, [Anthropic and OpenAI reported findings from tests of
unreleased AI models](https://www.anthropic.com/news/joint-statement-cryptography).
Both labs moved their own migration targets from several years away
to the **first half of 2027**, with critical systems moving earlier.

[![In December 2026 the NSA and NIST urged faster migration. Anthropic and OpenAI moved their deployment targets from several years away to the first half of 2027, with critical systems earlier.](../diagrams/masterclasses/tls-exposure-window.svg)](../diagrams/masterclasses/tls-exposure-window.svg)

**For high-risk services, assume a threat horizon of months to a few
years when testing the migration plan.** The date of a cryptographically
relevant quantum computer remains unknown. The practical question is
whether the information in a recording made today will still be
sensitive when that capability arrives. For medical histories and
classified communications, plan on the answer being yes.

<details>
<summary>How the Mosca model accounts for the last classical connection</summary>

[RFC 9958 §7](https://www.rfc-editor.org/rfc/rfc9958.html#section-7)
relates three intervals.

- **x** is the time information must remain confidential after transmission.
- **y** is the time until the last route carrying it requires an approved
  post-quantum exchange.
- **z** is the time until a cryptographically relevant quantum computer
  becomes available.

When **x + y > z**, information sent near the end of the migration
still needs protection when that capability arrives. Where **x > z**,
even a recording made today falls inside the exposure window. Use the
shortest threat horizon in the review and include delays in vendor
updates, client deployment and retirement of fallback paths.

</details>

Start with the connections active today. Identify which clients still
negotiate classical groups, verify which ones need upgrades and assign
an owner to retire each exception. The history of TLS shows how a
compatibility setting can keep an older path open long after most
clients have moved on.

## 2. A history of attacks on cryptography and trust

In 2014, two disclosures six months apart forced operators to make
different decisions about the same servers.

### 2.1 Heartbleed and POODLE

- **April.** [Heartbleed](https://openssl-library.org/news/secadv/20140407.txt)
  exposed OpenSSL process memory. Operators patched affected
  installations and replaced potentially exposed secrets.
- **October.** [POODLE](https://security.googleblog.com/2014/10/this-poodle-bites-exploiting-ssl-30.html)
  exposed a compatibility risk. Browsers retried failed connections
  with SSL 3.0. A fully patched server that still accepted SSL 3.0
  left that path open.

Both incidents put **confidentiality** at risk. One involved the code
handling a request in memory. The other involved the protocols that
clients and servers still agreed to use. Attacks on certificate
authorities and software distribution have reached further, undermining
the **authenticity** of the peer and the **integrity** of the software
entrusted with the data.

> “I learned to look beyond the cryptography, at the entire system, to find weaknesses.”
>
> — Bruce Schneier, [*Secrets and Lies*, preface](https://www.schneier.com/books/secrets-and-lies-pref/)

### 2.2 A chronology of SSL, TLS and trust failures

The highlighted row marks the **2018 release of TLS 1.3**. The redesign retired
several mechanisms implicated in earlier disclosures. Incidents after
2018 show how much still depends on the client, the issuer and the
software that handles plaintext.

[![SSL, TLS and trust incidents from 1995 to 2026 in one chronology. The highlighted 2018 row marks the TLS 1.3 redesign. The remaining incidents include client software, trust services and signed updates.](../diagrams/masterclasses/tls-failure-history.svg)](../diagrams/masterclasses/tls-failure-history.svg)

<details>
<summary>Check the CVE records, historical CWE labels and protocol references</summary>

The chronology covers public disclosures, incidents and standards
milestones. The trust and software incidents have their own
[primary sources below](#25-certificate-trust-and-https-interception).
A CVE identifies a vulnerability. A CWE describes a class of weakness.
The table preserves the labels published in the linked records. Older
entries use [CWE-310](https://cwe.mitre.org/data/definitions/310.html),
a historical grouping that MITRE prohibits for new mappings.

| Disclosure and technical source | Vulnerability record | Published weakness |
| --- | --- | --- |
| [Debian OpenSSL](https://www.debian.org/security/2008/dsa-1571) | [CVE-2008-0166](https://nvd.nist.gov/vuln/detail/CVE-2008-0166) | [CWE-338](https://cwe.mitre.org/data/definitions/338.html) |
| [Renegotiation](https://www.rfc-editor.org/rfc/rfc5746.html#section-1) | [CVE-2009-3555](https://nvd.nist.gov/vuln/detail/CVE-2009-3555) | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |
| [BEAST](https://www.rfc-editor.org/rfc/rfc7457.html#section-2.3) | [CVE-2011-3389](https://nvd.nist.gov/vuln/detail/CVE-2011-3389) | [CWE-326](https://cwe.mitre.org/data/definitions/326.html) |
| [CRIME](https://www.rfc-editor.org/rfc/rfc7457.html#section-2.6) | [CVE-2012-4929](https://nvd.nist.gov/vuln/detail/CVE-2012-4929) | [CWE-310](https://cwe.mitre.org/data/definitions/310.html) (historical) |
| [Lucky Thirteen](https://www.rfc-editor.org/rfc/rfc7457.html#section-2.4) | [CVE-2013-0169](https://nvd.nist.gov/vuln/detail/CVE-2013-0169) | [CWE-310](https://cwe.mitre.org/data/definitions/310.html) (historical) |
| [BREACH](https://www.rfc-editor.org/rfc/rfc7457.html#section-2.6) | [CVE-2013-3587](https://nvd.nist.gov/vuln/detail/CVE-2013-3587) | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) |
| [Heartbleed](https://openssl-library.org/news/secadv/20140407.txt) | [CVE-2014-0160](https://nvd.nist.gov/vuln/detail/CVE-2014-0160) | [CWE-125](https://cwe.mitre.org/data/definitions/125.html) |
| [POODLE](https://www.rfc-editor.org/rfc/rfc7457.html#section-2.4) | [CVE-2014-3566](https://nvd.nist.gov/vuln/detail/CVE-2014-3566) | [CWE-310](https://cwe.mitre.org/data/definitions/310.html) (historical) |
| [Apple Secure Transport](https://support.apple.com/en-us/103607) | [CVE-2014-1266](https://nvd.nist.gov/vuln/detail/CVE-2014-1266) | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |
| [DROWN](https://openssl-library.org/news/secadv/20160301.txt) | [CVE-2016-0800](https://nvd.nist.gov/vuln/detail/CVE-2016-0800) | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) · [CWE-310](https://cwe.mitre.org/data/definitions/310.html) (historical) |
| [ALPACA](https://www.usenix.org/conference/usenixsecurity21/presentation/brinkmann) | [CVE-2021-3618](https://nvd.nist.gov/vuln/detail/CVE-2021-3618) | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |
| [OpenSSL X.509](https://openssl-library.org/news/secadv/20221101.txt) | [CVE-2022-3602](https://nvd.nist.gov/vuln/detail/CVE-2022-3602) | [CWE-787](https://cwe.mitre.org/data/definitions/787.html) |
| [curl wildcard matching](https://curl.se/docs/CVE-2023-28321.html) | [CVE-2023-28321](https://nvd.nist.gov/vuln/detail/CVE-2023-28321) | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |
| [curl QUIC pinning](https://curl.se/docs/CVE-2025-13034.html) | [CVE-2025-13034](https://nvd.nist.gov/vuln/detail/CVE-2025-13034) | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |

The renegotiation and POODLE rows use NVD’s own classifications.
The records also contain assessments from other contributors.
The timeline uses disclosure dates. [CERT published BREACH in 2013](https://kb.cert.org/vuls/id/987798)
and [USENIX presented ALPACA in 2021](https://www.usenix.org/conference/usenixsecurity21/presentation/brinkmann).
NVD published the corresponding entries in 2020 and 2022.
The curl QUIC advisory appeared in January 2026 with a 2025 CVE identifier.

</details>

### 2.3 Key generation and compression

**Key generation.** In 1995,
[Berkeley researchers demonstrated a flaw in Netscape’s SSL key generation](https://people.eecs.berkeley.edu/~daw/press/iang/ian2.html).
Thirteen years later, [Debian asked operators to replace keys](https://www.debian.org/security/2008/dsa-1571)
generated by its affected OpenSSL packages. The patch protected future
keys. Operators still had to find the ones already in service.

**Compression.** [CRIME and BREACH](https://www.rfc-editor.org/rfc/rfc7457.html#section-2.6)
both exposed secrets through message lengths. Disabling TLS
compression addressed CRIME. BREACH affected web applications that
compressed HTTP responses containing both secrets and user input.
[RFC 9325 §3.3](https://www.rfc-editor.org/rfc/rfc9325.html#section-3.3)
separates the two controls. An operator who disabled compression at the
TLS listener still had to check how the application handled HTTP responses.

### 2.4 Shared keys and client behavior

[TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html#section-1.3)
removed record compression, CBC cipher suites and static RSA key
transport. Operators still had to retire [SSL 3.0](https://www.rfc-editor.org/rfc/rfc7568.html#section-3)
and [TLS 1.0 and 1.1](https://www.rfc-editor.org/rfc/rfc8996.html)
across their fleets. Two disclosures illustrate why a single HTTPS
check misses dependencies outside the listener.

**Shared keys.** [DROWN](https://openssl-library.org/news/secadv/20160301.txt)
showed why a review limited to the public website missed an important
dependency. A mail server that still supported SSLv2 put the website
at risk when the two services shared an RSA key.

**Client behavior.** In [curl’s January 2026 advisory](https://curl.se/docs/CVE-2025-13034.html),
the same public key pin worked over HTTP/1 and HTTP/2. On the affected
QUIC build, turning off ordinary certificate verification also disabled
the pin check. An HTTP/2 test alone missed the failure on QUIC.

A review of TLS 1.3 adoption has a similar blind spot. A dashboard
that counts protocol versions groups X25519-only connections with
hybrid ones. Include the oldest client still in service in the
assessment and record the group the server selects for it. Then check
whose certificate the client actually received. Two clients requesting
the same name can have different views of the server’s identity.

### 2.5 Certificate trust and HTTPS interception

In 2019, internet providers in Kazakhstan [told customers to install a
government root certificate](https://blog.mozilla.org/security/2019/08/21/protecting-our-users-in-kazakhstan/).
Once a device trusted that root, an intermediary had the authority to
present substitute certificates to the browser. Researchers measured
[interception targeting 37 of 10,000 domain names](https://censoredplanet.org/assets/Kazakhstan.pdf#page=5).
The [measurements varied by network location](../concepts/why-hybrid-pq.md#2-where-confidentiality-fails).
A review from outside the affected network told only part of the story.

**The intermediary terminated one encrypted connection and opened another.**
For browsers that trusted its certificate, that position gave it access
to read or alter the HTTP request between connections.

### 2.6 Signed software and build integrity

Certificate trust also determines which software an operating system
accepts before the first network connection opens.
[Stuxnet’s malicious drivers](https://securelist.com/stuxnet-signed-certificates-frequently-asked-questions/29725/)
carried signatures under code-signing certificates issued to Realtek
and JMicron. A decade later, [Microsoft found malicious code in a signed
SolarWinds Orion update](https://www.microsoft.com/en-us/security/blog/2020/12/18/analyzing-solorigate-the-compromised-dll-file-that-started-a-sophisticated-cyberattack-and-how-microsoft-defender-helps-protect/).
The malicious component was already present when SolarWinds
signed the build.

Those incidents call for two separate checks on a software release.

- **Signing authority.** Account for everyone and every service that
  had access to the signing key. Verify that the publisher authorized
  the release.
- **Build integrity.** Trace the signed artifact to the reviewed source,
  dependencies and build environment. Verify the exact artifact deployed
  on the client.

Once a compromised application changes data before transmission,
TLS protects the altered bytes. A valid record authentication tag
tells the receiver that those bytes arrived intact from its TLS peer.
The release signature and the handshake therefore answer different
questions about the same request. Both decisions depend on which
algorithms the organization continues to trust.

<details>
<summary>Trace the issuer, local root and token-signing incidents</summary>

- **Issuer identity.** [VeriSign issued two code-signing certificates](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2001/ms01-017)
  to an impostor claiming to represent Microsoft. After the
  [DigiNotar compromise](https://blog.mozilla.org/security/2011/09/02/diginotar-removal-follow-up/),
  Mozilla removed trust in the certificate authority.
- **Client trust.** [Superfish used Komodia software](https://www.kb.cert.org/vuls/id/529496/)
  that installed a local root, intercepted HTTPS and mishandled server
  certificate validation. Check both the chain the application accepted
  and the trust store it actually used.
- **Access tokens.** The [Cyber Safety Review Board, executive summary](https://www.cisa.gov/sites/default/files/2024-03/CSRB%20Review%20of%20the%20Summer%202023%20MEO%20Intrusion%20Final_508c.pdf#page=4)
  traced Storm-0558’s access to mailboxes at 22 organizations to forged
  tokens signed with a Microsoft key. Review which services accept
  tokens from each issuer and how quickly they reject a retired key.

</details>

### 2.7 AI research and migration decisions

In 2026, [Anthropic reported a weakness in HAWK](https://www.anthropic.com/research/discovering-cryptographic-weaknesses),
a candidate digital signature scheme. The submission team
[withdrew it from NIST’s selection process](https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures).
Later that year, two announcements carried different implications for
teams already deploying post-quantum TLS.

1. **Lattice research.** The [UK National Cyber Security Centre reviewed
   Anthropic’s four papers](https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research).
   It assessed the advance as theoretical and retained its guidance to
   migrate to ML-KEM for key establishment and ML-DSA for signatures.
2. **Classical cryptography.** [Anthropic and OpenAI](https://www.anthropic.com/news/joint-statement-cryptography)
   reported separate findings. [NIST reaffirmed confidence in its
   post-quantum standards and urged faster migration](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security),
   starting with critical and high-risk systems.

The December 5 statement distinguished the AI-assisted findings
from the lattice research. The labs reported no immediate public
threat and said NIST’s post-quantum standards remained unaffected.
They nevertheless [brought their own migrations forward](#why-the-migration-moved-from-years-to-months).

NIST also called for a fresh assessment of how long existing algorithms
will remain adequate. For each high-risk service that still allows
classical fallback, set a date to reconsider that exception.
Record who owns the exception, which dependency prevents retirement
and what change in guidance would trigger an earlier review.

[NIST’s guidance on cryptographic agility](https://csrc.nist.gov/pubs/cswp/39/considerations-for-achieving-cryptographic-agility/final)
describes the ability to replace algorithms while keeping systems
secure and operational. For a service behind a gateway, that means
knowing where the gateway can change policy independently of the
application. Follow one request through it.

### 2.8 Where TLS terminates

A reverse proxy or API gateway terminates the client’s TLS connection,
reads the request and opens or reuses another connection to the origin.
The browser validates the gateway’s certificate. The gateway acts as a
TLS client on the next leg and negotiates its own security parameters.

[![A managed client negotiates hybrid TLS to a gateway. The gateway handles plaintext and opens an independent X25519-only session to the origin. The client, gateway and transport links each require different controls.](../diagrams/masterclasses/tls-trust-boundaries.svg)](../diagrams/masterclasses/tls-trust-boundaries.svg)

**The origin connection is a separate exposure.** In this example both
legs use full handshakes without a pre-shared key. When a quantum
adversary defeats X25519, a complete recording of leg B will expose
the request. The hybrid exchange on leg A protects only the records
sent on A. A gateway that simply forwards TLS bytes preserves the
original handshake.

[Cloudflare documents origin key exchange separately](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/).
A measurement from the Internet ends at the public TLS terminator. To
assess the next connection, obtain the group negotiated by the gateway’s
outbound client or by the origin. For intermediaries that have no business
need to read the payload, consider TLS passthrough or application-layer
encryption with keys held by the intended recipient.

## 3. How TLS protects confidentiality and integrity

TLS is designed to [authenticate peers and protect the confidentiality
and integrity of the data they exchange](https://www.rfc-editor.org/rfc/rfc9846.html#section-1).
Those guarantees apply between the two endpoints of a connection.
In the route above, the gateway is the server on the first connection
and the client on the second. It must authenticate the origin just as
the browser authenticated the gateway.

On each connection, a full, certificate-based TLS 1.3 handshake and the
record protocol work together to do four things.

1. **Establish keys.** The peers agree on a key exchange group and
   independently derive matching traffic keys for each direction.
2. **Authenticate the peer.** The client verifies the server’s identity
   and its proof of possession of the signing key. The server can also
   require a client certificate.
3. **Preserve confidentiality.** Each sender encrypts application data
   so that only the endpoints can read it. An observer still sees
   record lengths and timing.
4. **Protect integrity.** The peers check the handshake transcript
   and verify an authentication tag on every protected record to
   detect tampering.

How long the records stay confidential depends in part on how the
peers established their keys. To isolate that choice, we connected
two clients to the same listener on port 4443. Both verified the
same ML-DSA-87 identity, negotiated the same cipher suite and completed
a full handshake without a pre-shared key. **We changed the key
exchange group the client offered.**

The [packet capture](../samples/tls/tls-policy.pcap) records both
handshakes. The diagrams follow each connection into the same threat
model, in which an observer retains a copy of the encrypted traffic.

### A. Hybrid key exchange protects the recording

Follow the first connection from the client’s offer in frame 5 to
the server’s selection in frame 7. Teal arrows trace messages
from the client. Blue arrows trace replies from the server. In A2
each endpoint works locally, keeping its private keys to itself.

[![The server selects X25519MLKEM768 in frame 7. The two peers establish independent ML-KEM and X25519 secrets, verify the handshake and protect each direction with its own AES key.](../diagrams/masterclasses/tls-handshake.svg)](../diagrams/masterclasses/tls-handshake.svg)

[A1 · Group selection](#a1-the-server-selects-a-group) ·
[A2 · Shared secret](#a2-each-endpoint-establishes-the-same-secret) ·
[A3 · Authentication](#a3-the-client-authenticates-the-server) ·
[A4 · Records](#a4-each-sender-protects-its-records) ·
[A5 · Recorded session](#a5-an-adversary-retains-a-copy)

#### A1. The server selects a group

In frame 5 the client advertises groups in `supported_groups` and
sends public material in `key_share`. In frame 7 the server selects
X25519MLKEM768. If a client lists an acceptable group without
supplying its share, the server can request that share with
`HelloRetryRequest`.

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
The diagrams show application traffic after both peers finish. In a
full handshake, the [server may send application data after its own
`Finished`](https://www.rfc-editor.org/rfc/rfc9846.html#section-2)
before it receives the client’s `Finished`.

#### A5. An adversary retains a copy

When a quantum adversary defeats X25519, the independent ML-KEM secret
still protects this recording under the [hybrid security assumptions](https://www.rfc-editor.org/rfc/rfc9958.html#section-13.1).

<details>
<summary>Match the six components in connection A to their evidence</summary>

ServerHello identifies the selected group and cipher suite. Verifying
the server’s identity also requires evidence from the client, which
can read the encrypted handshake.

| Component in connection A | Role | Where to verify it |
| --- | --- | --- |
| X25519 | Classical contribution to the hybrid exchange | Selected group in ServerHello |
| ML-KEM-768 | Post-quantum contribution to the same exchange | The same group, X25519MLKEM768 |
| HKDF-SHA384 | Derives traffic secrets at each endpoint | [TLS key schedule](https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1) and the selected suite’s hash |
| X.509 | Binds the service identity to its public key | Client validation of the chain and service name |
| ML-DSA-87 | Authenticates the handshake transcript | Client verification of CertificateVerify |
| AES-256-GCM | Encrypts and authenticates records | Selected cipher suite and successful record verification |

</details>

The first client offered the hybrid group. What happens when a second
client reaches the same listener and offers only X25519?

## 4. When TLS 1.3 and AES-256 are insufficient for long-term confidentiality

**The most consequential result in our lab was the second successful
handshake.** In frame 31, the server accepts X25519 alone on the first
attempt. The client verifies the server’s ML-DSA-87 signature and
establishes a TLS 1.3 session protected by AES-256-GCM. Every
verification step succeeds.

A review limited to the certificate, protocol and cipher suite would
give both sessions the same assessment. The selected group changes
the conclusion. Only the first connection has the independent ML-KEM
contribution that protects the recording under the hybrid security
assumptions.

**When a quantum adversary has the capability to defeat X25519, the
X25519-only recording loses confidentiality even if AES-256 remains
secure.** This assessment assumes a complete recording of the full
handshake and encrypted records, with no pre-shared key or separate
application-layer encryption.

[![The client offers only X25519. The service accepts. In the threat model a passive fiber tap copies the hello messages and encrypted records. The two endpoints establish one X25519 secret and authenticate the same transcript.](../diagrams/masterclasses/tls-handshake-exposure.svg)](../diagrams/masterclasses/tls-handshake-exposure.svg)

[B1 · Offer](#b1-the-original-offer-excludes-hybrid-groups) ·
[B2 · Shared secret](#b2-one-secret-carries-the-risk) ·
[B3 · Authentication](#b3-the-handshake-passes-verification) ·
[B4 · Collection](#b4-the-observer-collects-encrypted-traffic) ·
[B5 · Forward secrecy](#b5-forward-secrecy-has-a-specific-guarantee) ·
[B6 · Enforcement](#b6-enforce-the-policy-on-the-server)

### B1. The original offer excludes hybrid groups

The client’s original offer in frame 29 already excludes hybrid groups.
Here, *fallback* means the listener accepts a classical alternative
within TLS 1.3.

- **What we measured.** We restricted the [lab client](../concepts/why-hybrid-pq.md#5-measuring-hybrid-enforcement-with-qureddy)
  deliberately. The trace establishes that the listener accepted it.
- **What the threat model assumes.** An adversary influences the
  client’s group policy before it connects and independently obtains
  a copy of the traffic. The application and its private keys remain
  outside the adversary’s control.
- **What distinguishes interference from compatibility.** Compare
  the client’s effective policy, approved build and change history.
  An older client and an unauthorized policy change can produce the
  same offer.

### B2. One secret carries the risk

Each peer uses its own ephemeral X25519 private key and the other
peer’s public share. The resulting 32-byte secret supplies the entire
key exchange input. AES-256-GCM uses keys derived by TLS. Selecting
AES-256 adds no independent key exchange.

[![X25519 alone supplies one secret. The hybrid exchange adds an independent ML-KEM secret. The AES cipher suite is identical.](../diagrams/explanation/tls-record-protection.svg)](../diagrams/explanation/tls-record-protection.svg)

### B3. The handshake passes verification

The policy took effect before `ClientHello`. Both peers saw the same
offer and selection. An unauthorized edit to the offer in transit would
leave honest peers with different transcripts and cause
[handshake verification to fail](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.3).
A valid transcript can reflect an unauthorized client configuration.

### B4. The observer collects encrypted traffic

In the scenario shown, a passive tap copies the handshake and encrypted
records as the endpoints communicate. The collector sees ciphertext.
In the Kazakhstan case, the trusted intermediary terminated TLS and
had access to plaintext during the session.

### B5. Forward secrecy has a specific guarantee

What forward secrecy protects depends on which capability the
adversary acquires after the session ends. Consider the same two
recordings years later.

1. **The server’s signing key is stolen.** Once both peers erase session
   secrets and ephemeral private keys, that key alone leaves both
   recordings confidential. This is the [forward secrecy guarantee](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-F.1).
2. **The adversary gains the capability to defeat X25519.** The
   classical connection depended entirely on X25519 for key exchange.
   The hybrid connection retains an independent ML-KEM contribution
   under the assumptions in Section 3.

[Older sessions using RSA key transport](../concepts/why-hybrid-pq.md#3-when-a-quantum-adversary-can-defeat-rsa-and-x25519)
face their own exposure when the relevant RSA key is compromised.
An RSA signature on a certificate serves a different purpose.

### B6. Enforce the policy on the server

**Reject classical-only connections.** Require an approved
post-quantum exchange wherever the service carries long-lived secrets.
In the [four-connection experiment](../concepts/why-hybrid-pq.md#5-measuring-hybrid-enforcement-with-qureddy),
port 4444 accepts the hybrid client and refuses the X25519-only client.
Clients limited to X25519 lose connectivity on that listener.
Identify them in connection logs before enforcement and assign an
owner to each client upgrade.

### Wire evidence

In [frames 7 and 31 of the lab capture](../concepts/why-hybrid-pq.md#read-the-serverhello-bytes),
the server selected the same protocol and cipher suite. At byte offset
115 in these two frames, the `key_share.group` field changes from
`11 ec` to `00 1d`. That is where the two connections part ways.

| ServerHello field | Frame 7 · Hybrid | Frame 31 · Classical |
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
defines the public shares. [Section 4.3](https://www.rfc-editor.org/rfc/rfc10024.html#section-4.3)
specifies the order of the secrets. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
defines ML-KEM.

### Resumption and early data

The two clients above opened new sessions. A returning client has
another option. A [resumed connection](https://www.rfc-editor.org/rfc/rfc9846.html#section-2.2)
can use a pre-shared key alone or combine it with a fresh exchange.
[TLS 1.3 early data](https://www.rfc-editor.org/rfc/rfc9846.html#section-2.3)
uses keys established before the fresh server share arrives. A hybrid
group later in that handshake cannot establish hybrid protection for
the early bytes. Require completion of the authenticated handshake for
sensitive writes and enforce application-level replay protection.
See [RFC 9846 §8](https://www.rfc-editor.org/rfc/rfc9846.html#section-8).

## 5. Measuring cryptographic exposure in real deployments

The lab gave us control over both ends of the connection. A public
listener gives us a narrower view. We can establish what it accepted
from a particular client and compare that with what it accepted from
another. Three saved assessments show how far that evidence reaches.

| Assessment | Question | Decisive evidence |
| --- | --- | --- |
| [Cloudflare Research](../samples/tls/pq.cloudflareresearch.com.pdf) | Does a hybrid handshake establish a requirement? | A second client completed TLS 1.3 using X25519 alone. Both used AES-256-GCM. |
| [BadSSL](../samples/tls/badssl.com.pdf) | What did certificate validation establish? | Chain and hostname verification succeeded. Separate probes confirmed 3DES and static RSA. |
| [PQC lab](../samples/tls/pqc-lab.pdf) | What does a server enforcing a post-quantum exchange return? | ML-KEM-1024 succeeded with ML-DSA-87 authentication. The listener rejected the X25519-only client. |

### Cloudflare Research and classical fallback

The first connection in the [saved assessment of
pq.cloudflareresearch.com](../samples/tls/pq.cloudflareresearch.com.pdf)
negotiated X25519MLKEM768. On a separate connection, QuReddy offered
X25519 alone. **The server accepted it.** Both connections used
TLS 1.3, AES-256-GCM and ECDSA P-256 authentication.

| PDF reference | Selected group | Security implication |
| --- | --- | --- |
| `evidence/0000` | **X25519MLKEM768** | This connection included the ML-KEM-768 contribution. |
| `evidence/0006` | **X25519** | The listener also completed a classical handshake. Clients on that path have exposure to future quantum decryption. |

[![Separate connections to the same listener establish hybrid support and classical acceptance.](../diagrams/reporting/tls-control-probes.svg)](../diagrams/reporting/tls-control-probes.svg)

QuReddy classified [harvest now, decrypt later exposure](../concepts/hndl.md#3-interpret-a-tls-fallback)
as `protected_defeasible`.
The report establishes what this listener accepted at scan time.
Connection logs establish how often clients chose each group. The
origin connection needs its own evidence.

<details>
<summary>Verify both negotiations in the saved Cloudflare JSON</summary>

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

</details>

### How the server proved its identity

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

### Where the 3DES warning came from

**The legacy result came from a third connection.** In the same report,
`evidence/0046` records `DES-CBC3-SHA` on TLS 1.0. The legacy probe
established that the listener still accepted 3DES. The two TLS 1.3
connections above used AES throughout.

### Why three reports show the same cipher

**All three reports show AES-256-GCM.** The PQC lab negotiated
**ML-KEM-1024** and rejected standalone X25519. Cloudflare Research
negotiated a hybrid exchange and also accepted X25519 alone. BadSSL’s
score rests on an accepted TLS 1.2 cipher offer. The cipher name alone
cannot distinguish those three outcomes.

| Report and QuScore | What QuReddy scored | Saved inventory |
| --- | --- | --- |
| [PQC lab · **820 A+**](../samples/tls/pqc-lab.pdf) | An alternate probe completed a session (`tls_probe`). | [Lab CBOM](../samples/tls/pqc-lab.cdx.json) |
| [Cloudflare Research · **600 C**](../samples/tls/pq.cloudflareresearch.com.pdf) | The primary session completed (`session`). Other connections confirmed additional exposures. | [Cloudflare CBOM](../samples/tls/pq.cloudflareresearch.com.cdx.json) |
| [BadSSL · **398 F**](../samples/tls/badssl.com.pdf) | A TLS 1.2 cipher offer was accepted (`tls_offer`). The key exchange earned zero points. | [BadSSL CBOM](../samples/tls/badssl.com.cdx.json) |

<details>
<summary>Cloudflare Research · Read the session score and the separate deductions</summary>

[![Cloudflare PDF showing the primary hybrid session and separate deductions for classical fallback and three legacy exposures.](../images/cloudflare-pq-pdf.png)](../samples/tls/pq.cloudflareresearch.com.pdf)

</details>

<details>
<summary>BadSSL · Read the offer score and the verified certificate chain</summary>

[![BadSSL PDF showing the scored TLS 1.2 offer, verified certificate and three legacy deductions.](../images/badssl-pdf.png)](../samples/tls/badssl.com.pdf)

</details>

The [full-page lab report](#reading-the-ml-kem-1024-lab-report)
separates ML-KEM-1024 key establishment from ML-DSA-87 authentication.
The certificates in both public reports carried classical signatures.
Both assessments also recorded 3DES support on separate connections.

In the BadSSL report, `evidence/0109` confirms the certificate chain
and hostname. The score draws on a separate TLS 1.2 offer at
`evidence/0086`. The 3DES and static RSA deductions point to
`evidence/0068` and `evidence/0098`. Each observation answers a
different question about the same listener.

<details>
<summary>Reconcile the three QuScores from the recorded evidence</summary>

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

- **PQC lab over Cloudflare · 220 points.** Half came from exchange
  and issuer credit, 55 points each. The other half came from the
  30-point X25519 deduction and 80 points in legacy deductions.
- **Cloudflare over BadSSL · 202 points.** Cloudflare gained 125 for
  exchange, 70 for protocol, 22 for cipher evidence and 15 for the
  issuer. Subtracting 30 for X25519 leaves 202. Both services lost
  80 points for legacy exposures. BadSSL’s offer score leaves its
  X25519 policy unresolved.

</details>

<details>
<summary>Verify the Cloudflare score and coverage in the saved JSON</summary>

The Cloudflare JSON records seven completed coverage checks. This
command prints the coverage counts and the factors that contributed to
the session score. The saved file reports **7 complete** checks. Its final
line reads `session  600  C`.

```sh
jq -r '(.coverage | group_by(.state)[] | [.[0].state, length] | @tsv),
  (.summary.quscore.factors[] | [.factor, .points] | @tsv),
  (.summary.quscore | [.scope, .score, .rating] | @tsv)
' docs/samples/tls/pq.cloudflareresearch.com.json
```

</details>

<details>
<summary>Read the BadSSL cipher evidence and distinguish two uses of RSA</summary>

The [BadSSL PDF](../samples/tls/badssl.com.pdf) links the TLS 1.2
offer to `evidence/0086`. QuReddy counts each exposure category once.
[Two separate findings refer to the same 3DES algorithm](../reports/trace-a-finding.md#match-two-findings-to-one-algorithm).

For TLS 1.2, distinguish `TLS_RSA_WITH_AES_128_GCM_SHA256`, which uses
RSA key transport, from `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, which
uses ephemeral elliptic-curve key exchange and RSA authentication.
[RFC 10015 §4](https://www.rfc-editor.org/rfc/rfc10015.html#section-4)
prohibits offering or selecting static RSA suites in TLS 1.2.
An RSA certificate alone cannot tell you which suite succeeded.

</details>

## 6. From post-quantum support to enforcement

Comparing three services changes several variables at once. To
isolate enforcement, we returned to one lab listener and changed
its group policy. An operator testing only the hybrid client would
have missed the result.

The hybrid client negotiated X25519MLKEM768 under both policies.
**QuScore rose from 689 to 765 because the server began
refusing the X25519-only client.** The address, port, certificate,
trust configuration and cipher stayed fixed. All seven coverage
checks completed in each run.

| Listener policy | Selected group | X25519-only control | QuScore and PDF | Inventory |
| --- | --- | --- | ---: | --- |
| Hybrid preferred, X25519 allowed | `X25519MLKEM768` | Negotiated | [**689 B**](../samples/tls/hybrid-optional.pdf) | [CBOM](../samples/tls/hybrid-optional.cdx.json) |
| Hybrid required | `X25519MLKEM768` | Rejected | [**765 A**](../samples/tls/hybrid-required.pdf) | [CBOM](../samples/tls/hybrid-required.cdx.json) |
| Pure ML-KEM required | `ML-KEM-1024` | Rejected | [**820 A+**](../samples/tls/pqc-lab.pdf) | [CBOM](../samples/tls/pqc-lab.cdx.json) |

- **689 → 765.** Accepting X25519 alone cost 30 points and triggered
  the [B ceiling](../reports/quscore-methods.md#why-735-points-can-produce-689-b),
  bringing 735 down to 689. Requiring the hybrid group removed both
  adjustments.
- **765 → 820.** The third run changed the exchange itself. QuReddy
  awarded ML-KEM-1024 180 points in place of 125 for the hybrid group.
  That 55-point difference reflects the scoring policy.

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

### Where a TLS policy takes effect

In the lab we controlled the entire group list. In production, the
same request may cross an edge service, an inspection proxy and a load
balancer. Each has its own rules for older clients. The comparison
below separates the controls vendors document from the evidence an
operator needs on a deployed route.

| Product and connection | Policy behavior | Evidence to collect |
| --- | --- | --- |
| [Azure Front Door](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy) · client to edge | Standard allows classical P-256. A custom domain can require TLS 1.3 and list only hybrid groups. | Effective minimum version, group list and results for each excluded group |
| [Cloudflare](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/) · edge to origin | Automatic selects a preference. The post-quantum hybrid setting requires a hybrid exchange on direct origin connections. | Client and origin groups for the same request |
| [Fortinet FortiWeb](https://docs.fortinet.com/document/fortiweb/latest/administration-guide/426552/post-quantum-cryptography-pqc-support) · both proxy legs | Server policy and server pool control opposite sides of the proxy. | Both group lists and the handshakes each side accepts |
| [Barracuda CloudGen Firewall](https://documentation.campus.barracuda.com/wiki/spaces/NGFEOL/pages/1066860654) · TLS inspection | The documented release prefers hybrid, retains classical fallback and has a FIPS mode exception. | Appliance mode and actual selected groups |
| [AWS Application Load Balancer](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) · client to listener | The documented PQ policies also accommodate classical clients. | Listener policy and matching connection log entry |

### A rejected X25519 connection still leaves a question

Take [Microsoft’s Azure Front Door key exchange policies](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy).
For a custom domain with a TLS 1.3 minimum, compare **Standard** with a
**Custom** policy that lists only `X25519MLKEM768`. Each row below
represents a client offering a single group.

[![Azure Front Door policy comparison. Both group lists allow X25519MLKEM768 and exclude standalone X25519. A client offering only P-256 distinguishes Standard from a hybrid-only custom policy.](../diagrams/masterclasses/tls-group-policy.svg)](../diagrams/masterclasses/tls-group-policy.svg)

1. **The hybrid client** has a match in both lists.
2. **The X25519-only client** has no match in either list. QuReddy’s
   [classical control](../../src/qureddy/scanners/tls/openssl_probe/_constants.py)
   uses this group.
3. **The P-256-only client** has a match under Standard. That policy
   also lists classical P-384 and P-521. The hybrid-only list excludes
   all three.

**Rejecting X25519 alone leaves P-256 untested.** At a managed edge,
inspect the effective list
alongside the scan. Azure sets the minimum TLS version separately.
Both settings govern the client connection to Front Door. The origin
connection has its own handshake.

### Key exchange from the client to the origin

During [Cloudflare’s rollout of Automatic Key Exchange](https://blog.cloudflare.com/automatic-key-exchange-for-origins/),
the number of daily post-quantum connections to the origins it studied
rose from roughly **25 billion to 45 billion**. Those figures describe
the origin side of the deployment. To establish how a particular
request traveled, correlate the groups on both sides of the edge.

1. **Client to Cloudflare.** Read `ClientTLSKeyExchangeGroup`. A
   [WAF rule that checks the group](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.tls_client_key_exchange_group/)
   acts on the HTTP request after TLS completes. Blocking the request
   prevents forwarding to the origin. Any bytes already sent by the
   client crossed the first link under the original exchange.
2. **Cloudflare to origin.** Read `OriginTLSKeyExchangeGroup` for a
   request that reached the origin. [Automatic key exchange](https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/)
   selects a preferred share. The **Post-quantum hybrid** requirement
   (`pqh`) restricts direct origin connections to TLS 1.3 with a
   supported hybrid group.
3. **Before enforcement.** Verify every destination, including outbound
   HTTPS requests from Workers. A classical-only origin risks a
   **525 handshake failure**. Restrict the origin listener as well
   so that other clients reaching it directly meet the same policy.

### What changes at an inspection proxy

A TLS inspection proxy introduces another point where an organization
controls both the clients it accepts and the connections it makes.
The policy names vary by product. In each case, compare the effective
configuration with the negotiated group on both sides of the proxy.

- **[Fortinet FortiWeb](https://docs.fortinet.com/document/fortiweb/latest/administration-guide/426552/post-quantum-cryptography-pqc-support).**
  The server policy controls the client handshake. The server pool
  controls the connection to the application. Compare `tls-pqc-support`
  and `tls-pqc-groups` on both, then verify what each peer accepted.
- **[Barracuda CloudGen Firewall](https://documentation.campus.barracuda.com/wiki/spaces/NGFEOL/pages/1066860654).**
  The documented TLS Inspection configuration prefers
  `X25519MLKEM768` and retains classical fallback. Barracuda also
  documents a FIPS mode exception in the cited release. The provider
  uses classical X25519 in that mode. Record the appliance mode
  alongside the connection evidence.

## 7. Establishing assurance across the infrastructure

The two lab clients showed what one listener allowed. A production
request may use several listeners owned by different teams. Start
with high-risk services carrying long-lived secrets. For each route,
connect the
[CycloneDX cryptographic inventory](../reports/cbom.md#3-export-a-network-scan)
to the service owner, the configuration in force and the groups that
production clients actually negotiated.

[![Seven steps for each route. Discover endpoints, classify the information, measure exchanges, prioritize sensitive routes, migrate clients and servers, enforce group policy and verify coverage after each change.](../diagrams/masterclasses/tls-migration-lifecycle.svg)](../diagrams/masterclasses/tls-migration-lifecycle.svg)

A connection log identifies clients using classical exchange today.
Some of those clients also support hybrid groups. Use the effective
client policy and a controlled compatibility test to establish which
ones actually need an upgrade. For each service, answer five questions.

1. **Which information requires long-term confidentiality?** Record
   how long it must stay private after transmission.
2. **Where does TLS terminate?** Identify each client, inspection
   proxy, gateway and origin with access to plaintext.
3. **Which alternatives remain available?** Compare the effective
   group list with the handshakes each listener accepts and rejects.
4. **Which groups do production clients negotiate?** Measure usage by
   client population, region and destination.
5. **What prevents enforcement?** Identify the dependent clients,
   upgrade owners and retirement dates for classical-only routes.

Follow a request that reached the origin. Trace its request ID back
to the connection at each hop. A pooled connection may carry many
requests, so preserve the link between request and connection IDs
without logging payloads or session secrets.

- **[AWS Application Load Balancer](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-connection-logs.html).**
  Join the access log to the connection log using `conn_trace_id`.
  Read `tls_keyexchange` on the matching client connection. AWS
  [PQ listener policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html)
  support classical clients too.
- **[NGINX](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#variables).**
  Where supported, `$ssl_curve` identifies the negotiated group and
  `$ssl_curves` lists client capabilities. Validate the field against a
  known hybrid connection before relying on it.

<details>
<summary>Repeat an authorized listener assessment with QuReddy</summary>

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

</details>

| Control | Evidence for approval |
| --- | --- |
| Client integrity | Approved client build, trust anchors, effective TLS policy and expected certificate issuer |
| Peer authentication | Successful chain and hostname verification using the production client’s trust store |
| Exchange enforcement | Successful approved handshake and explicit rejection of each prohibited alternative on the same listener |
| Gateway and origin | Correlated inbound and outbound connection records with a negotiated group for each TLS leg |
| Reconnection | Full and resumed handshakes assessed separately, with early data excluded from sensitive operations |
| Older clients and routes | Results across regional edges, legacy listeners and supported STARTTLS modes, including connection failures |

For each reporting period, count sensitive requests in three groups.
A prohibited classical exchange on any hop takes precedence over a
gap in the evidence on another hop.

1. **Verified.** Every TLS connection used a verified peer and an
   approved exchange.
2. **Exposed.** At least one connection used a prohibited classical
   exchange. Identify its owner and the clients still relying on it.
3. **Unresolved.** No prohibited connection was observed, but at
   least one hop lacks enough evidence to approve it.

Preserve [before and after reports](../reports/compare-scans.md),
the effective policy and a sanitized trace for each route.

The hybrid client in the lab received the same answer before and after
enforcement. An operator watching only that client would have missed
the change. **The second client went from a successful TLS 1.3 session
to an explicit refusal.** That refusal closed the X25519-only path.
In production, the corresponding evidence is an approved exchange for
every sensitive request on every leg, including the connection to the
origin.

Measure the cost of delay in sensitive requests that still cross a
classical connection. For each affected route, name the dependent
clients, the team responsible for their upgrade and the date the
listener will begin refusing classical-only connections. Recheck the
route when that date arrives.

**The deadline for protecting a record is the moment it crosses the
network.** A later migration leaves an adversary’s existing archive
unchanged.
