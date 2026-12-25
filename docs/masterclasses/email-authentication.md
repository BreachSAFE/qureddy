---

<div align="center">

```
╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                               ║
║   ███████╗███╗   ███╗ █████╗ ██╗██╗                                          ║
║   ██╔════╝████╗ ████║██╔══██╗██║██║                                          ║
║   █████╗  ██╔████╔██║███████║██║██║                                          ║
║   ██╔══╝  ██║╚██╔╝██║██╔══██║██║██║                                          ║
║   ███████╗██║ ╚═╝ ██║██║  ██║██║███████╗                                     ║
║   ╚══════╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝╚══════╝                                     ║
║                                                                               ║
║    █████╗ ██╗   ██╗████████╗██╗  ██╗███████╗███╗   ██╗████████╗██╗ ██████╗   ║
║   ██╔══██╗██║   ██║╚══██╔══╝██║  ██║██╔════╝████╗  ██║╚══██╔══╝██║██╔════╝   ║
║   ███████║██║   ██║   ██║   ███████║█████╗  ██╔██╗ ██║   ██║   ██║██║        ║
║   ██╔══██║██║   ██║   ██║   ██╔══██║██╔══╝  ██║╚██╗██║   ██║   ██║██║        ║
║   ██║  ██║╚██████╔╝   ██║   ██║  ██║███████╗██║ ╚████║   ██║   ██║╚██████╗   ║
║   ╚═╝  ╚═╝ ╚═════╝    ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝ ╚═════╝   ║
║                                                                               ║
║   ███████╗███████╗ ██████╗██╗   ██╗██████╗ ██╗████████╗██╗   ██╗             ║
║   ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██║╚══██╔══╝╚██╗ ██╔╝             ║
║   ███████╗█████╗  ██║     ██║   ██║██████╔╝██║   ██║    ╚████╔╝              ║
║   ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██║   ██║     ╚██╔╝               ║
║   ███████║███████╗╚██████╗╚██████╔╝██║  ██║██║   ██║      ██║                ║
║   ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝      ╚═╝                ║
║                                                                               ║
║                        M A S T E R C L A S S                                 ║
║                                                                               ║
╚═══════════════════════════════════════════════════════════════════════════════╝
```

</div>

<div align="center">

**📧 SPF • DKIM • DMARC • ARC • MTA-STS • DANE • TLS-RPT • S/MIME • PGP 📧**

| Protocol | RFC | Purpose | Defense |
|:--------:|:---:|:-------:|:-------:|
| 🔵 SPF | 7208 | IP Authorization | Spoofing |
| 🔐 DKIM | 6376 | Cryptographic Signing | Tampering |
| 🛡️ DMARC | 7489 | Policy Alignment | Impersonation |
| ⛓️ ARC | 8617 | Forwarding Chain | Mailing Lists |
| 🔒 MTA-STS | 8461 | TLS Enforcement | Downgrade |
| 📜 DANE | 6698 | DNSSEC + TLSA | MITM |
| 📊 TLS-RPT | 8460 | Failure Reports | Visibility |
| ✉️ S/MIME | 8551 | End-to-End | Content |
| 🔑 PGP | 9580 | Web of Trust | Privacy |

---

**🎯 Goal:** Understand email authentication from RFC specification to packet capture

**📖 Scope:** 83 sections covering protocol internals, attacks, defenses, and post-quantum migration

**⏱️ Reading Time:** ~4 hours for complete coverage

</div>

---

# Email Authentication Security Masterclass

**What can email headers reveal about domain trust and cryptographic posture?**

An email crossing the internet carries a forensic trail: envelope addresses, cryptographic signatures, authentication results, and routing traces. Each header exposes the choices made by senders, intermediaries, and receivers. A single email can reveal whether a domain protects against spoofing, whether transport was encrypted, whether signatures are quantum-vulnerable, and whether the sender's infrastructure is properly configured. This masterclass teaches you to read that trail, understand the protocols that create it, and verify your infrastructure with QuReddy.

> 💡 **Key Insight:** Email authentication is a layered defense. No single protocol provides complete protection. SPF authorizes senders, DKIM proves integrity, DMARC enforces policy, and ARC preserves authentication through forwarding. Understanding how they interact is essential for diagnosing failures and hardening your infrastructure.

---

## The Email Trust Problem

Consider this scenario: You receive an email from your CEO asking you to wire $50,000 to a vendor. The From header says `ceo@yourcompany.com`. The email looks legitimate. But is it?

Without email authentication, anyone can send an email claiming to be from any address. The SMTP protocol, designed in 1982, has no built-in sender verification. This design flaw has enabled:

- **Business Email Compromise (BEC)**: $2.7 billion in losses in 2022 (FBI IC3)
- **Phishing campaigns**: 3.4 billion spam emails sent daily
- **Brand impersonation**: Attackers forge trusted domains
- **Supply chain attacks**: Compromised vendor emails

The email authentication stack (SPF, DKIM, DMARC, ARC, MTA-STS, DANE) was built layer by layer over two decades to close these gaps. Each protocol addresses a specific attack vector. Understanding how they work together is essential for any security professional.

---

## The Journey of an Email

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           EMAIL AUTHENTICATION FLOW                          │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│   SENDER DOMAIN                              RECEIVER DOMAIN                 │
│   ─────────────                              ───────────────                 │
│                                                                              │
│   ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐             │
│   │  User    │───▶│  MUA     │───▶│  MSA     │───▶│  MTA     │             │
│   │  Alice   │    │ (Client) │    │ (Submit) │    │ (Relay)  │             │
│   └──────────┘    └──────────┘    └──────────┘    └────┬─────┘             │
│                                                        │                    │
│   DNS Records:                                         │ SMTP + TLS         │
│   ┌─────────────────────────────┐                      │                    │
│   │ SPF:  v=spf1 ... -all       │                      │                    │
│   │ DKIM: p=MIIBIjANBgk...      │                      ▼                    │
│   │ DMARC: v=DMARC1; p=reject   │             ┌──────────────┐              │
│   │ MTA-STS: id=20241226000000  │             │   INTERNET   │              │
│   │ TLS-RPT: v=TLSRPTv1; rua=   │             │              │              │
│   └─────────────────────────────┘             └──────┬───────┘              │
│                                                      │                      │
│                                                      ▼                      │
│                                              ┌──────────────┐               │
│                                              │  Receiver    │               │
│                                              │  MX Server   │               │
│                                              └──────┬───────┘               │
│                                                     │                       │
│                        ┌────────────────────────────┼────────────────────┐  │
│                        │         AUTHENTICATION     │                    │  │
│                        │                            ▼                    │  │
│                        │  ┌─────────┐  ┌─────────┐  ┌─────────┐         │  │
│                        │  │  CHECK  │  │  CHECK  │  │  CHECK  │         │  │
│                        │  │   SPF   │  │  DKIM   │  │  DMARC  │         │  │
│                        │  └────┬────┘  └────┬────┘  └────┬────┘         │  │
│                        │       │            │            │               │  │
│                        │       └────────────┴────────────┘               │  │
│                        │                    │                            │  │
│                        │                    ▼                            │  │
│                        │  ┌─────────────────────────────────────────┐   │  │
│                        │  │  Authentication-Results: receiver.com;  │   │  │
│                        │  │    spf=pass smtp.mailfrom=sender.com;   │   │  │
│                        │  │    dkim=pass header.d=sender.com;       │   │  │
│                        │  │    dmarc=pass header.from=sender.com    │   │  │
│                        │  └─────────────────────────────────────────┘   │  │
│                        └────────────────────────────────────────────────┘  │
│                                                                              │
│                                              ┌──────────┐    ┌──────────┐   │
│                                              │  MDA     │───▶│  User    │   │
│                                              │ (Deliver)│    │  Bob     │   │
│                                              └──────────┘    └──────────┘   │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

```mermaid
sequenceDiagram
    participant Alice as Alice (Sender)
    participant MSA as Submission Server
    participant DNS as DNS
    participant MTA as Sender MTA
    participant MX as Receiver MX
    participant Bob as Bob (Recipient)

    Alice->>MSA: Submit email
    MSA->>MSA: Authenticate Alice (SMTP AUTH)
    MSA->>MSA: Add DKIM signature
    MSA->>MTA: Queue for delivery

    MTA->>DNS: MX lookup for receiver.com
    DNS-->>MTA: mx.receiver.com

    MTA->>DNS: _mta-sts.receiver.com TXT
    DNS-->>MTA: v=STSv1; id=20241226
    MTA->>MX: Fetch MTA-STS policy

    MTA->>MX: STARTTLS + SMTP
    Note over MTA,MX: TLS 1.3 encrypted channel

    MX->>DNS: SPF lookup sender.com
    DNS-->>MX: v=spf1 include:_spf.sender.com -all
    MX->>MX: SPF evaluation: PASS

    MX->>DNS: DKIM key lookup
    DNS-->>MX: p=MIIBIjANBgkqhkiG9w0BAQEFAA...
    MX->>MX: DKIM verification: PASS

    MX->>DNS: _dmarc.sender.com TXT
    DNS-->>MX: v=DMARC1; p=reject; rua=mailto:...
    MX->>MX: DMARC alignment: PASS

    MX->>MX: Add Authentication-Results header
    MX->>Bob: Deliver to mailbox

    Note over MX: Queue aggregate report
    MX-->>MSA: DMARC aggregate report (daily)
```

---

## Comprehensive RFC-grounded coverage of email security: SMTP internals, SPF, DKIM, DMARC, ARC, TLS-RPT, MTA-STS, DANE, S/MIME, and post-quantum considerations.

Email authentication spans transport-layer protocols (SMTP, TLS), authentication mechanisms (SPF, DKIM, DMARC, ARC), transport security policies (MTA-STS, DANE, TLS-RPT), and end-to-end encryption (S/MIME, PGP). This masterclass provides deep RFC-level coverage of each protocol, cryptographic internals, attack vectors, and operational guidance.

---

## Table of Contents

1. [Part I: Foundation](#part-i-foundation)
   - 1. [Email Message Structure](#1-email-message-structure)
   - 2. [Identity Domains](#2-identity-domains)
   - 3. [DNS Record Types](#3-dns-record-types)
   - 4. [Authentication Flow](#4-authentication-flow)
   - 5. [Threat Model](#5-threat-model)

2. [Part II: SMTP Protocol Internals](#part-ii-smtp-protocol-internals)
   - 6. [SMTP Transaction Model (RFC 5321)](#6-smtp-transaction-model-rfc-5321)
   - 7. [SMTP Commands](#7-smtp-commands)
   - 8. [SMTP Reply Codes](#8-smtp-reply-codes)
   - 9. [SMTP Timeouts](#9-smtp-timeouts)
   - 10. [SMTP AUTH (RFC 4954)](#10-smtp-auth-rfc-4954)
   - 11. [DSN and Bounce Handling (RFC 3461/3464)](#11-dsn-and-bounce-handling-rfc-34613464)
   - 12. [Null MX (RFC 7505)](#12-null-mx-rfc-7505)
   - 13. [REQUIRETLS (RFC 8689)](#13-requiretls-rfc-8689)

3. [Part III: SPF Protocol](#part-iii-spf-protocol)
   - 14. [SPF Record Syntax](#14-spf-record-syntax)
   - 15. [SPF Evaluation](#15-spf-evaluation)
   - 16. [SPF Mechanisms Detail](#16-spf-mechanisms-detail)
   - 17. [SPF DNS Lookup Limits](#17-spf-dns-lookup-limits)
   - 18. [SPF Record Flattening](#18-spf-record-flattening)
   - 19. [SPF Macros](#19-spf-macros)
   - 20. [SPF and Forwarding](#20-spf-and-forwarding)
   - 21. [SRS (Sender Rewriting Scheme)](#21-srs-sender-rewriting-scheme)

4. [Part IV: DKIM Protocol](#part-iv-dkim-protocol)
   - 22. [DKIM Signature Header](#22-dkim-signature-header)
   - 23. [DKIM Canonicalization](#23-dkim-canonicalization)
   - 24. [DKIM Signing Process](#24-dkim-signing-process)
   - 25. [DKIM Verification Process](#25-dkim-verification-process)
   - 26. [DKIM Key Record](#26-dkim-key-record)
   - 27. [DKIM Key Rotation](#27-dkim-key-rotation)
   - 28. [DKIM Header Selection](#28-dkim-header-selection)
   - 29. [DKIM Length Limit](#29-dkim-length-limit)
   - 30. [DKIM Cryptographic Internals](#30-dkim-cryptographic-internals)

5. [Part V: DMARC Protocol](#part-v-dmarc-protocol)
   - 31. [DMARC Identifier Alignment](#31-dmarc-identifier-alignment)
   - 32. [DMARC Record Discovery](#32-dmarc-record-discovery)
   - 33. [DMARC Policy Application](#33-dmarc-policy-application)
   - 34. [DMARC External Reporting](#34-dmarc-external-reporting)
   - 35. [DMARC Report Intervals](#35-dmarc-report-intervals)
   - 36. [DMARC Report XML Schema](#36-dmarc-report-xml-schema)

6. [Part VI: ARC Protocol](#part-vi-arc-protocol)
   - 37. [ARC Chain Structure](#37-arc-chain-structure)
   - 38. [ARC-Authentication-Results](#38-arc-authentication-results)
   - 39. [ARC-Message-Signature](#39-arc-message-signature)
   - 40. [ARC-Seal](#40-arc-seal)
   - 41. [ARC Validation](#41-arc-validation)
   - 42. [ARC Override](#42-arc-override)

7. [Part VII: TLS-RPT Protocol](#part-vii-tls-rpt-protocol)
   - 43. [TLS-RPT Record](#43-tls-rpt-record)
   - 44. [TLS-RPT Report Format](#44-tls-rpt-report-format)
   - 45. [TLS-RPT Failure Types](#45-tls-rpt-failure-types)
   - 46. [TLS-RPT Delivery](#46-tls-rpt-delivery)

8. [Part VIII: Implementation](#part-viii-implementation)
   - 47. [Email MTA Configuration](#47-email-mta-configuration)
   - 48. [OpenDKIM Configuration](#48-opendkim-configuration)
   - 49. [OpenDMARC Configuration](#49-opendmarc-configuration)
   - 50. [MTA-STS Policy](#50-mta-sts-policy)
   - 51. [DANE TLSA Records](#51-dane-tlsa-records)
   - 52. [BIMI Configuration](#52-bimi-configuration)

9. [Part IX: Monitoring](#part-ix-monitoring)
   - 53. [DMARC Report Analysis](#53-dmarc-report-analysis)
   - 54. [TLS-RPT Analysis](#54-tls-rpt-analysis)
   - 55. [Authentication-Results Parsing](#55-authentication-results-parsing)
   - 56. [DNS Record Monitoring](#56-dns-record-monitoring)
   - 57. [Report Storage](#57-report-storage)
   - 58. [Alerting Rules](#58-alerting-rules)

10. [Part X: Security Hardening](#part-x-security-hardening)
    - 59. [SPF Best Practices](#59-spf-best-practices)
    - 60. [DKIM Best Practices](#60-dkim-best-practices)
    - 61. [DMARC Best Practices](#61-dmarc-best-practices)
    - 62. [Third-Party Sender Management](#62-third-party-sender-management)
    - 63. [Subdomain Protection](#63-subdomain-protection)
    - 64. [DANE and MTA-STS Comparison](#64-dane-and-mta-sts-comparison)

11. [Part XI: Attacks and Defenses](#part-xi-attacks-and-defenses)
    - 65. [Direct Spoofing Attack](#65-direct-spoofing-attack)
    - 66. [Subdomain Spoofing Attack](#66-subdomain-spoofing-attack)
    - 67. [DKIM Replay Attack](#67-dkim-replay-attack)
    - 68. [Header Injection Attack](#68-header-injection-attack)
    - 69. [STARTTLS Stripping Attack](#69-starttls-stripping-attack)
    - 70. [DNS Spoofing Attack](#70-dns-spoofing-attack)
    - 71. [SMTP Smuggling Attack](#71-smtp-smuggling-attack)
    - 72. [IDN Homograph Attack](#72-idn-homograph-attack)
    - 73. [Business Email Compromise (BEC)](#73-business-email-compromise-bec)

12. [Part XII: End-to-End Encryption](#part-xii-end-to-end-encryption)
    - 74. [S/MIME (RFC 8551)](#74-smime-rfc-8551)
    - 75. [OpenPGP](#75-openpgp)
    - 76. [S/MIME vs PGP Comparison](#76-smime-vs-pgp-comparison)

13. [Part XIII: Post-Quantum Email](#part-xiii-post-quantum-email)
    - 77. [PQC DKIM Challenges](#77-pqc-dkim-challenges)
    - 78. [PQC TLS for SMTP](#78-pqc-tls-for-smtp)
    - 79. [PQC Migration Timeline](#79-pqc-migration-timeline)

14. [Part XIV: Compliance and Automation](#part-xiv-compliance-and-automation)
    - 80. [Compliance Requirements](#80-compliance-requirements)
    - 81. [Audit Evidence](#81-audit-evidence)
    - 82. [CI/CD Integration](#82-cicd-integration)
    - 83. [References](#83-references)

---

## A Brief History of Email Security

Email's security story spans four decades, from SMTP's trusting origins to today's layered authentication stack. Understanding this evolution reveals why each protocol exists and what problem it solves.

```mermaid
timeline
    title Email Authentication Protocol Timeline
    1982 : SMTP RFC 821
         : No authentication
         : No encryption
         : Trust by design
    1995 : S/MIME v1
         : End-to-end encryption
         : X.509 certificates
    1996 : PGP/MIME RFC 2015
         : Web of trust model
         : Decentralized keys
    1999 : STARTTLS RFC 2487
         : Opportunistic encryption
         : Downgrade vulnerable
    2003 : SPF emerges
         : Sender IP verification
         : DNS-based policy
    2007 : DKIM RFC 4871
         : Cryptographic signing
         : RSA-SHA256
    2012 : DMARC announced
         : Policy alignment
         : Reporting framework
    2015 : DMARC RFC 7489
         : Standardized
         : p=reject adoption
    2017 : ARC RFC 8617
         : Mailing list fix
         : Chain authentication
    2018 : MTA-STS RFC 8461
         : TLS policy enforcement
         : TOFU model
         : DANE RFC 6698
    2018 : DKIM Ed25519 RFC 8463
         : Elliptic curve DKIM
         : 256-bit keys
    2024 : OpenPGP v6 RFC 9580
         : Modern cryptography
         : AEAD encryption
    2025+ : Post-Quantum
         : Hybrid signatures
         : ML-DSA exploration
```

### The SMTP Inheritance (1982)

SMTP was designed in 1982 (RFC 821) for a small, trusted network of academic and military computers. The protocol's design assumptions:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           SMTP TRUST MODEL (1982)                            │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│    ASSUMPTION                           REALITY (2024)                       │
│    ──────────                           ──────────────                       │
│                                                                              │
│    • Networks are trusted        →      Anyone can connect to port 25       │
│    • Senders are honest          →      3.4 billion spam emails daily       │
│    • Headers are accurate        →      From: header is trivially forged    │
│    • Delivery is reliable        →      Spam filters reject 85% of mail     │
│    • Users are known             →      Anonymous/pseudonymous senders      │
│                                                                              │
│    Design consequence: SMTP has no built-in sender verification             │
│                                                                              │
│    ┌─────────┐         ┌─────────┐         ┌─────────┐                      │
│    │ Sender  │ ──────▶ │  SMTP   │ ──────▶ │Receiver │                      │
│    │ Claims  │  MAIL   │ Accepts │  Trust  │ Believes│                      │
│    │ ANY     │  FROM   │ Blindly │  Given  │ Claim   │                      │
│    │ Identity│         │         │         │         │                      │
│    └─────────┘         └─────────┘         └─────────┘                      │
│                                                                              │
│    This is the fundamental vulnerability that SPF, DKIM, and DMARC fix.    │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### The SPF Era (2003-2014)

SPF (Sender Policy Framework) was the first widely deployed authentication mechanism:

```mermaid
flowchart LR
    subgraph Sender Domain
        DNS[(DNS Server)]
        MTA1[Sending MTA<br/>192.0.2.1]
    end

    subgraph Receiver
        MX[Receiving MX]
        SPF{SPF Check}
    end

    MTA1 -->|MAIL FROM: user@sender.com| MX
    MX -->|Query TXT sender.com| DNS
    DNS -->|v=spf1 ip4:192.0.2.0/24 -all| MX
    MX --> SPF
    SPF -->|IP 192.0.2.1 in 192.0.2.0/24?| Pass
    SPF -->|IP 10.0.0.1 in 192.0.2.0/24?| Fail

    style Pass fill:#90EE90
    style Fail fill:#FFB6C1
```

**SPF's limitations:**
- Checks envelope sender (MAIL FROM), not the visible From header
- Breaks when email is forwarded
- DNS lookup limits (10 mechanisms)
- No cryptographic verification

### The DKIM Revolution (2007)

DKIM (DomainKeys Identified Mail) introduced cryptographic signatures:

```mermaid
sequenceDiagram
    participant Sender as Sending MTA
    participant DNS as DNS
    participant Receiver as Receiving MTA

    Note over Sender: Private key stored locally
    Sender->>Sender: Hash message body
    Sender->>Sender: Hash selected headers
    Sender->>Sender: Sign with RSA-SHA256
    Sender->>Sender: Add DKIM-Signature header

    Sender->>Receiver: Transmit message

    Receiver->>DNS: Query selector._domainkey.domain TXT
    DNS-->>Receiver: v=DKIM1; k=rsa; p=MIIBIjAN...

    Receiver->>Receiver: Extract signature from header
    Receiver->>Receiver: Recompute body hash
    Receiver->>Receiver: Recompute header hash
    Receiver->>Receiver: Verify signature with public key

    alt Signature Valid
        Receiver->>Receiver: DKIM=pass
    else Signature Invalid
        Receiver->>Receiver: DKIM=fail
    end
```

**DKIM's advancement:**
- Cryptographic proof of message integrity
- Survives forwarding (message content unchanged)
- Domain reputation building

**DKIM's limitations:**
- Signs d= domain, not necessarily From: domain
- Signatures can be replayed
- Key management complexity

### The DMARC Integration (2012-2015)

DMARC (Domain-based Message Authentication, Reporting, and Conformance) unified SPF and DKIM:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           DMARC ALIGNMENT MODEL                              │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│    THE PROBLEM DMARC SOLVES:                                                │
│                                                                              │
│    ┌─────────────────────────────────────────────────────────────────────┐ │
│    │  MAIL FROM: bounce@mail.attacker.com    ← SPF checks this (PASS)   │ │
│    │  DKIM-Signature: d=attacker.com         ← DKIM checks this (PASS)  │ │
│    │  From: ceo@victim.com                   ← User sees THIS           │ │
│    └─────────────────────────────────────────────────────────────────────┘ │
│                                                                              │
│    Both SPF and DKIM pass, but the email is spoofed!                        │
│                                                                              │
│    DMARC'S SOLUTION: Alignment                                              │
│                                                                              │
│    ┌─────────────────────────────────────────────────────────────────────┐ │
│    │                       From: user@example.com                        │ │
│    │                              ↓                                      │ │
│    │                 ┌───────────────────────────┐                       │ │
│    │                 │      DMARC Alignment      │                       │ │
│    │                 └───────────────────────────┘                       │ │
│    │                    ↙                   ↘                            │ │
│    │        ┌──────────────────┐    ┌──────────────────┐                │ │
│    │        │  SPF Alignment   │    │  DKIM Alignment  │                │ │
│    │        │                  │    │                  │                │ │
│    │        │ MAIL FROM domain │    │    d= domain     │                │ │
│    │        │   must match     │    │    must match    │                │ │
│    │        │   From: domain   │    │   From: domain   │                │ │
│    │        └──────────────────┘    └──────────────────┘                │ │
│    │                    ↘                   ↙                            │ │
│    │                 ┌───────────────────────────┐                       │ │
│    │                 │  Either alignment passes  │                       │ │
│    │                 │      = DMARC pass         │                       │ │
│    │                 └───────────────────────────┘                       │ │
│    └─────────────────────────────────────────────────────────────────────┘ │
│                                                                              │
│    ALIGNMENT MODES:                                                         │
│    • Strict (s):  Exact domain match required                               │
│    • Relaxed (r): Organizational domain match (subdomain OK)                │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

```mermaid
flowchart TD
    subgraph Input
        MSG[Incoming Message]
    end

    subgraph Checks
        SPF{SPF<br/>Check}
        DKIM{DKIM<br/>Check}
        SPFA{SPF<br/>Aligned?}
        DKIMA{DKIM<br/>Aligned?}
    end

    subgraph Policy
        DMARC{DMARC<br/>Policy}
        PASS[✅ DMARC Pass]
        FAIL[❌ DMARC Fail]
    end

    subgraph Actions
        NONE[None: Deliver]
        QUAR[Quarantine: Spam]
        REJ[Reject: Bounce]
    end

    MSG --> SPF
    MSG --> DKIM

    SPF -->|pass| SPFA
    SPF -->|fail| DKIMA

    DKIM -->|pass| DKIMA
    DKIM -->|fail| SPFA

    SPFA -->|yes| PASS
    SPFA -->|no| DKIMA

    DKIMA -->|yes| PASS
    DKIMA -->|no| FAIL

    PASS --> NONE
    FAIL --> DMARC

    DMARC -->|p=none| NONE
    DMARC -->|p=quarantine| QUAR
    DMARC -->|p=reject| REJ

    style PASS fill:#90EE90
    style FAIL fill:#FFB6C1
    style REJ fill:#FF6B6B
    style QUAR fill:#FFE66D
    style NONE fill:#90EE90
```

### The ARC Bridge (2017)

ARC (Authenticated Received Chain) solved the mailing list problem:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                      THE MAILING LIST PROBLEM                                │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  BEFORE ARC:                                                                │
│                                                                              │
│    Alice                 Mailing List              Bob                      │
│    (sender.com)          (list.example)            (receiver.com)           │
│         │                     │                         │                   │
│         │   SPF=pass          │                         │                   │
│         │   DKIM=pass         │                         │                   │
│         │   DMARC=pass        │                         │                   │
│         │ ─────────────────▶  │                         │                   │
│         │                     │   • Modifies Subject    │                   │
│         │                     │   • Adds footer         │                   │
│         │                     │   • Changes envelope    │                   │
│         │                     │ ─────────────────────▶  │                   │
│         │                     │                         │   SPF=fail        │
│         │                     │                         │   (wrong IP)      │
│         │                     │                         │   DKIM=fail       │
│         │                     │                         │   (body changed)  │
│         │                     │                         │   DMARC=fail      │
│         │                     │                         │   ❌ REJECTED     │
│                                                                              │
│  WITH ARC:                                                                  │
│                                                                              │
│    Alice                 Mailing List              Bob                      │
│    (sender.com)          (list.example)            (receiver.com)           │
│         │                     │                         │                   │
│         │   SPF=pass          │                         │                   │
│         │   DKIM=pass         │                         │                   │
│         │   DMARC=pass        │                         │                   │
│         │ ─────────────────▶  │                         │                   │
│         │                     │   • Records results     │                   │
│         │                     │   • Adds ARC-Seal       │                   │
│         │                     │   • Signs ARC-Message   │                   │
│         │                     │   • Modifies message    │                   │
│         │                     │ ─────────────────────▶  │                   │
│         │                     │                         │   SPF=fail        │
│         │                     │                         │   DKIM=fail       │
│         │                     │                         │   BUT:            │
│         │                     │                         │   ARC=pass        │
│         │                     │                         │   (chain valid)   │
│         │                     │                         │   ✅ DELIVERED    │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### The Transport Security Layer (2015-2018)

MTA-STS and DANE addressed the STARTTLS downgrade problem:

```mermaid
flowchart TD
    subgraph Attack["STARTTLS Stripping Attack"]
        A1[Sender MTA] -->|"EHLO"| M1[MITM Attacker]
        M1 -->|"250-... (strips STARTTLS)"| A1
        A1 -->|"Cleartext MAIL FROM"| M1
        M1 -->|"Reads/modifies email"| R1[Receiver MTA]
    end

    subgraph Defense["MTA-STS Defense"]
        A2[Sender MTA] -->|"Query _mta-sts.receiver.com"| DNS2[(DNS)]
        DNS2 -->|"v=STSv1; id=20241226"| A2
        A2 -->|"Fetch policy file"| HTTPS[HTTPS Server]
        HTTPS -->|"mode: enforce"| A2
        A2 -->|"MUST use TLS"| R2[Receiver MTA]
        A2 -.->|"Rejects cleartext"| M2[MITM Blocked]
    end

    style M1 fill:#FF6B6B
    style M2 fill:#FF6B6B
    style R2 fill:#90EE90
```

### The Authentication Stack Today

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    MODERN EMAIL AUTHENTICATION STACK                         │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│    Layer 7: Application                                                      │
│    ┌─────────────────────────────────────────────────────────────────────┐ │
│    │  S/MIME                    PGP/MIME                                 │ │
│    │  End-to-end encryption     End-to-end encryption                    │ │
│    │  X.509 certificates        Web of trust                             │ │
│    └─────────────────────────────────────────────────────────────────────┘ │
│                                                                              │
│    Layer 6: Domain Authentication                                           │
│    ┌─────────────────────────────────────────────────────────────────────┐ │
│    │  DMARC                     ARC                      BIMI            │ │
│    │  Policy + alignment        Forwarding chain         Brand logos     │ │
│    │  v=DMARC1; p=reject        ARC-Seal chain           VMC verified    │ │
│    └─────────────────────────────────────────────────────────────────────┘ │
│                                                                              │
│    Layer 5: Message Authentication                                          │
│    ┌─────────────────────────────────────────────────────────────────────┐ │
│    │  SPF                       DKIM                                     │ │
│    │  IP authorization          Cryptographic signature                  │ │
│    │  v=spf1 ip4:... -all       v=1; a=rsa-sha256; d=...                │ │
│    └─────────────────────────────────────────────────────────────────────┘ │
│                                                                              │
│    Layer 4: Transport Security                                              │
│    ┌─────────────────────────────────────────────────────────────────────┐ │
│    │  MTA-STS                   DANE                     TLS-RPT        │ │
│    │  HTTPS policy              DNSSEC + TLSA            Failure reports │ │
│    │  mode: enforce             3 1 1 <hash>             rua=mailto:...  │ │
│    └─────────────────────────────────────────────────────────────────────┘ │
│                                                                              │
│    Layer 3: TLS                                                             │
│    ┌─────────────────────────────────────────────────────────────────────┐ │
│    │  STARTTLS                  Implicit TLS (port 465)                  │ │
│    │  TLS 1.3                   Certificate validation                   │ │
│    │  REQUIRETLS (RFC 8689)     ALPN: smtp                               │ │
│    └─────────────────────────────────────────────────────────────────────┘ │
│                                                                              │
│    Layer 2: SMTP                                                            │
│    ┌─────────────────────────────────────────────────────────────────────┐ │
│    │  SMTP AUTH                 SMTP Commands                            │ │
│    │  SASL mechanisms           MAIL FROM, RCPT TO, DATA                 │ │
│    │  SCRAM-SHA-256             DSN, ENHANCEDSTATUSCODES                 │ │
│    └─────────────────────────────────────────────────────────────────────┘ │
│                                                                              │
│    Layer 1: DNS                                                             │
│    ┌─────────────────────────────────────────────────────────────────────┐ │
│    │  MX Records                TXT Records              DNSSEC          │ │
│    │  Mail server location      SPF, DKIM, DMARC         Authenticity    │ │
│    │  Priority ordering         MTA-STS, TLS-RPT, BIMI   DANE TLSA       │ │
│    └─────────────────────────────────────────────────────────────────────┘ │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### The Post-Quantum Horizon

The cryptographic foundations of email authentication face quantum threats:

| Protocol | Current Crypto | Quantum Risk | Migration Path |
|----------|---------------|--------------|----------------|
| DKIM | RSA-2048/4096, Ed25519 | RSA broken, Ed25519 broken | ML-DSA, SLH-DSA signatures |
| S/MIME | RSA, ECDH | Key exchange broken | ML-KEM hybrid |
| PGP | RSA, ECDH, Ed25519 | All broken | OpenPGP v6 + PQC |
| TLS | RSA/ECDHE | Key exchange broken | X25519Kyber768 |

DKIM faces unique challenges:
- Signature must fit in DNS TXT record (~4KB UDP limit)
- ML-DSA-65 signatures are ~3,300 bytes (larger than current records)
- SLH-DSA-128s signatures are ~7,800 bytes
- Potential solutions: DNS-over-HTTPS, signature hash indirection, hybrid schemes

```mermaid
gantt
    title Email PQC Migration Timeline (Projected)
    dateFormat  YYYY
    axisFormat  %Y

    section TLS
    Hybrid key exchange (X25519Kyber768)    :2024, 2026
    PQC-only TLS production                 :2027, 2030

    section S/MIME
    ML-KEM hybrid drafts                    :2025, 2027
    NIST S/MIME PQC profile                 :2027, 2029

    section DKIM
    DKIM-PQC research                       :2025, 2028
    Hash-based signature experiments        :2026, 2028
    Standards track                         :2028, 2032

    section OpenPGP
    RFC 9580 (v6) adoption                  :2024, 2026
    PQC algorithm integration               :2026, 2029
```

---

## Part I: Foundation

### 1. Email Message Structure

RFC 5322 message anatomy:

```
Return-Path: <bounce@sender.example>     ← Envelope sender (RFC 5321)
Received: from mx.sender.example         ← MTA hop trace
    by mx.receiver.example
    for <user@receiver.example>;
    Thu, 26 Dec 2024 10:00:00 +0000
DKIM-Signature: v=1; a=rsa-sha256;       ← DKIM signature header
    d=sender.example; s=selector1;
    bh=base64hash; b=signature
Authentication-Results: mx.receiver.example;  ← Receiver's verdict
    dkim=pass header.d=sender.example;
    spf=pass smtp.mailfrom=sender.example;
    dmarc=pass header.from=sender.example
From: Alice <alice@sender.example>       ← RFC 5322 From (visible)
To: Bob <bob@receiver.example>
Subject: Meeting tomorrow
Date: Thu, 26 Dec 2024 10:00:00 +0000
Message-ID: <unique@sender.example>
MIME-Version: 1.0
Content-Type: text/plain

Message body here.
```

### 2. Identity Domains

Three distinct domains in every email:

| Identity | Header/Command | Authenticated By |
|---|---|---|
| Envelope sender | MAIL FROM (RFC 5321) | SPF |
| Signing domain | DKIM d= tag | DKIM |
| Header From | From: (RFC 5322) | DMARC alignment |

```
SMTP Session:
  MAIL FROM:<bounce@mail.sender.example>  ← SPF checks this
  RCPT TO:<bob@receiver.example>
  DATA
    DKIM-Signature: d=sender.example      ← DKIM verifies this
    From: alice@sender.example            ← DMARC aligns against this
```

The attack surface: attackers can set any From header while using their own envelope sender. DMARC closes this gap.

### 3. DNS Record Types

Authentication records in DNS:

| Record | Location | Purpose |
|---|---|---|
| SPF | `example.com` TXT | Authorized sending IPs |
| DKIM | `selector._domainkey.example.com` TXT | Public signing key |
| DMARC | `_dmarc.example.com` TXT | Policy and reporting |
| MTA-STS | `_mta-sts.example.com` TXT | TLS policy ID |
| TLS-RPT | `_smtp._tls.example.com` TXT | TLS report destination |
| BIMI | `default._bimi.example.com` TXT | Brand logo |

### 4. Authentication Flow

Message lifecycle:

```
Sender MTA                          Receiver MTA
    |                                   |
    |---- EHLO sender.example --------->|
    |<--- 250-STARTTLS -----------------|  TLS-RPT monitors this
    |---- STARTTLS -------------------->|
    |<--- 220 Ready --------------------|
    |     [TLS Handshake]               |
    |---- MAIL FROM:<a@sender.example>->|
    |                                   |  SPF lookup: sender.example TXT
    |                                   |  Compare IP to SPF record
    |<--- 250 OK -----------------------|
    |---- RCPT TO:<b@receiver.example>->|
    |<--- 250 OK -----------------------|
    |---- DATA ------------------------>|
    |     From: a@sender.example        |
    |     DKIM-Signature: d=sender...   |
    |     ...message body...            |
    |     .                             |
    |                                   |  DKIM: Fetch public key
    |                                   |  DKIM: Verify signature
    |                                   |  DMARC: Check alignment
    |                                   |  DMARC: Apply policy
    |<--- 250 OK -----------------------|
    |                                   |
    |     [Aggregate report queued]     |
```

### 5. Threat Model

Attack vectors and defenses:

| Attack | Method | Defense |
|---|---|---|
| Direct spoofing | Forge From header | DMARC reject policy |
| Subdomain spoofing | Use unprotected subdomain | sp=reject, wildcard SPF |
| Cousin domain | Register similar domain | External monitoring |
| Reply-to hijack | Set Reply-To to attacker | User awareness |
| Header injection | Inject extra From headers | MTA validation |
| DKIM replay | Reuse valid signature | Short signature expiry |
| DNS hijack | Poison SPF/DKIM records | DNSSEC |
| Downgrade | Strip STARTTLS | MTA-STS enforce mode |
| MITM | Intercept unencrypted | DANE TLSA records |

---

## Part II: SMTP Protocol Internals

### 6. SMTP Transaction Model (RFC 5321)

RFC 5321 defines the Simple Mail Transfer Protocol:

```
SMTP architectural model:

                +----------+                +----------+
    +------+    |          |                |          |
    | User |<-->|  Client- |      SMTP      |  Server- |
    +------+    |   SMTP   |<-------------->|   SMTP   |    +------+
    +------+    |          | Commands/Reply |          |<-->| File |
    | File |<-->|          |   and Mail     |          |    |System|
    |System|    +----------+                +----------+    +------+
    +------+     SMTP client                SMTP server

Mail transaction sequence:
  1. TCP connection to port 25 (or 587 for submission)
  2. Server: 220 greeting
  3. Client: EHLO hostname
  4. Server: 250 extensions list
  5. Client: MAIL FROM:<sender>
  6. Server: 250 OK
  7. Client: RCPT TO:<recipient>
  8. Server: 250 OK
  9. Client: DATA
  10. Server: 354 Start mail input
  11. Client: Message headers and body, ending with CRLF.CRLF
  12. Server: 250 OK (message accepted)
  13. Client: QUIT
  14. Server: 221 Bye

RFC 5321 Section 2.1:
  "Once the server has issued a success response at the end of the
   mail data, a formal handoff of responsibility for the message occurs:
   the protocol requires that a server MUST accept responsibility for
   either delivering the message or properly reporting the failure to do so"
```

### 7. SMTP Commands

RFC 5321 Section 4.1 command syntax:

```
Required commands (minimum implementation):
  EHLO    - Extended Hello (RFC 1869)
  HELO    - Hello (deprecated, fallback)
  MAIL    - Initiate mail transaction
  RCPT    - Identify recipient
  DATA    - Transfer message content
  RSET    - Abort current transaction
  VRFY    - Verify user (may be disabled)
  EXPN    - Expand mailing list (may be disabled)
  HELP    - Help information
  NOOP    - No operation
  QUIT    - Close connection

Command syntax:
  EHLO <domain>
  MAIL FROM:<reverse-path> [SP <parameters>]
  RCPT TO:<forward-path> [SP <parameters>]
  DATA

EHLO response example:
  S: 250-mx.example.com Hello client.example [192.0.2.1]
  S: 250-SIZE 52428800
  S: 250-8BITMIME
  S: 250-STARTTLS
  S: 250-AUTH PLAIN LOGIN
  S: 250-ENHANCEDSTATUSCODES
  S: 250-PIPELINING
  S: 250-DSN
  S: 250 SMTPUTF8

RFC 5321 Section 2.3.8 line termination:
  "Lines consist of zero or more data characters terminated by the
   sequence ASCII character 'CR' (hex value 0D) followed immediately by
   ASCII character 'LF' (hex value 0A). This termination sequence is
   denoted as <CRLF> in this document."
```

### 8. SMTP Reply Codes

RFC 5321 Section 4.2 reply code structure:

```
Reply code format: XYZ
  X: Category (1=positive preliminary, 2=positive completion,
               3=positive intermediate, 4=transient negative,
               5=permanent negative)
  Y: Category (0=syntax, 1=information, 2=connection, 3=unspecified,
               4=unspecified, 5=mail system)
  Z: Specific condition

Common reply codes:
  211  System status
  214  Help message
  220  Service ready
  221  Service closing
  250  Requested action OK
  251  User not local; will forward
  252  Cannot verify user, will accept
  354  Start mail input
  421  Service not available
  450  Mailbox unavailable (try later)
  451  Local error in processing
  452  Insufficient storage
  455  Server unable to accommodate parameters
  500  Syntax error, command unrecognized
  501  Syntax error in parameters
  502  Command not implemented
  503  Bad sequence of commands
  504  Command parameter not implemented
  550  Mailbox unavailable (not found)
  551  User not local
  552  Storage allocation exceeded
  553  Mailbox name not allowed
  554  Transaction failed
  555  MAIL FROM/RCPT TO parameters not recognized
  556  Domain does not accept mail (Null MX)

Enhanced status codes (RFC 3463):
  Format: class.subject.detail
  Example: 5.1.1 (bad destination mailbox address)

  S: 550 5.1.1 <user@example.com>: Recipient address rejected: User unknown
```

### 9. SMTP Timeouts

RFC 5321 Section 4.5.3.2 timeout requirements:

```
Client timeouts (minimum values):
  Initial 220:    5 minutes
  EHLO/HELO:      5 minutes (not explicitly stated, use MAIL timeout)
  MAIL command:   5 minutes
  RCPT command:   5 minutes
  DATA initiation: 2 minutes (354 response)
  Data block:     3 minutes (while receiving data)
  DATA end:       10 minutes (final 250 after CRLF.CRLF)

Server timeout:
  Idle connection: 5 minutes (between commands)

RFC 5321:
  "An SMTP server SHOULD have a timeout of at least 5 minutes while it
   is awaiting the next command from the sender."

Practical considerations:
  - Greylisting: 4xx responses require retry after delay
  - Retry schedule: Immediate, then increasing intervals
  - Queue lifetime: Typically 4-7 days before NDR
  - Connection pooling: Keep-alive between messages
```

### 10. SMTP AUTH (RFC 4954)

SMTP authentication mechanisms:

```
EHLO advertisement:
  S: 250-AUTH PLAIN LOGIN CRAM-MD5 SCRAM-SHA-256

AUTH command syntax:
  AUTH mechanism [initial-response]
  AUTH PLAIN dXNlcm5hbWUAdXNlcm5hbWUAcGFzc3dvcmQ=

SASL mechanisms:

PLAIN (RFC 4616):
  Format: [authzid] NUL authcid NUL passwd
  Base64: encode(authzid + "\0" + username + "\0" + password)
  Security: MUST use with TLS (cleartext password)

LOGIN (non-standard, widely used):
  C: AUTH LOGIN
  S: 334 VXNlcm5hbWU6         (Base64 "Username:")
  C: dXNlcm5hbWU=             (Base64 username)
  S: 334 UGFzc3dvcmQ6         (Base64 "Password:")
  C: cGFzc3dvcmQ=             (Base64 password)
  S: 235 2.7.0 Authentication successful
  Security: MUST use with TLS

CRAM-MD5 (RFC 2195):
  Challenge-response, no plaintext password
  Server sends challenge, client responds with HMAC-MD5
  Deprecated: MD5 weakness

SCRAM-SHA-256 (RFC 7677):
  Salted Challenge Response Authentication Mechanism
  Mutual authentication, channel binding support
  Recommended for new implementations

RFC 4954 security:
  "An SMTP client MUST NOT attempt to use the SASL PLAIN mechanism
   unless a security layer (such as a TLS connection) has been
   established to protect the credentials."

AUTH parameter in MAIL FROM:
  MAIL FROM:<user@example.com> AUTH=<sender@example.com>
  Indicates authenticated sender for downstream servers
```

### 11. DSN and Bounce Handling (RFC 3461/3464)

Delivery Status Notifications:

```
DSN SMTP extension (RFC 3461):

EHLO advertisement:
  S: 250 DSN

MAIL FROM parameters:
  MAIL FROM:<sender@example.com> RET=FULL ENVID=abc123

  RET=FULL   Return full message on failure
  RET=HDRS   Return headers only on failure
  ENVID=     Envelope identifier for correlation

RCPT TO parameters:
  RCPT TO:<recipient@example.com> NOTIFY=SUCCESS,FAILURE,DELAY ORCPT=rfc822;user@original.example

  NOTIFY=NEVER          No DSN requested
  NOTIFY=SUCCESS        DSN on successful delivery
  NOTIFY=FAILURE        DSN on permanent failure
  NOTIFY=DELAY          DSN on temporary delay
  ORCPT=                Original recipient (preserved through forwarding)

DSN message format (RFC 3464):

MIME structure:
  multipart/report; report-type="delivery-status"
    Part 1: text/plain (human readable explanation)
    Part 2: message/delivery-status (machine readable)
    Part 3: message/rfc822 (original message, optional)

Per-message fields:
  Reporting-MTA: dns; mx.example.com
  Original-Envelope-Id: abc123
  Arrival-Date: Thu, 26 Dec 2024 10:00:00 +0000

Per-recipient fields:
  Final-Recipient: rfc822; user@example.com
  Original-Recipient: rfc822; user@original.example
  Action: failed
  Status: 5.1.1
  Diagnostic-Code: smtp; 550 5.1.1 User unknown
  Remote-MTA: dns; mx.recipient.example
  Last-Attempt-Date: Thu, 26 Dec 2024 10:05:00 +0000

Action values:
  failed    - Permanent failure, no more attempts
  delayed   - Temporary failure, will retry
  delivered - Successfully delivered
  relayed   - Forwarded to non-DSN system
  expanded  - Delivered to alias/list

Status code format: class.subject.detail
  2.x.x  Success
  4.x.x  Temporary failure
  5.x.x  Permanent failure
```

### 12. Null MX (RFC 7505)

Domains that do not receive email:

```
Null MX record format:
  example.com. IN MX 0 .

RFC 7505:
  "A domain that advertises a null MX MUST NOT advertise any other MX RR"

Purpose:
  - Indicate domain does not accept email
  - Prevent unnecessary connection attempts
  - Quick failure vs waiting for timeout

SMTP behavior:
  Sending MTA queries MX for recipient domain
  If MX = "0 ." (null MX):
    Return 550 5.1.10 "Domain does not accept mail"
    No connection attempt made

Configuration example:
  # DNS zone file
  nomail.example.com.  IN MX 0 .
  nomail.example.com.  IN TXT "v=spf1 -all"
  _dmarc.nomail.example.com. IN TXT "v=DMARC1; p=reject"

Use cases:
  - Parked domains
  - Service domains (api.example.com)
  - Domains used only for websites
  - Subdomains that should never send/receive email

Reply code for Null MX:
  Sending: 550 5.1.10
  Receiving: 550 5.7.27 (if checking sender domain has null MX)
```

### 13. REQUIRETLS (RFC 8689)

Mandatory TLS for email transport:

```
EHLO advertisement:
  S: 250 REQUIRETLS

MAIL FROM parameter:
  MAIL FROM:<sender@example.com> REQUIRETLS

TLS-Required header field:
  TLS-Required: No
  (Signals TLS is NOT required; absence means required)

RFC 8689 requirements:
  When REQUIRETLS is specified:
  1. MTA MUST establish TLS before sending
  2. Certificate MUST be validated (DANE or WebPKI)
  3. MX records MUST be DNSSEC-signed or validated via MTA-STS
  4. If TLS fails, message MUST NOT be sent in cleartext
  5. Receiving MTA MUST tag message for REQUIRETLS handling
  6. Bounces for REQUIRETLS messages MUST also use REQUIRETLS

Downgrade protection:
  REQUIRETLS prevents:
  - STARTTLS stripping attacks
  - Fallback to cleartext
  - Certificate validation bypass

Relationship with other protocols:
  REQUIRETLS + DANE: Certificate pinned via TLSA
  REQUIRETLS + MTA-STS: Certificate validated via WebPKI

DNS validation requirement:
  "MX hostname MUST be validated via a DNSSEC signature on the
   recipient domain's MX record, or the MX hostname MUST be
   validated by an MTA-STS policy"

Example flow:
  C: EHLO sender.example
  S: 250-REQUIRETLS
  S: 250 STARTTLS
  C: STARTTLS
  [TLS handshake with certificate validation]
  C: EHLO sender.example
  S: 250 REQUIRETLS
  C: MAIL FROM:<user@sender.example> REQUIRETLS
  S: 250 OK
  ...
```

---

## Part III: SPF Protocol

```
╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                               ║
║   ███████╗██████╗ ███████╗    ██████╗ ██████╗  ██████╗ ████████╗ ██████╗      ║
║   ██╔════╝██╔══██╗██╔════╝    ██╔══██╗██╔══██╗██╔═══██╗╚══██╔══╝██╔═══██╗     ║
║   ███████╗██████╔╝█████╗      ██████╔╝██████╔╝██║   ██║   ██║   ██║   ██║     ║
║   ╚════██║██╔═══╝ ██╔══╝      ██╔═══╝ ██╔══██╗██║   ██║   ██║   ██║   ██║     ║
║   ███████║██║     ██║         ██║     ██║  ██║╚██████╔╝   ██║   ╚██████╔╝     ║
║   ╚══════╝╚═╝     ╚═╝         ╚═╝     ╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝      ║
║                                                                               ║
║                    Sender Policy Framework (RFC 7208)                         ║
║                                                                               ║
╚═══════════════════════════════════════════════════════════════════════════════╝
```

> **🔵 SPF in One Sentence:** SPF allows domain owners to specify which IP addresses are authorized to send email on behalf of their domain.

```mermaid
flowchart TD
    subgraph Sender["📤 Sending Domain"]
        DNS1[(DNS Server)]
        SPF_REC["TXT Record:<br/>v=spf1 ip4:192.0.2.0/24<br/>include:_spf.google.com -all"]
        DNS1 --> SPF_REC
    end

    subgraph Sending["📧 Email Transmission"]
        MTA1[Sending MTA<br/>IP: 192.0.2.10]
        ENV["MAIL FROM:<br/>user@sender.com"]
        MTA1 --> ENV
    end

    subgraph Receiving["📥 Receiving Server"]
        MX[Receiving MX]
        QUERY{{"Query:<br/>sender.com TXT?"}}
        CHECK{{"Is 192.0.2.10 in<br/>192.0.2.0/24?"}}
        PASS["✅ SPF PASS"]
        FAIL["❌ SPF FAIL"]
    end

    ENV -->|SMTP| MX
    MX --> QUERY
    QUERY -->|DNS lookup| DNS1
    DNS1 -->|v=spf1 ip4:192.0.2.0/24 -all| CHECK
    CHECK -->|Yes| PASS
    CHECK -->|No| FAIL

    style PASS fill:#90EE90
    style FAIL fill:#FF6B6B
    style SPF_REC fill:#87CEEB
```

**SPF Validation Decision Tree:**

```mermaid
flowchart TD
    START([Receive MAIL FROM]) --> Q1{TXT record<br/>exists?}
    Q1 -->|No| NONE[Result: None]
    Q1 -->|Yes| Q2{Starts with<br/>v=spf1?}
    Q2 -->|No| NONE
    Q2 -->|Yes| Q3{Multiple<br/>records?}
    Q3 -->|Yes| PERMERR[Result: PermError]
    Q3 -->|No| EVAL[Evaluate mechanisms<br/>left to right]

    EVAL --> Q4{Mechanism<br/>matches?}
    Q4 -->|Yes| QUALIFIER{Qualifier?}
    Q4 -->|No| Q5{More<br/>mechanisms?}

    QUALIFIER -->|+ or none| PASS[Result: Pass ✅]
    QUALIFIER -->|-| FAIL[Result: Fail ❌]
    QUALIFIER -->|~| SOFTFAIL[Result: SoftFail ⚠️]
    QUALIFIER -->|?| NEUTRAL[Result: Neutral]

    Q5 -->|Yes| EVAL
    Q5 -->|No| NEUTRAL

    subgraph DNS_LIMIT ["DNS Lookup Limit (10)"]
        EVAL
        Q4
        Q5
    end

    DNS_LIMIT -->|Exceeded| PERMERR

    style PASS fill:#90EE90
    style FAIL fill:#FF6B6B
    style SOFTFAIL fill:#FFE66D
    style PERMERR fill:#FF6B6B
    style NONE fill:#D3D3D3
    style NEUTRAL fill:#D3D3D3
```

---

### 14. SPF Record Syntax

RFC 7208 record format:

```
v=spf1 [mechanisms] [modifiers]

Mechanisms (checked in order):
  all      - Match all (usually last)
  include  - Recursive check
  a        - Domain A/AAAA records
  mx       - Domain MX records
  ip4      - IPv4 CIDR
  ip6      - IPv6 CIDR
  exists   - Domain exists check
  ptr      - Reverse DNS (deprecated)

Qualifiers (prefix):
  +  Pass (default)
  -  Fail
  ~  SoftFail
  ?  Neutral

Modifiers:
  redirect=domain   - Use another domain's SPF
  exp=domain        - Explanation TXT record
```

### 7. SPF Evaluation

RFC 7208 check_host() algorithm:

```
check_host(ip, domain, sender):
  1. Query DNS TXT for domain
  2. Find record starting with "v=spf1"
  3. If no record: return None
  4. If multiple records: return PermError
  5. Parse mechanisms left to right
  6. For each mechanism:
     - Evaluate against ip/domain/sender
     - If match: return qualifier result
  7. If no match: return Neutral

Results:
  Pass      - Authorized sender
  Fail      - Unauthorized (reject)
  SoftFail  - Unauthorized (accept, mark)
  Neutral   - No assertion
  None      - No SPF record
  TempError - DNS timeout
  PermError - Syntax error or lookup limit
```

### 8. SPF Mechanisms Detail

Mechanism evaluation:

```
# "all" - Always matches
v=spf1 -all                    # Reject all (no mail)

# "include" - Recursive lookup
v=spf1 include:_spf.google.com -all
  → Lookup _spf.google.com TXT
  → If Pass: this mechanism passes
  → If Fail/SoftFail/Neutral: continue
  → If TempError: return TempError
  → If PermError/None: continue

# "a" - Check domain A/AAAA
v=spf1 a -all
  → Lookup domain A and AAAA
  → If sending IP matches: Pass

# "mx" - Check MX hosts
v=spf1 mx -all
  → Lookup domain MX
  → For each MX: lookup A/AAAA
  → If sending IP matches any: Pass

# "ip4" / "ip6" - CIDR match
v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all
  → If sending IP in range: Pass
```

### 9. SPF DNS Lookup Limits

RFC 7208 Section 4.6.4:

```
Lookup-causing mechanisms:
  include    - 1 lookup + recursive
  a          - 1 lookup (or 2 for A+AAAA)
  mx         - 1 lookup + A lookups per MX
  ptr        - 1 lookup + PTR lookups
  exists     - 1 lookup
  redirect   - 1 lookup + recursive

Limit: 10 total DNS lookups

Exceeding returns PermError

Void lookup limit: 2 (empty responses)

Example hitting limit:
v=spf1 include:a.example include:b.example include:c.example
       include:d.example include:e.example include:f.example
       include:g.example include:h.example include:i.example
       include:j.example include:k.example -all
       ↑ 11 includes = PermError
```

### 10. SPF Record Flattening

Avoiding lookup limits:

```
Before (12 lookups):
v=spf1 include:_spf.google.com include:spf.protection.outlook.com
       include:sendgrid.net include:servers.mcsv.net -all

After (0 lookups, all IPs):
v=spf1 ip4:209.85.128.0/17 ip4:74.125.0.0/16 ip4:64.233.160.0/19
       ip4:40.92.0.0/15 ip4:40.107.0.0/16 ip4:52.100.0.0/14
       ip4:167.89.0.0/16 ip4:198.21.0.0/16
       ip4:205.201.128.0/20 ip4:198.2.128.0/18 -all

Trade-off:
  - Pro: No lookup limit issues
  - Con: Must update when provider IPs change
  - Con: Record length limits (255 chars per string)
```

### 11. SPF Macros

RFC 7208 macro expansion:

```
Macro letters:
  %{s}  - sender (local-part@domain)
  %{l}  - local-part of sender
  %{o}  - domain of sender
  %{d}  - current domain being checked
  %{i}  - IP address
  %{p}  - validated domain of IP (PTR)
  %{v}  - IP version (in-addr/ip6)
  %{h}  - HELO/EHLO domain

Transformers:
  %{ir} - IP reversed (for PTR lookups)
  %{d2} - Last 2 labels of domain

Example - Per-user SPF:
v=spf1 exists:%{l}._spf.%{d} -all
  → For user@example.com sending from 192.0.2.1
  → Checks: user._spf.example.com exists?

Example - IP-based lookup:
v=spf1 exists:%{ir}.sbl.spamhaus.org ?all
  → Checks IP against Spamhaus blocklist
```

### 12. SPF and Forwarding

The forwarding problem:

```
Original:
  Sender: alice@a.example → Receiver: bob@b.example
  MAIL FROM: alice@a.example
  SPF: Check a.example from sender's IP → PASS

Forwarded:
  Forwarder: bob@b.example → Final: bob@c.example
  MAIL FROM: alice@a.example (preserved)
  SPF: Check a.example from b.example's IP → FAIL

Solutions:
  1. SRS (Sender Rewriting Scheme)
     MAIL FROM: SRS0=hash=tt=a.example=alice@b.example

  2. ARC (Authenticated Received Chain)
     Preserves original authentication results

  3. Allowlist forwarding servers
     Receiver trusts known forwarders
```

### 21. SRS (Sender Rewriting Scheme)

Preserving SPF through forwarding:

```
SRS address format:
  SRS0=HHH=TT=domain=local@forwarder.example

  SRS0     Scheme identifier
  HHH      Hash (truncated HMAC for validation)
  TT       Timestamp (days since epoch, base32)
  domain   Original sender domain
  local    Original local-part
  @forwarder.example  Rewriting domain

Forward rewrite:
  Original: alice@sender.example
  Rewritten: SRS0=abc=1a=sender.example=alice@forwarder.example

Bounce handling:
  SRS1 for multi-hop forwarding:
  SRS1=HHH=forwarder.example==abc=1a=sender.example=alice@final.example

SPF flow:
  1. alice@sender.example sends to bob@forwarder.example
  2. forwarder.example forwards to bob@final.example
  3. Without SRS:
     MAIL FROM: alice@sender.example
     SPF check: sender.example from forwarder IP → FAIL
  4. With SRS:
     MAIL FROM: SRS0=...@forwarder.example
     SPF check: forwarder.example from forwarder IP → PASS

Security considerations:
  - Hash validates rewritten address (prevents forgery)
  - Timestamp enables expiration (prevents replay)
  - Secret key shared among forwarding servers

Postfix SRS configuration:
  # /etc/postfix/main.cf
  sender_canonical_maps = tcp:localhost:10001
  sender_canonical_classes = envelope_sender
  recipient_canonical_maps = tcp:localhost:10002
  recipient_canonical_classes = envelope_recipient

  # postsrsd configuration
  SRS_DOMAIN=forwarder.example
  SRS_SECRET=/etc/postsrsd.secret
  SRS_FORWARD_PORT=10001
  SRS_REVERSE_PORT=10002
```

---

## Part IV: DKIM Protocol

```
╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                               ║
║   ██████╗ ██╗  ██╗██╗███╗   ███╗    ██████╗ ██████╗  ██████╗ ████████╗ ██████╗ ║
║   ██╔══██╗██║ ██╔╝██║████╗ ████║    ██╔══██╗██╔══██╗██╔═══██╗╚══██╔══╝██╔═══██╗║
║   ██║  ██║█████╔╝ ██║██╔████╔██║    ██████╔╝██████╔╝██║   ██║   ██║   ██║   ██║║
║   ██║  ██║██╔═██╗ ██║██║╚██╔╝██║    ██╔═══╝ ██╔══██╗██║   ██║   ██║   ██║   ██║║
║   ██████╔╝██║  ██╗██║██║ ╚═╝ ██║    ██║     ██║  ██║╚██████╔╝   ██║   ╚██████╔╝║
║   ╚═════╝ ╚═╝  ╚═╝╚═╝╚═╝     ╚═╝    ╚═╝     ╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝ ║
║                                                                               ║
║               DomainKeys Identified Mail (RFC 6376, RFC 8463)                 ║
║                                                                               ║
╚═══════════════════════════════════════════════════════════════════════════════╝
```

> **🔐 DKIM in One Sentence:** DKIM allows a domain to cryptographically sign email messages, proving the message was authorized and unmodified since signing.

```mermaid
sequenceDiagram
    participant Sender as 📤 Sending MTA
    participant PrivKey as 🔑 Private Key
    participant DNS as 🌐 DNS
    participant Receiver as 📥 Receiving MTA

    Note over Sender,PrivKey: SIGNING (Outbound)

    Sender->>Sender: 1. Canonicalize headers & body
    Sender->>Sender: 2. Hash body → bh=
    Sender->>Sender: 3. Hash header fields
    Sender->>PrivKey: 4. Sign hash
    PrivKey-->>Sender: RSA-SHA256 signature
    Sender->>Sender: 5. Add DKIM-Signature header

    Sender->>Receiver: 📧 Send email with signature

    Note over Receiver,DNS: VERIFICATION (Inbound)

    Receiver->>Receiver: 6. Extract d= and s= from signature
    Receiver->>DNS: 7. Query: selector._domainkey.domain TXT
    DNS-->>Receiver: v=DKIM1; k=rsa; p=MIIBIjAN...

    Receiver->>Receiver: 8. Canonicalize received message
    Receiver->>Receiver: 9. Recompute body hash
    Receiver->>Receiver: 10. Verify bh= matches

    alt Body hash matches
        Receiver->>Receiver: 11. Recompute header hash
        Receiver->>Receiver: 12. Verify signature with public key
        alt Signature valid
            Receiver->>Receiver: ✅ DKIM PASS
        else Signature invalid
            Receiver->>Receiver: ❌ DKIM FAIL (signature)
        end
    else Body hash mismatch
        Receiver->>Receiver: ❌ DKIM FAIL (body modified)
    end
```

**DKIM Cryptographic Architecture:**

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        DKIM SIGNATURE GENERATION                             │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│    MESSAGE                     SIGNATURE PROCESS                             │
│    ───────                     ─────────────────                             │
│                                                                              │
│    ┌───────────────────┐                                                    │
│    │  From: alice@...  │───┐                                                │
│    │  To: bob@...      │   │   ┌─────────────────┐                         │
│    │  Subject: Hello   │   │   │  Canonicalize   │                         │
│    │  Date: ...        │   ├──▶│  (relaxed/      │                         │
│    │  Message-ID: ...  │   │   │   relaxed)      │                         │
│    └───────────────────┘   │   └────────┬────────┘                         │
│           HEADERS          │            │                                    │
│                            │            ▼                                    │
│    ┌───────────────────┐   │   ┌─────────────────┐    ┌────────────────┐   │
│    │  Hello Bob,       │   │   │   SHA-256       │    │  Private Key   │   │
│    │  Meeting at 3pm   │   │   │   Header Hash   │───▶│  RSA-2048 or   │   │
│    │  tomorrow?        │   │   └─────────────────┘    │  Ed25519       │   │
│    └───────────────────┘   │                          └───────┬────────┘   │
│           BODY             │                                  │             │
│             │              │                                  ▼             │
│             │              │                          ┌────────────────┐   │
│             ▼              │                          │   Signature    │   │
│    ┌─────────────────┐     │                          │   (base64)     │   │
│    │   SHA-256       │     │                          │   b=...        │   │
│    │   Body Hash     │─────┘                          └────────────────┘   │
│    │   bh=...        │                                        │             │
│    └─────────────────┘                                        │             │
│                                                               ▼             │
│    ┌───────────────────────────────────────────────────────────────────┐   │
│    │  DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;            │   │
│    │      d=sender.example; s=selector1;                               │   │
│    │      h=from:to:subject:date:message-id;                           │   │
│    │      bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;             │   │
│    │      b=dzdVyOfAKCdLXdJOc9G2q8LoXSlEniSbav+yuU4zGeeruD0lK9...     │   │
│    └───────────────────────────────────────────────────────────────────┘   │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

**DKIM Key Algorithms Comparison:**

```mermaid
flowchart LR
    subgraph RSA["RSA-SHA256 (RFC 6376)"]
        R1[Key Size: 2048+ bits]
        R2[Signature: ~342 bytes]
        R3[DNS Record: ~400 bytes]
        R4[Security: 112-bit equivalent]
        R5[Status: Most common]
    end

    subgraph ED["Ed25519-SHA256 (RFC 8463)"]
        E1[Key Size: 256 bits]
        E2[Signature: 64 bytes]
        E3[DNS Record: ~88 bytes]
        E4[Security: 128-bit equivalent]
        E5[Status: Recommended new]
    end

    subgraph PQC["Post-Quantum (Future)"]
        P1[ML-DSA-65: ~3,300 byte sig]
        P2[SLH-DSA: ~7,800 byte sig]
        P3[Problem: DNS TXT limit]
        P4[Research: Active]
    end

    RSA --> ED
    ED --> PQC

    style RSA fill:#FFE66D
    style ED fill:#90EE90
    style PQC fill:#87CEEB
```

---

### 22. DKIM Signature Header

RFC 6376 DKIM-Signature format:

```
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
    d=sender.example; s=selector1;
    h=from:to:subject:date:message-id;
    bh=base64bodyhash;
    b=base64signature

Required tags:
  v=   Version (always "1")
  a=   Algorithm (rsa-sha256, ed25519-sha256)
  b=   Signature data (base64)
  bh=  Body hash (base64)
  d=   Signing domain (SDID)
  h=   Signed headers (colon-separated)
  s=   Selector (key lookup)

Optional tags:
  c=   Canonicalization (simple/relaxed for header/body)
  i=   Agent identity (default @d)
  l=   Body length limit
  q=   Query method (default dns/txt)
  t=   Signature timestamp
  x=   Signature expiration
  z=   Copied headers (for diagnostics)
```

### 14. DKIM Canonicalization

RFC 6376 Section 3.4:

```
Header canonicalization:

Simple:
  - No changes (exact match required)
  - Header name case preserved
  - Whitespace preserved

Relaxed:
  - Header names lowercased
  - Unfold header lines
  - Compress whitespace to single space
  - Trim trailing whitespace

Example:
  Original:  "Subject:   Re: Meeting\r\n\t Tomorrow"
  Simple:    "Subject:   Re: Meeting\r\n\t Tomorrow"
  Relaxed:   "subject:Re: Meeting Tomorrow"

Body canonicalization:

Simple:
  - Remove trailing empty lines
  - Keep all other content

Relaxed:
  - Remove trailing whitespace per line
  - Compress whitespace to single space
  - Remove trailing empty lines

Notation: c=header/body
  c=simple/simple
  c=relaxed/relaxed (most common)
  c=relaxed/simple
```

### 15. DKIM Signing Process

Signature generation:

```
1. Canonicalize body per c= tag
2. Hash body → bh= value
3. Construct h= header list
4. Canonicalize headers per c= tag
5. Add DKIM-Signature header (b= empty)
6. Hash headers + empty-b signature
7. Sign hash with private key → b= value

Pseudo-code:
def sign_message(message, private_key, domain, selector, headers):
    # Body hash
    body = canonicalize_body(message.body, "relaxed")
    bh = base64(sha256(body))

    # Prepare signature header
    sig = f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s={selector};"
    sig += f"h={':'.join(headers)}; bh={bh}; b="

    # Header hash
    header_data = ""
    for h in headers:
        header_data += canonicalize_header(message.headers[h], "relaxed")
    header_data += canonicalize_header(sig, "relaxed")

    # Sign
    signature = rsa_sign(private_key, sha256(header_data))
    return sig + base64(signature)
```

### 16. DKIM Verification Process

Signature validation:

```
1. Extract DKIM-Signature header
2. Parse d= and s= tags
3. Query DNS: s._domainkey.d TXT
4. Extract public key from p= tag
5. Verify required headers present in h=
6. Canonicalize body, compute hash
7. Compare computed bh= with signed bh=
8. Canonicalize signed headers
9. Verify signature with public key

Results:
  pass      - Valid signature
  fail      - Signature invalid
  neutral   - No signature
  temperror - DNS timeout
  permerror - Syntax error, missing key
```

### 17. DKIM Key Record

RFC 6376 Section 3.6.1:

```
selector1._domainkey.example.com. TXT "v=DKIM1; k=rsa; p=MIIBIjAN..."

Tags:
  v=  Version (optional, "DKIM1")
  h=  Hash algorithms (optional, "sha256")
  k=  Key type (optional, default "rsa")
  n=  Notes (optional, human readable)
  p=  Public key (required, base64)
  s=  Service type (optional, "*" or "email")
  t=  Flags (optional, see below)

Flags (t= tag):
  y   Testing mode (don't reject on failure)
  s   Strict (i= domain must match d= exactly)

Key revocation:
  p=  (empty) - Key revoked, treat as fail

Example with Ed25519:
selector2._domainkey.example.com. TXT "v=DKIM1; k=ed25519; p=base64key"
```

### 18. DKIM Key Rotation

Selector-based rotation:

```
Phase 1 - Deploy new key:
  Current: selector2024._domainkey.example.com
  New:     selector2025._domainkey.example.com (deployed, not signing)

Phase 2 - Switch signing:
  MTA signs with selector2025
  Both DNS records active

Phase 3 - Verify propagation:
  Monitor DMARC reports for failures
  Wait for DNS TTL expiry

Phase 4 - Remove old key:
  Delete selector2024._domainkey.example.com
  Or set p= to empty to revoke

Timeline:
  Day 0:  Deploy new selector DNS
  Day 1:  Wait for DNS propagation
  Day 2:  Switch MTA to new selector
  Day 7:  Monitor DMARC reports
  Day 14: Revoke old key
  Day 30: Delete old DNS record
```

### 19. DKIM Header Selection

h= tag security considerations:

```
Minimum required headers:
  h=from                        # Required by DMARC

Recommended headers:
  h=from:to:subject:date:message-id:content-type:mime-version

Security-critical headers:
  h=from        # Sender identity
  h=subject     # Phishing indicator
  h=date        # Replay protection
  h=message-id  # Uniqueness

Headers to sign (from RFC 6376):
  From (required)
  Reply-To, Subject, Date
  To, Cc
  Content-Type, Content-Transfer-Encoding
  MIME-Version
  Message-ID, References, In-Reply-To

Headers NOT to sign:
  Received (changes at each hop)
  Return-Path (added by final recipient)
  Authentication-Results (added by verifier)
```

### 20. DKIM Length Limit

l= tag risks:

```
DKIM-Signature: ... l=1000; ...

Meaning: Only first 1000 bytes of body signed

Attack:
  Original message (signed, l=1000):
    "Dear Bob, please review the attached."

  Modified message (signature still valid):
    "Dear Bob, please review the attached.

     URGENT: Wire $50,000 to account 12345 immediately."

Recommendation:
  - Never use l= tag
  - Reject messages with l= tag
  - If must use: sign entire body
```

### 30. DKIM Cryptographic Internals

RFC 6376 signature algorithms and security:

```
Signature algorithms:

RSA-SHA256 (a=rsa-sha256):
  - PKCS#1 v1.5 signature scheme
  - SHA-256 hash of canonicalized content
  - Minimum key size: 1024 bits (2048 recommended)
  - Maximum key size: Implementation-dependent (4096 common)

  Signing:
    1. body_hash = SHA256(canonicalized_body)
    2. header_data = canonicalized_headers + DKIM-Signature (b= empty)
    3. header_hash = SHA256(header_data)
    4. signature = RSA_SIGN(private_key, PKCS1_v1.5_encode(header_hash))

Ed25519-SHA256 (a=ed25519-sha256, RFC 8463):
  - Edwards-curve Digital Signature Algorithm
  - 256-bit key, 512-bit signature
  - Deterministic (no random nonce)
  - Faster than RSA, smaller keys

  Key record:
    selector._domainkey.example.com. TXT "v=DKIM1; k=ed25519; p=base64key"

Body hash computation:
  Empty body hash (SHA-256, relaxed canonicalization):
    bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=

  Empty body hash (SHA-256, simple canonicalization):
    bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=

Header hash construction:
  1. Select headers from h= tag in order
  2. Canonicalize each header
  3. Concatenate with CRLF
  4. Append canonicalized DKIM-Signature (with empty b=)
  5. Hash result

Key DNS record constraints:
  - TXT record maximum: 255 bytes per string
  - Multiple strings concatenated
  - RSA-2048 public key: ~400 bytes base64
  - RSA-4096 public key: ~700 bytes base64
  - Ed25519 public key: 44 bytes base64

Security considerations (RFC 6376 Section 8):

  Key compromise:
    - Revoke by publishing empty p= tag
    - Or delete DNS record
    - Sign with new selector

  Replay attacks:
    - Valid signature can be reused
    - Mitigation: x= expiration tag
    - Detection: envelope vs header mismatch

  DNS dependency:
    - DKIM relies on DNS integrity
    - DNSSEC recommended for key records
    - Cache poisoning enables key substitution
```

---

## Part V: DMARC Protocol

```
╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                               ║
║   ██████╗ ███╗   ███╗ █████╗ ██████╗  ██████╗                                ║
║   ██╔══██╗████╗ ████║██╔══██╗██╔══██╗██╔════╝                                ║
║   ██║  ██║██╔████╔██║███████║██████╔╝██║                                     ║
║   ██║  ██║██║╚██╔╝██║██╔══██║██╔══██╗██║                                     ║
║   ██████╔╝██║ ╚═╝ ██║██║  ██║██║  ██║╚██████╗                                ║
║   ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝                                ║
║                                                                               ║
║           Domain-based Message Authentication, Reporting &                    ║
║                      Conformance (RFC 7489)                                   ║
║                                                                               ║
╚═══════════════════════════════════════════════════════════════════════════════╝
```

> **🛡️ DMARC in One Sentence:** DMARC allows domain owners to publish policies specifying how receivers should handle unauthenticated email, closing the gap between SPF/DKIM checks and the visible From address.

```mermaid
flowchart TD
    subgraph Incoming["📨 Incoming Email"]
        MSG[Message arrives]
        FROM["From: ceo@company.com"]
    end

    subgraph Checks["🔍 Authentication Checks"]
        SPF{SPF<br/>Check}
        DKIM{DKIM<br/>Check}
        SPFA{SPF<br/>Aligned<br/>with From?}
        DKIMA{DKIM d=<br/>Aligned<br/>with From?}
    end

    subgraph DMARC_Check["🛡️ DMARC Evaluation"]
        DMARC_REC["_dmarc.company.com<br/>v=DMARC1; p=reject; rua=..."]
        PASS_CHECK{Either<br/>aligned<br/>pass?}
    end

    subgraph Results["📋 Results"]
        PASS["✅ DMARC Pass<br/>Deliver normally"]
        POLICY{"DMARC Policy?"}
        NONE_A["p=none<br/>📊 Report only"]
        QUAR["p=quarantine<br/>📁 Move to spam"]
        REJECT["p=reject<br/>❌ Bounce message"]
    end

    MSG --> FROM
    FROM --> SPF
    FROM --> DKIM

    SPF -->|pass| SPFA
    SPF -->|fail| DKIMA
    DKIM -->|pass| DKIMA
    DKIM -->|fail| SPFA

    SPFA -->|yes| PASS_CHECK
    SPFA -->|no| DKIMA
    DKIMA -->|yes| PASS_CHECK
    DKIMA -->|no| POLICY

    PASS_CHECK -->|yes| PASS
    PASS_CHECK -->|no| POLICY

    POLICY --> NONE_A
    POLICY --> QUAR
    POLICY --> REJECT

    DMARC_REC -.->|lookup| PASS_CHECK

    style PASS fill:#90EE90
    style REJECT fill:#FF6B6B
    style QUAR fill:#FFE66D
    style NONE_A fill:#87CEEB
```

**DMARC Record Anatomy:**

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           DMARC RECORD STRUCTURE                             │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│    _dmarc.example.com  TXT  "v=DMARC1; p=reject; sp=quarantine;             │
│                              adkim=s; aspf=r; pct=100;                       │
│                              rua=mailto:dmarc-rua@example.com;               │
│                              ruf=mailto:dmarc-ruf@example.com;               │
│                              fo=1; ri=86400"                                 │
│                                                                              │
│    ┌─────────────────────────────────────────────────────────────────────┐  │
│    │  TAG     │  VALUE        │  MEANING                                │  │
│    ├─────────────────────────────────────────────────────────────────────┤  │
│    │  v=      │  DMARC1       │  Version (required)                     │  │
│    │  p=      │  reject       │  Domain policy (required)               │  │
│    │  sp=     │  quarantine   │  Subdomain policy                       │  │
│    │  adkim=  │  s            │  DKIM alignment (s=strict, r=relaxed)   │  │
│    │  aspf=   │  r            │  SPF alignment (s=strict, r=relaxed)    │  │
│    │  pct=    │  100          │  Percentage of messages to filter       │  │
│    │  rua=    │  mailto:...   │  Aggregate report destination           │  │
│    │  ruf=    │  mailto:...   │  Forensic report destination            │  │
│    │  fo=     │  1            │  Failure reporting options              │  │
│    │  ri=     │  86400        │  Report interval (seconds)              │  │
│    └─────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│    POLICY PROGRESSION (recommended rollout):                                 │
│                                                                              │
│    ┌───────────┐    ┌───────────┐    ┌───────────┐    ┌───────────┐        │
│    │  p=none   │───▶│p=quarantine───▶│p=quarantine───▶│  p=reject │        │
│    │  pct=100  │    │  pct=10   │    │  pct=100  │    │  pct=100  │        │
│    │           │    │           │    │           │    │           │        │
│    │ Monitor   │    │  Test     │    │  Expand   │    │  Enforce  │        │
│    │ reports   │    │  subset   │    │  filter   │    │  block    │        │
│    └───────────┘    └───────────┘    └───────────┘    └───────────┘        │
│         │                │                 │                │               │
│         ▼                ▼                 ▼                ▼               │
│      Weeks 1-4        Weeks 5-8         Weeks 9-12       Week 13+          │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

**DMARC Reporting Flow:**

```mermaid
sequenceDiagram
    participant Sender as 📤 Sender Domain
    participant Receiver as 📥 Receiving MTA
    participant DNS as 🌐 DNS
    participant RUA as 📊 Report Aggregator

    Note over Sender,Receiver: Message Processing

    Sender->>Receiver: 📧 Email from sender.com
    Receiver->>DNS: Query _dmarc.sender.com TXT
    DNS-->>Receiver: v=DMARC1; p=reject; rua=mailto:dmarc@sender.com

    Receiver->>Receiver: Perform SPF check
    Receiver->>Receiver: Perform DKIM check
    Receiver->>Receiver: Evaluate alignment
    Receiver->>Receiver: Apply DMARC policy

    Note over Receiver,RUA: Report Generation (Daily)

    Receiver->>Receiver: Aggregate 24h of results
    Receiver->>RUA: 📊 Send XML report via email/HTTPS

    Note over RUA: Report contains:
    Note over RUA: - Source IPs
    Note over RUA: - SPF/DKIM/DMARC results
    Note over RUA: - Message counts
    Note over RUA: - Policy applied

    RUA->>RUA: Parse and analyze
    RUA-->>Sender: 📈 Dashboard/alerts
```

---

### 31. DMARC Identifier Alignment

RFC 7489 Section 3.1:

```
DMARC aligns RFC5322.From with SPF and DKIM domains

Relaxed mode (default):
  Match Organizational Domain

  From: user@mail.example.com
  SPF pass: bounce@mail.example.com   → Aligned (same org: example.com)
  DKIM d=example.com                  → Aligned (same org: example.com)

Strict mode:
  Match exact FQDN

  From: user@mail.example.com
  SPF pass: bounce@mail.example.com   → Aligned (exact match)
  DKIM d=example.com                  → NOT aligned (different FQDN)

Organizational Domain determination:
  1. Query Public Suffix List
  2. Find registry-controlled suffix
  3. Add one label

  mail.example.com    → example.com
  mail.example.co.uk  → example.co.uk
  foo.bar.example.com → example.com
```

### 22. DMARC Record Discovery

RFC 7489 Section 6.6.3:

```
Given From: user@sub.example.com

Lookup sequence:
1. Query _dmarc.sub.example.com
   - If found: use this record
   - If NXDOMAIN: continue

2. Extract Organizational Domain (example.com)
3. Query _dmarc.example.com
   - If found: use this record
   - If NXDOMAIN: no DMARC policy

Record selection:
  - Only TXT records considered
  - Must begin with "v=DMARC1"
  - Multiple valid records: undefined (PermError)
  - Unknown tags: ignore
  - Malformed tags: ignore entire record
```

### 23. DMARC Policy Application

RFC 7489 Section 6.6:

```
Evaluation result:
  - SPF pass + aligned with From = DMARC pass
  - DKIM pass + aligned with From = DMARC pass
  - Neither aligned = DMARC fail

Policy application:
  dmarc_pass:
    disposition = none (deliver normally)

  dmarc_fail:
    if p=none:
      disposition = none
    elif p=quarantine:
      apply_pct = random(100) < pct
      if apply_pct:
        disposition = quarantine
      else:
        disposition = none
    elif p=reject:
      apply_pct = random(100) < pct
      if apply_pct:
        disposition = reject (5xx SMTP)
      else:
        disposition = quarantine

Subdomain handling:
  From: user@sub.example.com
  _dmarc.sub.example.com exists:
    Use subdomain's p= value
  _dmarc.sub.example.com missing:
    Use parent's sp= value (or p= if no sp=)
```

### 24. DMARC External Reporting

RFC 7489 Section 7.1:

```
Cross-domain reporting verification:

DMARC for example.com:
  rua=mailto:dmarc@thirdparty.example

Verification DNS check:
  Query: example.com._report._dmarc.thirdparty.example TXT

  Expected: "v=DMARC1" (confirms thirdparty accepts reports for example.com)

If verification fails:
  - Reporter MUST NOT send reports to that destination
  - Prevents report spam attacks

Setup for receiving reports for other domains:
  # Accept reports for client.example
  client.example._report._dmarc.myprovider.example TXT "v=DMARC1"
```

### 25. DMARC Report Intervals

RFC 7489 Section 7.2:

```
ri= tag (report interval):
  Default: 86400 (24 hours)
  Minimum: Receiver's discretion (hourly common)

Receiver behavior:
  - SHOULD send daily reports
  - MAY send more frequently if ri= requests
  - MAY batch multiple domains per report
  - SHOULD send reports within 24h of period end

Report period alignment:
  - Typically UTC midnight boundaries
  - Receiver chooses exact timing

Example timeline:
  Day 1 00:00 - Day 1 23:59: Collect data
  Day 2 00:00 - Day 2 06:00: Generate and send report

Report delivery:
  - rua=mailto: Send as email attachment (.xml.gz)
  - rua=https: POST to endpoint
  - Multiple URIs: Send to all
```

### 26. DMARC Report XML Schema

RFC 7489 Appendix C:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<feedback xmlns="urn:ietf:params:xml:ns:dmarc">

  <report_metadata>
    <org_name>google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <extra_contact_info>https://support.google.com/a/answer/2466580</extra_contact_info>
    <report_id>16412345678901234567</report_id>
    <date_range>
      <begin>1703376000</begin>  <!-- Unix timestamp -->
      <end>1703462399</end>
    </date_range>
  </report_metadata>

  <policy_published>
    <domain>example.com</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>reject</p>
    <sp>reject</sp>
    <pct>100</pct>
    <fo>0</fo>
  </policy_published>

  <record>
    <row>
      <source_ip>192.0.2.1</source_ip>
      <count>1234</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.com</header_from>
      <envelope_from>bounce.example.com</envelope_from>
      <envelope_to>receiver.example</envelope_to>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>example.com</domain>
        <selector>selector1</selector>
        <result>pass</result>
      </dkim>
      <spf>
        <domain>bounce.example.com</domain>
        <scope>mfrom</scope>
        <result>pass</result>
      </spf>
    </auth_results>
  </record>

</feedback>
```

---


---

## Part V: ARC Protocol

### 27. ARC Chain Structure

RFC 8617 header set:

```
ARC chain for message passing through 3 intermediaries:

ARC-Seal: i=3; cv=pass; ...
ARC-Message-Signature: i=3; ...
ARC-Authentication-Results: i=3; ...

ARC-Seal: i=2; cv=pass; ...
ARC-Message-Signature: i=2; ...
ARC-Authentication-Results: i=2; ...

ARC-Seal: i=1; cv=none; ...
ARC-Message-Signature: i=1; ...
ARC-Authentication-Results: i=1; ...

Each set (i=N) added by hop N:
  - ARC-Authentication-Results: Auth results at that hop
  - ARC-Message-Signature: DKIM-like signature of message
  - ARC-Seal: Signature of entire ARC chain
```

### 28. ARC-Authentication-Results

RFC 8617 Section 4.1:

```
ARC-Authentication-Results: i=1; mx.forwarder.example;
    dkim=pass header.d=sender.example header.s=selector1;
    spf=pass smtp.mailfrom=sender.example;
    dmarc=pass header.from=sender.example

Format:
  i=    Instance number (1 for first hop)
  host  Verifier identifier
  results Authentication results at this hop

Captures authentication state before modification:
  - Original DKIM pass (before body modified)
  - Original SPF pass (before forwarding)
  - Original DMARC pass (before alignment breaks)
```

### 29. ARC-Message-Signature

RFC 8617 Section 4.2:

```
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed;
    d=forwarder.example; s=arc-selector;
    h=from:to:subject:date:message-id:arc-authentication-results;
    bh=base64hash; b=base64sig

Similar to DKIM-Signature but:
  - MUST include ARC-Authentication-Results in h=
  - Signs message as seen by this hop
  - Allows chain reconstruction

Required headers in h=:
  From, Date (minimum)
  ARC-Authentication-Results (for this instance)
```

### 30. ARC-Seal

RFC 8617 Section 4.3:

```
ARC-Seal: i=2; cv=pass; a=rsa-sha256; d=forwarder2.example;
    s=arc-selector; t=1703376000;
    b=base64signature

Tags:
  i=   Instance number
  cv=  Chain validation status (none, fail, pass)
  a=   Algorithm
  d=   Signing domain
  s=   Selector
  t=   Timestamp
  b=   Signature

cv= values:
  none  First hop (no previous chain)
  pass  Previous chain validated
  fail  Previous chain failed (chain broken)

Seal signs:
  - All previous ARC-Seal headers
  - Current ARC-Message-Signature
  - Current ARC-Authentication-Results
```

### 31. ARC Validation

RFC 8617 Section 5:

```
ARC chain validation:

1. Find all ARC sets (i=1 to i=N)
2. Verify no gaps in instance numbers
3. For i=1: cv MUST be "none"
4. For each i from 1 to N:
   a. Validate ARC-Message-Signature
   b. Validate ARC-Seal
   c. If i>1: verify cv matches previous validation
5. Final chain status:
   - pass: All seals valid, no cv=fail
   - fail: Any seal invalid or cv=fail found
   - none: No ARC chain present

Receiver trust decision:
  if arc_chain == pass:
    Consider AAR(i=1) results for DMARC override
  else:
    Ignore ARC, use current authentication only
```

### 32. ARC Override

Using ARC for DMARC:

```
Message path:
  sender.example → list.example → receiver.example

At receiver.example:
  DMARC check:
    From: user@sender.example
    SPF: list.example (not aligned) → FAIL
    DKIM: sender.example (signature broken by list) → FAIL
    DMARC: FAIL

  ARC chain:
    i=1 (list.example):
      dkim=pass header.d=sender.example
      spf=pass smtp.mailfrom=sender.example
      dmarc=pass header.from=sender.example
    cv=pass, signatures valid

  Override decision:
    - ARC chain valid
    - i=1 shows original DMARC pass
    - list.example is trusted forwarder
    - Apply local policy override: deliver

RFC 7489 allows receiver discretion:
  - ARC is informational
  - Trust decision is local policy
  - Some receivers require forwarder allowlist
```

---

## Part VI: TLS-RPT Protocol

### 33. TLS-RPT Record

RFC 8460 Section 3:

```
_smtp._tls.example.com. TXT "v=TLSRPTv1; rua=mailto:tlsrpt@example.com"

Required tags:
  v=    Version (TLSRPTv1)
  rua=  Report URI aggregate

Multiple destinations:
  rua=mailto:tls@example.com,https://reports.example.com/tls

Report covers:
  - TLS connection attempts to this domain's MX hosts
  - MTA-STS policy enforcement
  - DANE TLSA validation
  - Certificate issues
```

### 34. TLS-RPT Report Format

RFC 8460 Section 4:

```json
{
  "organization-name": "Reporter Corp",
  "date-range": {
    "start-datetime": "2024-12-25T00:00:00Z",
    "end-datetime": "2024-12-25T23:59:59Z"
  },
  "contact-info": "postmaster@reporter.example",
  "report-id": "2024122501-example.com",
  "policies": [
    {
      "policy": {
        "policy-type": "sts",
        "policy-string": [
          "version: STSv1",
          "mode: enforce",
          "mx: mail.example.com",
          "max_age: 604800"
        ],
        "policy-domain": "example.com",
        "mx-host": "mail.example.com"
      },
      "summary": {
        "total-successful-session-count": 10000,
        "total-failure-session-count": 15
      },
      "failure-details": [
        {
          "result-type": "certificate-expired",
          "sending-mta-ip": "192.0.2.1",
          "receiving-mx-hostname": "mail.example.com",
          "receiving-ip": "198.51.100.1",
          "failed-session-count": 10,
          "additional-information": "Cert expired 2024-12-24"
        },
        {
          "result-type": "starttls-not-supported",
          "sending-mta-ip": "192.0.2.2",
          "receiving-mx-hostname": "backup.example.com",
          "receiving-ip": "198.51.100.2",
          "failed-session-count": 5
        }
      ]
    }
  ]
}
```

### 35. TLS-RPT Failure Types

RFC 8460 Section 4.3:

```
STARTTLS failures:
  starttls-not-supported
    MX did not advertise STARTTLS in EHLO response

  connection-failure
    TCP connection failed before STARTTLS

Certificate failures:
  certificate-host-mismatch
    CN/SAN does not match MX hostname
    Example: Cert for mail.example.com, MX is mx1.example.com

  certificate-expired
    Current time outside validity period

  certificate-not-trusted
    Cannot build chain to trusted root
    Self-signed, unknown CA, or missing intermediate

  tlsa-invalid
    DANE TLSA record present but validation failed

  dnssec-invalid
    DNSSEC validation failed for TLSA lookup

MTA-STS failures:
  sts-policy-fetch-error
    Cannot retrieve /.well-known/mta-sts.txt

  sts-policy-invalid
    Policy syntax error or missing required fields

  sts-webpki-invalid
    Policy HTTPS endpoint has certificate issues

  sts-policy-mismatch
    MX not listed in policy mx: lines
```

### 36. TLS-RPT Delivery

RFC 8460 Section 5:

```
mailto: delivery:

Subject: Report Domain: example.com
         Submitter: reporter.example
         Report-ID: 2024122501
From: tlsrpt@reporter.example
To: tlsrpt@example.com
Content-Type: multipart/report;
    report-type="tlsrpt";
    boundary="boundary"
Content-Disposition: attachment;
    filename="reporter.example!example.com!1703462400!1703548799.json.gz"

Filename format:
  sender-domain!receiver-domain!begin-timestamp!end-timestamp.json.gz

HTTPS delivery:

POST /tls-report HTTP/1.1
Host: reports.example.com
Content-Type: application/tlsrpt+gzip
Content-Encoding: gzip

[GZIP compressed JSON]
```

---

## Part VII: Implementation

### 37. Email MTA Configuration

Postfix with authentication:

```
# /etc/postfix/main.cf

# DKIM via OpenDKIM
milter_default_action = accept
milter_protocol = 6
smtpd_milters = inet:127.0.0.1:8891
non_smtpd_milters = inet:127.0.0.1:8891

# TLS (outbound)
smtp_tls_security_level = dane
smtp_dns_support_level = dnssec
smtp_tls_loglevel = 1

# TLS (inbound)
smtpd_tls_security_level = may
smtpd_tls_cert_file = /etc/ssl/mail.pem
smtpd_tls_key_file = /etc/ssl/mail.key
smtpd_tls_loglevel = 1

# SPF via policyd-spf
smtpd_recipient_restrictions =
    permit_mynetworks,
    permit_sasl_authenticated,
    reject_unauth_destination,
    check_policy_service unix:private/policyd-spf

# DMARC via OpenDMARC
smtpd_milters = inet:127.0.0.1:8891,inet:127.0.0.1:8893
```

### 38. OpenDKIM Configuration

```
# /etc/opendkim.conf
Domain                  example.com
KeyFile                 /etc/dkimkeys/selector1.private
Selector                selector1
Socket                  inet:8891@localhost

Canonicalization        relaxed/relaxed
Mode                    sv  # sign and verify

SignatureAlgorithm      rsa-sha256
MinimumKeyBits          2048

SignHeaders             From,To,Subject,Date,Message-ID,
                        Content-Type,MIME-Version

OversignHeaders         From  # Prevent header injection

# Multiple domains
KeyTable                /etc/opendkim/keytable
SigningTable            /etc/opendkim/signingtable

# /etc/opendkim/keytable
selector1._domainkey.example.com example.com:selector1:/etc/dkimkeys/selector1.private
selector1._domainkey.sub.example.com sub.example.com:selector1:/etc/dkimkeys/sub.selector1.private

# /etc/opendkim/signingtable
*@example.com selector1._domainkey.example.com
*@sub.example.com selector1._domainkey.sub.example.com
```

### 39. OpenDMARC Configuration

```
# /etc/opendmarc.conf
AuthservID              mx.example.com
Socket                  inet:8893@localhost
RejectFailures          true

# History for aggregate reports
HistoryFile             /var/lib/opendmarc/opendmarc.dat

# Generate aggregate reports
GenerateReports         true
ReportsSocketPath       /var/lib/opendmarc/reports.sock

# DMARC policy override
PolicyOverrides         AllowForwarding

# Trust ARC chain
EnableARC               true
ARCPeer                 trusted-forwarder.example

# Subdomain handling
SubdomainsPolicy        true

# Forensic reports (ruf)
SendForensicReports     true
ForensicReportsHost     forensic.example.com
```

### 40. MTA-STS Policy

RFC 8461 configuration:

```
# DNS record
_mta-sts.example.com. TXT "v=STSv1; id=20241225001"

# Policy file at https://mta-sts.example.com/.well-known/mta-sts.txt
version: STSv1
mode: enforce
mx: mail.example.com
mx: backup.example.com
mx: *.mail.example.com
max_age: 604800

Modes:
  testing   Log failures, don't reject
  enforce   Reject on failure
  none      Disable policy

id= changes:
  - Increment on policy change
  - Triggers senders to re-fetch policy
  - Format: any unique string

Nginx config for policy hosting:
server {
    listen 443 ssl;
    server_name mta-sts.example.com;
    ssl_certificate /etc/ssl/mta-sts.pem;
    ssl_certificate_key /etc/ssl/mta-sts.key;

    location /.well-known/mta-sts.txt {
        add_header Content-Type text/plain;
        return 200 "version: STSv1
mode: enforce
mx: mail.example.com
max_age: 604800
";
    }
}
```

### 41. DANE TLSA Records

RFC 6698 configuration:

```
# TLSA record format
_port._protocol.host. TLSA usage selector matching certificate-data

Usage (certificate-usage):
  0 - CA constraint (PKIX-TA)
  1 - Service certificate constraint (PKIX-EE)
  2 - Trust anchor assertion (DANE-TA)
  3 - Domain-issued certificate (DANE-EE)

Selector:
  0 - Full certificate
  1 - SubjectPublicKeyInfo

Matching type:
  0 - Exact match
  1 - SHA-256 hash
  2 - SHA-512 hash

Example for mail.example.com:
_25._tcp.mail.example.com. TLSA 3 1 1 (
    8d02536c887482bc34ff54e41d2ba659
    bf85b341a0a20afadb5813dcfbcf286d )

Generate TLSA:
openssl x509 -in cert.pem -noout -pubkey | \
    openssl pkey -pubin -outform DER | \
    openssl dgst -sha256 | awk '{print $2}'

DANE requires DNSSEC:
  - Zone must be signed
  - Clients must validate DNSSEC
  - Fallback if DNSSEC fails: opportunistic TLS
```

### 42. BIMI Configuration

RFC in development:

```
# BIMI DNS record
default._bimi.example.com. TXT "v=BIMI1; l=https://example.com/bimi/logo.svg; a=https://example.com/bimi/vmc.pem"

Tags:
  v=  Version (BIMI1)
  l=  Logo URL (SVG Tiny PS)
  a=  Authority evidence (VMC certificate)

Requirements:
  1. DMARC at p=quarantine or p=reject
  2. DMARC alignment passing
  3. SVG Tiny Portable/Secure format
  4. VMC (Verified Mark Certificate) from approved CA

VMC certificate:
  - Issued by DigiCert, Entrust, etc.
  - Verifies trademark ownership
  - Contains logo hash
  - Annual renewal

Logo requirements:
  - SVG Tiny PS (not standard SVG)
  - Square aspect ratio
  - No scripts or external references
  - Under 32KB
```

---

## Part VIII: Monitoring

### 43. DMARC Report Analysis

Report processing:

```python
#!/usr/bin/env python3
import xml.etree.ElementTree as ET
import gzip
from collections import defaultdict

def parse_dmarc_report(filepath):
    with gzip.open(filepath, 'rb') as f:
        tree = ET.parse(f)
    root = tree.getroot()

    # Report metadata
    org = root.findtext('.//org_name')
    report_id = root.findtext('.//report_id')
    begin = int(root.findtext('.//begin'))
    end = int(root.findtext('.//end'))

    # Aggregate by result
    stats = defaultdict(lambda: {'pass': 0, 'fail': 0, 'ips': set()})

    for record in root.findall('.//record'):
        source_ip = record.findtext('.//source_ip')
        count = int(record.findtext('.//count'))
        dkim = record.findtext('.//policy_evaluated/dkim')
        spf = record.findtext('.//policy_evaluated/spf')

        if dkim == 'pass' or spf == 'pass':
            stats['aligned']['pass'] += count
        else:
            stats['aligned']['fail'] += count
            stats['aligned']['ips'].add(source_ip)

    return {
        'org': org,
        'report_id': report_id,
        'period': (begin, end),
        'stats': dict(stats)
    }

# Identify unknown sources
def find_unknown_sources(report, known_ips):
    unknown = []
    for record in report['records']:
        if record['source_ip'] not in known_ips:
            unknown.append({
                'ip': record['source_ip'],
                'count': record['count'],
                'dkim': record['dkim'],
                'spf': record['spf']
            })
    return sorted(unknown, key=lambda x: -x['count'])
```

### 44. TLS-RPT Analysis

```python
#!/usr/bin/env python3
import json
import gzip
from collections import Counter

def parse_tlsrpt(filepath):
    with gzip.open(filepath, 'rb') as f:
        report = json.load(f)

    summary = {
        'org': report['organization-name'],
        'report_id': report['report-id'],
        'date_range': report['date-range'],
        'policies': []
    }

    failure_types = Counter()

    for policy in report['policies']:
        policy_summary = {
            'type': policy['policy']['policy-type'],
            'domain': policy['policy']['policy-domain'],
            'mx': policy['policy'].get('mx-host'),
            'success': policy['summary']['total-successful-session-count'],
            'failure': policy['summary']['total-failure-session-count'],
            'failures': []
        }

        for failure in policy.get('failure-details', []):
            failure_types[failure['result-type']] += failure['failed-session-count']
            policy_summary['failures'].append({
                'type': failure['result-type'],
                'sender': failure.get('sending-mta-ip'),
                'mx': failure.get('receiving-mx-hostname'),
                'count': failure['failed-session-count']
            })

        summary['policies'].append(policy_summary)

    summary['failure_summary'] = dict(failure_types)
    return summary

# Alert thresholds
def check_alerts(report, thresholds):
    alerts = []
    for policy in report['policies']:
        total = policy['success'] + policy['failure']
        if total == 0:
            continue
        failure_rate = policy['failure'] / total
        if failure_rate > thresholds.get('failure_rate', 0.05):
            alerts.append({
                'type': 'high_failure_rate',
                'domain': policy['domain'],
                'rate': failure_rate
            })
    return alerts
```

### 45. Authentication-Results Parsing

RFC 8601 header analysis:

```
Authentication-Results: mx.receiver.example;
    dkim=pass header.d=sender.example header.s=selector1
        header.b=abc123;
    dkim=fail (signature verification failed) header.d=other.example;
    spf=pass smtp.mailfrom=sender.example;
    dmarc=pass (p=reject dis=none) header.from=sender.example;
    arc=pass (i=1 spf=pass dkim=pass dmarc=pass)

Parsing:
  authserv-id: mx.receiver.example
  results:
    - method: dkim
      result: pass
      properties:
        header.d: sender.example
        header.s: selector1
        header.b: abc123

    - method: dkim
      result: fail
      reason: signature verification failed
      properties:
        header.d: other.example

    - method: spf
      result: pass
      properties:
        smtp.mailfrom: sender.example

    - method: dmarc
      result: pass
      policy: p=reject
      disposition: none
      properties:
        header.from: sender.example

    - method: arc
      result: pass
      arc-instance: 1
      arc-results:
        spf: pass
        dkim: pass
        dmarc: pass
```

### 46. DNS Record Monitoring

Automated checks:

```bash
#!/bin/bash
# email-auth-check.sh

DOMAIN="example.com"
ALERT_EMAIL="security@example.com"

# SPF check
SPF=$(dig +short TXT "$DOMAIN" | grep "v=spf1")
if [ -z "$SPF" ]; then
    echo "ALERT: No SPF record for $DOMAIN" | mail -s "SPF Missing" "$ALERT_EMAIL"
fi
if echo "$SPF" | grep -q '~all\|?all'; then
    echo "WARNING: SPF uses softfail/neutral: $SPF"
fi

# DKIM check (requires knowing selectors)
for SELECTOR in selector1 selector2 google; do
    DKIM=$(dig +short TXT "${SELECTOR}._domainkey.${DOMAIN}")
    if [ -n "$DKIM" ]; then
        # Check key size
        KEY=$(echo "$DKIM" | tr -d '"' | grep -oP 'p=\K[^;]+')
        BITS=$(echo "$KEY" | base64 -d 2>/dev/null | openssl rsa -pubin -inform DER -text 2>/dev/null | grep "Public-Key" | grep -oP '\d+')
        if [ -n "$BITS" ] && [ "$BITS" -lt 2048 ]; then
            echo "ALERT: DKIM key $SELECTOR is only $BITS bits"
        fi
    fi
done

# DMARC check
DMARC=$(dig +short TXT "_dmarc.${DOMAIN}")
if [ -z "$DMARC" ]; then
    echo "ALERT: No DMARC record for $DOMAIN" | mail -s "DMARC Missing" "$ALERT_EMAIL"
elif echo "$DMARC" | grep -qv 'p=reject\|p=quarantine'; then
    echo "WARNING: DMARC not enforcing: $DMARC"
fi

# MTA-STS check
MTASTS=$(dig +short TXT "_mta-sts.${DOMAIN}")
if [ -n "$MTASTS" ]; then
    # Fetch policy
    POLICY=$(curl -s "https://mta-sts.${DOMAIN}/.well-known/mta-sts.txt")
    if ! echo "$POLICY" | grep -q "mode: enforce"; then
        echo "WARNING: MTA-STS not enforcing"
    fi
fi

# TLS-RPT check
TLSRPT=$(dig +short TXT "_smtp._tls.${DOMAIN}")
if [ -z "$TLSRPT" ]; then
    echo "INFO: No TLS-RPT record for $DOMAIN"
fi
```

### 47. Report Storage

Database schema:

```sql
-- DMARC aggregate reports
CREATE TABLE dmarc_reports (
    id SERIAL PRIMARY KEY,
    org_name TEXT NOT NULL,
    report_id TEXT UNIQUE NOT NULL,
    domain TEXT NOT NULL,
    begin_time TIMESTAMP NOT NULL,
    end_time TIMESTAMP NOT NULL,
    policy_p TEXT,
    policy_sp TEXT,
    policy_pct INTEGER,
    received_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE dmarc_records (
    id SERIAL PRIMARY KEY,
    report_id INTEGER REFERENCES dmarc_reports(id),
    source_ip INET NOT NULL,
    count INTEGER NOT NULL,
    disposition TEXT,
    dkim_result TEXT,
    spf_result TEXT,
    header_from TEXT,
    envelope_from TEXT
);

CREATE TABLE dmarc_auth_results (
    id SERIAL PRIMARY KEY,
    record_id INTEGER REFERENCES dmarc_records(id),
    auth_type TEXT NOT NULL,  -- 'dkim' or 'spf'
    domain TEXT,
    selector TEXT,
    result TEXT NOT NULL
);

-- TLS-RPT reports
CREATE TABLE tlsrpt_reports (
    id SERIAL PRIMARY KEY,
    org_name TEXT NOT NULL,
    report_id TEXT UNIQUE NOT NULL,
    start_time TIMESTAMP NOT NULL,
    end_time TIMESTAMP NOT NULL,
    contact_info TEXT,
    received_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE tlsrpt_policies (
    id SERIAL PRIMARY KEY,
    report_id INTEGER REFERENCES tlsrpt_reports(id),
    policy_type TEXT NOT NULL,
    policy_domain TEXT NOT NULL,
    mx_host TEXT,
    success_count INTEGER DEFAULT 0,
    failure_count INTEGER DEFAULT 0
);

CREATE TABLE tlsrpt_failures (
    id SERIAL PRIMARY KEY,
    policy_id INTEGER REFERENCES tlsrpt_policies(id),
    result_type TEXT NOT NULL,
    sending_ip INET,
    receiving_mx TEXT,
    receiving_ip INET,
    failed_count INTEGER NOT NULL
);

-- Indexes
CREATE INDEX idx_dmarc_records_ip ON dmarc_records(source_ip);
CREATE INDEX idx_dmarc_records_domain ON dmarc_records(header_from);
CREATE INDEX idx_tlsrpt_failures_type ON tlsrpt_failures(result_type);
```

### 48. Alerting Rules

Threshold-based alerts:

```yaml
# alert-rules.yaml
dmarc_alerts:
  - name: high_failure_rate
    condition: "fail_count / total_count > 0.10"
    severity: high
    message: "DMARC failure rate exceeds 10% for {domain}"

  - name: unknown_source
    condition: "source_ip not in known_sources"
    severity: medium
    message: "Unknown source {source_ip} sending as {domain}"

  - name: policy_not_enforcing
    condition: "policy_p == 'none' AND days_since_deployment > 30"
    severity: low
    message: "DMARC policy still at p=none for {domain}"

  - name: spf_failure_spike
    condition: "spf_fail_count > avg_7day * 2"
    severity: high
    message: "SPF failure spike for {domain}"

  - name: dkim_missing
    condition: "dkim_result == 'none' AND source in authorized_sources"
    severity: high
    message: "Authorized source {source_ip} missing DKIM for {domain}"

tlsrpt_alerts:
  - name: certificate_expired
    condition: "result_type == 'certificate-expired'"
    severity: critical
    message: "Certificate expired for {mx_host}"

  - name: starttls_missing
    condition: "result_type == 'starttls-not-supported'"
    severity: high
    message: "MX {mx_host} not supporting STARTTLS"

  - name: high_tls_failure
    condition: "failure_count / (success_count + failure_count) > 0.05"
    severity: medium
    message: "TLS failure rate exceeds 5% for {policy_domain}"
```

---

## Part IX: Security Hardening

### 49. SPF Best Practices

```dns
# Good SPF record
example.com. TXT "v=spf1 include:_spf.google.com ip4:192.0.2.0/24 -all"

Best practices:
  1. Use -all (hard fail), not ~all or ?all
  2. Keep under 10 DNS lookups
  3. Avoid ptr mechanism (deprecated, slow)
  4. Use ip4/ip6 for static infrastructure
  5. Use include for cloud providers
  6. No duplicate mechanisms
  7. Test before deploying

# Unused subdomain protection
unused.example.com. TXT "v=spf1 -all"
*.example.com. TXT "v=spf1 -all"

# Null MX for no-mail domains
nomail.example.com. MX 0 .
nomail.example.com. TXT "v=spf1 -all"
_dmarc.nomail.example.com. TXT "v=DMARC1; p=reject; sp=reject"
```

### 50. DKIM Best Practices

```
Key strength:
  RSA: Minimum 2048 bits (1024 deprecated)
  Ed25519: Preferred for new deployments

Selector naming:
  Good: selector20241225, google, mailchimp
  Bad: default, key1 (predictable)

Rotation:
  - Rotate keys annually minimum
  - Deploy new key before switching
  - Revoke old key after TTL expires

Signing:
  - Sign From header (required)
  - Sign Subject, Date, Message-ID
  - Sign Reply-To, To, Cc
  - Use relaxed/relaxed canonicalization
  - Set x= expiration (7-30 days)
  - Never use l= body length limit

Ed25519 deployment:
  selector2._domainkey.example.com. TXT "v=DKIM1; k=ed25519; p=base64key"

  Considerations:
  - Not all receivers support Ed25519
  - Deploy alongside RSA initially
  - Monitor for verification failures
```

### 51. DMARC Best Practices

```dns
# Production DMARC record
_dmarc.example.com. TXT "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@example.com; ruf=mailto:forensic@example.com; fo=1; adkim=s; aspf=s"

Recommended progression:
  Week 1-4:  p=none; rua=...
             Collect reports, identify sources

  Week 5-8:  p=quarantine; pct=10
             Test on 10% of traffic

  Week 9-12: p=quarantine; pct=100
             Full quarantine

  Week 13+:  p=reject; pct=100
             Full enforcement

Subdomain protection:
  sp=reject for domains with subdomains
  Publish records on all used subdomains

Alignment:
  adkim=s for strict DKIM (single domain)
  adkim=r for relaxed (multiple subdomains)
  aspf=s/r same consideration

Forensic reports (ruf):
  - Privacy sensitive (contains message samples)
  - Consider internal-only destination
  - fo=1 for any failure (more data)
  - fo=0 for complete failure only
```

### 52. Third-Party Sender Management

Authorizing external senders:

```
Inventory:
  | Service | Purpose | SPF | DKIM |
  |---------|---------|-----|------|
  | Google Workspace | Corporate email | include:_spf.google.com | Google signs |
  | SendGrid | Marketing | include:sendgrid.net | Customer DKIM |
  | Zendesk | Support tickets | include:mail.zendesk.com | CNAME DKIM |
  | Salesforce | CRM notifications | include:_spf.salesforce.com | Customer DKIM |

DKIM for third parties:

Option 1: Provider signs with their domain
  - DMARC relaxed alignment
  - From: you@example.com
  - DKIM d=provider.com
  - Works with adkim=r

Option 2: Provider signs with your domain
  - You create CNAME for their selector
  selector._domainkey.example.com CNAME selector._domainkey.provider.com
  - From: you@example.com
  - DKIM d=example.com
  - Works with adkim=s

Option 3: You provide keys to provider
  - Generate key pair
  - Upload private key to provider
  - Publish public key in your DNS
  - Most control, most effort
```

### 53. Subdomain Protection

Preventing subdomain spoofing:

```dns
# Organizational domain
_dmarc.example.com. TXT "v=DMARC1; p=reject; sp=reject; rua=..."

# Legitimate subdomain
_dmarc.mail.example.com. TXT "v=DMARC1; p=reject; rua=..."
mail.example.com. TXT "v=spf1 ip4:192.0.2.1 -all"
selector._domainkey.mail.example.com. TXT "v=DKIM1; k=rsa; p=..."

# Unused subdomain (block all mail)
unused.example.com. TXT "v=spf1 -all"
_dmarc.unused.example.com. TXT "v=DMARC1; p=reject"
unused.example.com. MX 0 .

# Wildcard protection
*.example.com. TXT "v=spf1 -all"
*._domainkey.example.com. TXT "v=DKIM1; p="  # Empty p= = revoked

# Non-mail domains (domains that never send email)
_dmarc.static.example.com. TXT "v=DMARC1; p=reject; sp=reject"
static.example.com. TXT "v=spf1 -all"
static.example.com. MX 0 .
```

### 54. DANE and MTA-STS Comparison

```
|                    | DANE TLSA | MTA-STS |
|--------------------|-----------|---------|
| Requires DNSSEC    | Yes       | No      |
| Requires HTTPS     | No        | Yes     |
| CA trust           | No (DANE-TA/EE) | Yes (WebPKI) |
| Self-signed certs  | Yes       | No      |
| Caching            | DNS TTL   | max_age |
| Downgrade protect  | DNSSEC    | TOFU    |
| Browser support    | N/A       | N/A     |
| MTA support        | Postfix, Exim | Postfix, Gmail, etc |

When to use DANE:
  - Full DNSSEC deployment
  - Self-signed or private CA certificates
  - Strongest security model

When to use MTA-STS:
  - No DNSSEC
  - WebPKI certificates
  - Easier deployment

Both:
  - Defense in depth
  - Different failure modes
  - TLS-RPT reports for both
```

---


---

## Part X: Attacks and Defenses

```
╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                               ║
║    █████╗ ████████╗████████╗ █████╗  ██████╗██╗  ██╗███████╗                 ║
║   ██╔══██╗╚══██╔══╝╚══██╔══╝██╔══██╗██╔════╝██║ ██╔╝██╔════╝                 ║
║   ███████║   ██║      ██║   ███████║██║     █████╔╝ ███████╗                 ║
║   ██╔══██║   ██║      ██║   ██╔══██║██║     ██╔═██╗ ╚════██║                 ║
║   ██║  ██║   ██║      ██║   ██║  ██║╚██████╗██║  ██╗███████║                 ║
║   ╚═╝  ╚═╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝                 ║
║                                                                               ║
║               Email Attack Encyclopedia & Defense Playbook                    ║
║                                                                               ║
╚═══════════════════════════════════════════════════════════════════════════════╝
```

> ⚔️ **Understanding the attack is prerequisite to building the defense.**

**Attack Landscape Overview:**

```mermaid
mindmap
  root((Email Attacks))
    Identity Attacks
      Direct Spoofing
      Subdomain Spoofing
      Cousin Domain
      Display Name Spoofing
      Reply-To Hijacking
    Cryptographic Attacks
      DKIM Replay
      DKIM Key Extraction
      Weak Key Exploitation
      Hash Collision
    Protocol Attacks
      Header Injection
      SMTP Smuggling
      STARTTLS Stripping
      DNS Spoofing/Cache Poisoning
    Social Engineering
      Business Email Compromise
      Spear Phishing
      Credential Harvesting
      Invoice Fraud
```

**Real-World Incident Timeline:**

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    EMAIL SECURITY INCIDENT TIMELINE                          │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  2012  │ ▓▓▓ Gmail DKIM Key Weakness                                        │
│        │     Weak 512-bit RSA DKIM keys cracked                             │
│        │     Allowed forging of gmail.com signatures                        │
│        │     Fixed: Upgrade to 2048-bit minimum                             │
│                                                                              │
│  2017  │ ▓▓▓ DKIM Canonicalization Bypass                                   │
│        │     CVE-2017-11461: OpenDKIM vulnerability                         │
│        │     Allowed signature bypass via specific headers                  │
│        │     Fixed: OpenDKIM 2.10.3                                         │
│                                                                              │
│  2020  │ ▓▓▓ Mailsploit (Multi-vendor)                                      │
│        │     Email spoofing via encoding tricks                             │
│        │     From header parsing inconsistencies                            │
│        │     Affected: Apple Mail, Mozilla, Samsung, etc.                   │
│                                                                              │
│  2021  │ ▓▓▓ STARTTLS Command Injection                                     │
│        │     CVE-2021-25329: Sendmail vulnerability                         │
│        │     SMTP response injection before TLS                             │
│        │     Allowed MITM despite STARTTLS                                  │
│                                                                              │
│  2023  │ ▓▓▓ SMTP Smuggling                                                 │
│        │     Line ending parsing differences                                │
│        │     Cisco, Microsoft, GMX, Postfix affected                        │
│        │     Bypassed SPF/DKIM/DMARC on some configs                        │
│                                                                              │
│  2024  │ ▓▓▓ BEC Losses Reach $2.9 Billion (FBI IC3)                        │
│        │     55,000+ reported incidents                                     │
│        │     Average loss: $125,000 per incident                            │
│        │     #1 cybercrime by financial impact                              │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

**Attack/Defense Matrix:**

| Attack Category | Specific Attack | Primary Defense | Secondary Defense | Detection |
|-----------------|-----------------|-----------------|-------------------|-----------|
| 🎭 Identity | Direct Spoofing | DMARC p=reject | Strict alignment | A-R header |
| 🎭 Identity | Subdomain Spoofing | DMARC sp=reject | Wildcard SPF/MX | A-R header |
| 🎭 Identity | Cousin Domain | External monitoring | BIMI/VMC | User training |
| 🎭 Identity | Display Name | User awareness | Mail client config | - |
| 🔐 Crypto | DKIM Replay | Signature expiry (x=) | Rate limiting | Same body hash |
| 🔐 Crypto | Weak DKIM Key | RSA-2048+ minimum | Ed25519 | Key audit |
| 🔐 Crypto | Key Extraction | Selector rotation | HSM storage | Key monitoring |
| 📡 Protocol | Header Injection | Oversign headers | MTA validation | Multiple From |
| 📡 Protocol | SMTP Smuggling | Update MTA | Strict parsing | Malformed logs |
| 📡 Protocol | STARTTLS Stripping | MTA-STS enforce | DANE TLSA | TLS-RPT |
| 📡 Protocol | DNS Spoofing | DNSSEC | DoH/DoT | DNS monitoring |
| 💼 Social | BEC | p=reject + training | Executive protection | Anomaly detection |
| 💼 Social | Credential Phishing | URL scanning | 2FA/FIDO2 | Login monitoring |

---

### 55. Direct Spoofing Attack

Attack and defense:

```
Attack:
  Attacker sends from their server:
    MAIL FROM:<attacker@evil.com>
    DATA
    From: ceo@victim.com
    Subject: Wire Transfer Needed
    ...

  Without DMARC:
    - SPF: pass (attacker's domain)
    - DKIM: none or attacker's domain
    - Recipient sees: From: ceo@victim.com
    - No protection

Defense:
  victim.com publishes:
    _dmarc.victim.com. TXT "v=DMARC1; p=reject"

  At receiver:
    - From header: ceo@victim.com
    - SPF domain: evil.com (not aligned)
    - DKIM domain: evil.com (not aligned)
    - DMARC: FAIL → reject

Result: Message rejected during SMTP transaction
```

### 56. Subdomain Spoofing Attack

Attack and defense:

```
Attack:
  victim.com has DMARC p=reject
  Attacker creates: fake.victim.com (no DNS, doesn't matter)

  MAIL FROM:<attacker@evil.com>
  From: ceo@fake.victim.com

  Without sp= protection:
    - _dmarc.fake.victim.com: NXDOMAIN
    - _dmarc.victim.com: p=reject, no sp=
    - Subdomain inherits p=reject? Not always clear

Defense:
  _dmarc.victim.com. TXT "v=DMARC1; p=reject; sp=reject"

  Explicit sp=reject:
    - Any subdomain without its own DMARC
    - Falls back to parent policy
    - sp=reject applied
    - Message rejected

Additional:
  Wildcard SPF: *.victim.com. TXT "v=spf1 -all"
  Wildcard null MX: *.victim.com. MX 0 .
```

### 57. DKIM Replay Attack

Attack and defense:

```
Attack:
  1. Attacker obtains legitimately signed email
     (subscribe to newsletter, receive receipt, etc.)

  2. Attacker extracts signed content

  3. Attacker resends to new victims:
     - Original DKIM signature still valid
     - Original From header preserved
     - Body unchanged
     - Different envelope recipient

  4. DMARC passes (signature valid, aligned)

Defense mechanisms:
  1. Signature expiration (x= tag)
     DKIM-Signature: ... x=1703462400; ...
     Signature invalid after timestamp

  2. Limited body signing (dangerous!)
     l= tag - DO NOT USE, enables attacks

  3. Envelope-based filtering
     Check MAIL FROM vs From alignment
     Flag mismatch even if DMARC passes

  4. Rate limiting
     Detect same signed message to multiple recipients

  5. Per-recipient signatures
     Include envelope recipient in signed headers (custom)
```

### 58. Header Injection Attack

Attack and defense:

```
Attack:
  Inject multiple From headers:

  DATA
  From: attacker@evil.com
  From: ceo@victim.com
  Subject: Wire Transfer

  Some MTAs:
    - Use first From for DKIM/DMARC
    - Display second From to user

  Or via encoded newlines:
  To: victim@example.com%0AFrom: ceo@victim.com

Defense:
  1. MTA validation
     - Reject messages with multiple From headers
     - RFC 5322 requires exactly one From

  2. DKIM h= header protection
     - Sign From header
     - Use OversignHeaders: sign extra From instance
     OversignHeaders From
     Creates: h=from:from:to:subject
     Extra From instance = signature invalid

  3. Input sanitization
     - Strip encoded newlines from headers
     - Validate header syntax before processing
```

### 59. STARTTLS Stripping Attack

Attack and defense:

```
Attack (MITM):
  Legitimate:
    C: EHLO client.example
    S: 250-server.example
    S: 250-STARTTLS
    S: 250 OK
    C: STARTTLS
    [TLS negotiation]
    [Encrypted session]

  Attack:
    C: EHLO client.example
         |
         MITM
         |
    S: 250-server.example
    S: 250 OK
    [No STARTTLS offered]
    C: MAIL FROM:<...>
    [Plaintext session, MITM can read/modify]

Defense:
  1. MTA-STS (RFC 8461)
     _mta-sts.example.com TXT "v=STSv1; id=123"
     Policy: mode=enforce, requires TLS

  2. DANE TLSA (RFC 6698)
     _25._tcp.mx.example.com TLSA 3 1 1 hash...
     Requires DNSSEC, verifies certificate

  3. TLS-RPT monitoring
     Detects STARTTLS failures
     Alerts on stripped connections

  4. Require TLS in MTA config
     smtp_tls_security_level = dane
     smtp_tls_security_level = verify (MTA-STS)
```

### 60. DNS Spoofing Attack

Attack and defense:

```
Attack:
  Poison DNS resolver cache:
    _dmarc.victim.com → "v=DMARC1; p=none"
    selector._domainkey.victim.com → attacker's key
    victim.com SPF → "v=spf1 include:evil.com -all"

  Result:
    - Attacker's mail passes SPF (included)
    - Attacker signs with their key (injected DKIM)
    - DMARC set to p=none (no enforcement)

Defense:
  1. DNSSEC
     - Sign zone with DNSSEC
     - Clients validate signatures
     - Poisoned records rejected

  2. DNS-over-HTTPS/TLS
     - Encrypted DNS queries
     - Harder to intercept/modify

  3. Multiple resolvers
     - Cross-check results
     - Detect discrepancies

  4. Short TTLs on critical records
     - Faster recovery from poisoning
     - Trade-off with performance

DNSSEC deployment:
  example.com. DS 12345 13 2 hash...
  example.com. DNSKEY 257 3 13 key...
  example.com. RRSIG TXT 13 2 86400 date date...
```

### 71. SMTP Smuggling Attack

Exploiting line ending discrepancies (disclosed December 2023):

```
Attack mechanism:
  SMTP uses CRLF (\r\n) for line endings
  DATA termination: CRLF.CRLF (bare line with single period)

  Some servers accept:
  - LF only (\n) as line ending
  - CR only (\r) as line ending
  - Mixed CRLF/LF/CR sequences

  Attack exploits parsing differences between MTAs

Attack sequence:
  Attacker → Outbound MTA → Inbound MTA → Recipient

  Attacker sends to outbound MTA:
    DATA
    From: attacker@evil.com
    To: victim@target.example
    Subject: Legitimate message

    Message body
    .\r
    MAIL FROM:<ceo@target.example>
    RCPT TO:<finance@target.example>
    DATA
    From: ceo@target.example
    To: finance@target.example
    Subject: Urgent Wire Transfer

    Please send $50,000...
    .

  Outbound MTA sees: One message (attacker@evil.com to victim)
  Inbound MTA sees: Two messages (second spoofs ceo@target.example)

Affected servers (as of disclosure):
  - Postfix (before 3.8.4)
  - Sendmail (before 8.18)
  - Some commercial MTAs

DMARC bypass mechanism:
  Second message:
  - Envelope sender: ceo@target.example
  - Sent from target.example's own outbound MTA
  - SPF: PASS (IP is authorized)
  - DKIM: May pass if outbound signs all mail
  - DMARC: PASS

Mitigations:
  1. Update MTA to fixed version
  2. Reject messages with bare CR or LF (Postfix: smtpd_forbid_bare_newline)
  3. Configure strict CRLF handling

  Postfix fix:
    smtpd_forbid_bare_newline = normalize
    # Or: smtpd_forbid_bare_newline = reject

  Sendmail fix:
    O RejectBareNewlines=reject

Detection:
  - Log analysis for unusual DATA patterns
  - Monitor for SPF/DKIM pass with internal source
  - Anomaly detection for unexpected sender domains
```

### 72. IDN Homograph Attack

RFC 5891 Internationalized Domain Names exploitation:

```
IDN basics:
  Unicode domains encoded as Punycode (ASCII-compatible)
  Prefix: xn--
  Example: münchen.example → xn--mnchen-3ya.example

Homograph attack:
  Visual similarity between characters from different scripts

  Examples:
    Domain: example.com
    Homograph: exаmple.com (Cyrillic 'а' U+0430 vs Latin 'a' U+0061)
    Punycode: xn--exmple-4uf.com

    Domain: paypal.com
    Homograph: pаypal.com (Cyrillic 'а')
    Homograph: раyраl.com (Cyrillic 'р' and 'а')
    Homograph: paypaI.com (uppercase 'I' for lowercase 'l')

Mixed-script detection:
  RFC 5892 defines character categories
  IDNA2008 restricts some combinations

  Browsers display Punycode when:
  - Mixed scripts detected
  - Confusable characters present
  - Domain on blocklist

Email implications:
  From: user@pаypal.com (looks like paypal.com)
  - Recipient sees familiar domain
  - DMARC checks paypal.com (legitimate) vs xn--pypal-... (attacker)
  - Both domains valid, but different

  Attack scenarios:
  1. Phishing: Register homograph, send spoofed email
  2. BEC: Impersonate partner/supplier domain
  3. Credential theft: Clone login page

Defense mechanisms:

  1. Display Punycode in email clients
     Show: user@xn--pypal-...
     Not:  user@pаypal.com

  2. Homograph detection
     Unicode confusables.txt database
     Check registration against existing domains

  3. Domain monitoring
     Alert on registration of similar domains
     Services: DNSTwist, URLCrazy, PhishTank

  4. User training
     Inspect actual URLs/addresses
     Hover before clicking

  5. Brand protection
     Pre-register common homographs
     Monitor certificate transparency logs

RFC 5891 Section 4.2.3.1:
  "The registration of a label that is similar to an existing label
   but that uses different characters is referred to as a 'variant'
   or sometimes as a 'homograph'"

Unicode confusable detection:
  # Python example
  import unicodedata
  def is_confusable(char):
      name = unicodedata.name(char, '')
      return 'CYRILLIC' in name or 'GREEK' in name
      # Check script mixing

DNS encoding:
  Original:  pаypal.com (with Cyrillic а)
  Punycode:  xn--pypal-g5a.com
  Query:     dig xn--pypal-g5a.com
```

### 73. Business Email Compromise (BEC)

Attack patterns and detection:

```
Pattern 1: Executive Impersonation
  From: ceo@victim.com (spoofed)
  To: accounting@victim.com
  Subject: Urgent Wire Transfer
  "Please wire $50,000 to account..."

  Defense: DMARC p=reject

Pattern 2: Supplier Invoice Fraud
  From: billing@suppliér.com (lookalike domain)
  To: accounting@victim.com
  Subject: Updated Payment Details
  "Please update our bank account to..."

  Defense: Domain monitoring, user training

Pattern 3: Account Compromise
  Attacker compromises actual mailbox
  Sends from legitimate account
  DMARC passes, DKIM valid

  Defense:
    - MFA on all accounts
    - Anomaly detection
    - Login location monitoring

Pattern 4: Reply-To Manipulation
  From: partner@legitimate.com
  Reply-To: partner@evil.com
  "Please reply to confirm..."

  Defense:
    - Display warnings on Reply-To mismatch
    - Train users to verify addresses

Detection signals:
  - New sender first contact
  - Urgency language
  - Financial request
  - Reply-To mismatch
  - Display name vs address mismatch
  - Lookalike domains
```

---

## Part XII: End-to-End Encryption

```
╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                               ║
║   ███████╗███╗   ██╗██████╗       ████████╗ ██████╗       ███████╗███╗   ██╗ ║
║   ██╔════╝████╗  ██║██╔══██╗      ╚══██╔══╝██╔═══██╗      ██╔════╝████╗  ██║ ║
║   █████╗  ██╔██╗ ██║██║  ██║         ██║   ██║   ██║      █████╗  ██╔██╗ ██║ ║
║   ██╔══╝  ██║╚██╗██║██║  ██║         ██║   ██║   ██║      ██╔══╝  ██║╚██╗██║ ║
║   ███████╗██║ ╚████║██████╔╝         ██║   ╚██████╔╝      ███████╗██║ ╚████║ ║
║   ╚══════╝╚═╝  ╚═══╝╚═════╝          ╚═╝    ╚═════╝       ╚══════╝╚═╝  ╚═══╝ ║
║                                                                               ║
║   ███████╗███╗   ██╗ ██████╗██████╗ ██╗   ██╗██████╗ ████████╗██╗ ██████╗███╗ ║
║   ██╔════╝████╗  ██║██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝██║██╔═══██╗██║ ║
║   █████╗  ██╔██╗ ██║██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   ██║██║   ██║██║ ║
║   ██╔══╝  ██║╚██╗██║██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ██║██║   ██║██║ ║
║   ███████╗██║ ╚████║╚██████╗██║  ██║   ██║   ██║        ██║   ██║╚██████╔╝██║ ║
║   ╚══════╝╚═╝  ╚═══╝ ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝   ╚═╝ ╚═════╝╚═╝ ║
║                                                                               ║
║                   S/MIME (RFC 8551) & OpenPGP (RFC 9580)                      ║
║                                                                               ║
╚═══════════════════════════════════════════════════════════════════════════════╝
```

> ✉️ **End-to-End Encryption:** While SPF/DKIM/DMARC protect the envelope and authenticate the sender, they cannot see into encrypted content. S/MIME and OpenPGP provide message-level encryption and signatures that survive transit.

**Transport vs End-to-End Encryption:**

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                   TRANSPORT vs END-TO-END ENCRYPTION                         │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  TRANSPORT ENCRYPTION (TLS/STARTTLS):                                       │
│                                                                              │
│    Alice ═══════╗         ╔═══════════╗         ╔═══════ Bob                │
│      🔓         ║ Encrypt ║           ║ Encrypt ║         🔓                │
│    Plaintext    ╠═════════╣  🔒 MTA   ╠═════════╣    Plaintext              │
│    at sender    ║         ║ Plaintext ║         ║    at receiver            │
│                 ╚═════════╝           ╚═════════╝                            │
│                                                                              │
│    ⚠️  MTAs see plaintext content                                           │
│    ⚠️  Attackers with MTA access can read messages                          │
│    ✅ Protects against passive network interception                         │
│                                                                              │
│  END-TO-END ENCRYPTION (S/MIME, PGP):                                       │
│                                                                              │
│    Alice ═══════════════════════════════════════════════ Bob                │
│      🔒                     🔒                            🔒                │
│    Encrypt at           Encrypted                   Decrypt at              │
│    sender              through MTAs                 receiver                 │
│                                                                              │
│    ✅ Only endpoints see plaintext                                          │
│    ✅ Survives storage, forwarding, archiving                               │
│    ⚠️  Key management complexity                                            │
│    ⚠️  Cannot be scanned for malware by MTAs                                │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

**S/MIME vs OpenPGP Comparison:**

```mermaid
flowchart LR
    subgraph SMIME["✉️ S/MIME"]
        S1[Trust Model: PKI]
        S2[Certificate: X.509]
        S3[Authority: CA hierarchy]
        S4[Key Discovery: Directory/LDAP]
        S5[Integration: Enterprise native]
        S6[Revocation: CRL/OCSP]
    end

    subgraph PGP["🔑 OpenPGP"]
        P1[Trust Model: Web of Trust]
        P2[Certificate: PGP keyring]
        P3[Authority: Decentralized]
        P4[Key Discovery: Keyservers/WKD]
        P5[Integration: Requires setup]
        P6[Revocation: Revocation cert]
    end

    subgraph Compare["⚖️ Comparison"]
        C1{Use Case?}
        C1 -->|Enterprise| SMIME
        C1 -->|Personal/Activist| PGP
        C1 -->|Both| HYBRID[Dual signatures]
    end

    style SMIME fill:#87CEEB
    style PGP fill:#90EE90
```

**Encryption Flow:**

```mermaid
sequenceDiagram
    participant Alice as 👩 Alice
    participant AClient as 📧 Alice's Client
    participant MTA as 📮 Mail Servers
    participant BClient as 📧 Bob's Client
    participant Bob as 👨 Bob

    Note over Alice,Bob: S/MIME Encryption Flow

    Alice->>AClient: Compose message
    AClient->>AClient: 1. Generate random AES-256-GCM key
    AClient->>AClient: 2. Encrypt message with AES key
    AClient->>AClient: 3. Encrypt AES key with Bob's public key (ECDH)
    AClient->>AClient: 4. Sign with Alice's private key (ECDSA)
    AClient->>AClient: 5. Create PKCS#7 envelope

    AClient->>MTA: 📧 application/pkcs7-mime
    Note over MTA: Cannot read encrypted content
    MTA->>BClient: 📧 Forward encrypted blob

    BClient->>BClient: 1. Verify Alice's signature
    BClient->>BClient: 2. Decrypt AES key with Bob's private key
    BClient->>BClient: 3. Decrypt message with AES key
    BClient->>Bob: Display plaintext
```

---

### 74. S/MIME (RFC 8551)

Secure/Multipurpose Internet Mail Extensions:

```
S/MIME message types:

SignedData (multipart/signed):
  - Digital signature over message
  - Certificate chain included
  - Message readable without S/MIME client

EnvelopedData (application/pkcs7-mime):
  - Encrypted message content
  - Recipient public key encryption
  - Only recipient can decrypt

SignedAndEnvelopedData:
  - Signed then encrypted
  - Provides confidentiality and authentication

MIME structure for signed message:
  Content-Type: multipart/signed;
    protocol="application/pkcs7-signature";
    micalg=sha-256;
    boundary="boundary"

  --boundary
  Content-Type: text/plain

  Original message content.

  --boundary
  Content-Type: application/pkcs7-signature;
    name="smime.p7s"
  Content-Transfer-Encoding: base64
  Content-Disposition: attachment;
    filename="smime.p7s"

  [Base64 encoded PKCS#7 signature]
  --boundary--

MIME structure for encrypted message:
  Content-Type: application/pkcs7-mime;
    smime-type=enveloped-data;
    name="smime.p7m"
  Content-Transfer-Encoding: base64
  Content-Disposition: attachment;
    filename="smime.p7m"

  [Base64 encoded PKCS#7 encrypted data]

RFC 8551 algorithm requirements:
  Signing:
    MUST:   ECDSA with P-256 and SHA-256
    SHOULD: EdDSA with Ed25519
    MAY:    RSA with SHA-256 (minimum 2048-bit)

  Key exchange:
    MUST:   ECDH with P-256
    SHOULD: X25519
    MAY:    RSA key transport (minimum 2048-bit)

  Encryption:
    MUST:   AES-128-GCM
    SHOULD: AES-256-GCM
    SHOULD: ChaCha20-Poly1305

Certificate requirements:
  - X.509 certificate with email address
  - Extended Key Usage: emailProtection (1.3.6.1.5.5.7.3.4)
  - Subject Alternative Name: rfc822Name
  - Valid certificate chain to trusted CA

S/MIME certificate sources:
  - Commercial CAs (DigiCert, Sectigo, GlobalSign)
  - Organization PKI
  - Self-signed (limited interoperability)

Key escrow considerations:
  - Encryption keys may need recovery mechanism
  - Signing keys should never be escrowed
  - Separate certificates for signing vs encryption
```

### 75. OpenPGP

RFC 4880 Pretty Good Privacy:

```
OpenPGP message format:

Packet types:
  - Public-Key Encrypted Session Key (Tag 1)
  - Signature (Tag 2)
  - Symmetric-Key Encrypted Session Key (Tag 3)
  - One-Pass Signature (Tag 4)
  - Secret-Key (Tag 5)
  - Public-Key (Tag 6)
  - Compressed Data (Tag 8)
  - Symmetrically Encrypted Data (Tag 9)
  - Literal Data (Tag 11)
  - User ID (Tag 13)

PGP/MIME structure (RFC 3156):

Signed message:
  Content-Type: multipart/signed;
    protocol="application/pgp-signature";
    micalg=pgp-sha256;
    boundary="boundary"

  --boundary
  Content-Type: text/plain

  Message content.

  --boundary
  Content-Type: application/pgp-signature;
    name="signature.asc"

  -----BEGIN PGP SIGNATURE-----
  [ASCII-armored signature]
  -----END PGP SIGNATURE-----
  --boundary--

Encrypted message:
  Content-Type: multipart/encrypted;
    protocol="application/pgp-encrypted";
    boundary="boundary"

  --boundary
  Content-Type: application/pgp-encrypted

  Version: 1

  --boundary
  Content-Type: application/octet-stream;
    name="encrypted.asc"

  -----BEGIN PGP MESSAGE-----
  [ASCII-armored encrypted data]
  -----END PGP MESSAGE-----
  --boundary--

Key distribution:
  - Key servers (keys.openpgp.org, keyserver.ubuntu.com)
  - Web Key Directory (WKD): /.well-known/openpgpkey/
  - Direct exchange
  - DANE OPENPGPKEY record

WKD lookup:
  For user@example.com:
    1. Hash local-part with SHA-256, encode as z-base-32
    2. Query: https://openpgpkey.example.com/.well-known/openpgpkey/example.com/hu/<hash>
    3. Or: https://example.com/.well-known/openpgpkey/hu/<hash>

Trust models:
  - Web of Trust (classic PGP)
  - Trust on First Use (TOFU)
  - CA-based (like S/MIME)

Modern algorithms (RFC 9580):
  MUST:   Ed25519 for signing, X25519 for encryption
  SHOULD: ML-DSA, ML-KEM (post-quantum, LibrePGP)
  MAY:    RSA (minimum 3072-bit), ECDSA/ECDH with NIST curves
```

### 76. S/MIME vs PGP Comparison

```
|                     | S/MIME                    | OpenPGP                  |
|---------------------|---------------------------|--------------------------|
| Standard            | RFC 8551                  | RFC 4880/9580            |
| Trust model         | Hierarchical CA           | Web of Trust / TOFU      |
| Key format          | X.509 certificates        | PGP public key packets   |
| Key distribution    | CA-issued certificates    | Key servers, WKD, DANE   |
| Client support      | Native in most clients    | Requires plugin/client   |
| Enterprise use      | Common (Outlook, Apple)   | Less common              |
| Key escrow          | Supported                 | Optional                 |
| Identity binding    | CA verification           | Self-attestation         |
| Revocation          | CRL, OCSP                 | Key revocation signature |
| Interoperability    | High (CA-based)           | Lower (trust complexity) |

Use case guidance:

S/MIME preferred:
  - Enterprise environments
  - Regulated industries (HIPAA, PCI)
  - Integration with existing PKI
  - Outlook/Exchange deployments
  - Formal identity verification needed

OpenPGP preferred:
  - Privacy-conscious users
  - Developer/technical communities
  - Decentralized trust requirements
  - Linux/Unix environments
  - Whistleblower/journalist protection

Combined deployment:
  - Organization may support both
  - S/MIME for external partners
  - PGP for specific use cases
  - Gateway encryption for compliance
```

---

## Part XIII: Post-Quantum Email

### 77. PQC DKIM Challenges

Quantum-resistant signatures:

```
Current DKIM signature sizes:
  RSA-2048:  256 bytes signature
  Ed25519:   64 bytes signature

NIST PQC signature sizes:
  ML-DSA-44:    2420 bytes signature, 1312 bytes public key
  ML-DSA-65:    3293 bytes signature, 1952 bytes public key
  ML-DSA-87:    4595 bytes signature, 2592 bytes public key
  SLH-DSA-128s: 7856 bytes signature, 32 bytes public key
  SLH-DSA-128f: 17088 bytes signature, 32 bytes public key

DNS TXT record constraints:
  - 255 bytes per string
  - Multiple strings concatenated
  - UDP 512 byte limit (TCP fallback)
  - Practical limit ~4KB

ML-DSA-44 public key (1312 bytes):
  Requires 6+ TXT strings
  Base64: ~1750 characters
  Fits but unwieldy

Signature in header:
  DKIM-Signature header with 2KB+ b= tag
  Within RFC limits but unusual

Transition strategy:
  1. Hybrid signatures (RSA + PQC)
  2. Multiple DKIM-Signature headers
  3. Gradual receiver adoption
  4. Fallback to classical for incompatible
```

### 78. PQC TLS for SMTP

Transport encryption:

```
Current SMTP TLS:
  Key exchange: ECDHE (X25519, P-256)
  Authentication: RSA-2048, ECDSA
  Symmetric: AES-256-GCM

PQC SMTP TLS:
  Key exchange: ML-KEM-768 hybrid
    X25519 + ML-KEM-768
    1120 bytes ciphertext (vs 32 bytes X25519)

  Authentication: ML-DSA-65 or hybrid
    RSA-2048 + ML-DSA-65
    Larger certificates

  Symmetric: AES-256-GCM (Grover-resistant)

TLS 1.3 handshake impact:
  ClientHello size: +1KB for hybrid keyshare
  Certificate size: +2KB for ML-DSA cert
  Overall: +3-4KB per handshake

MTA-STS with PQC:
  HTTPS policy fetch needs PQC TLS
  Certificate chain validation

DANE TLSA:
  Hash-based (SHA-256) - quantum resistant
  No change needed for TLSA records
  Underlying TLS uses PQC
```

### 79. PQC Migration Timeline

Transition planning:

```
Phase 1 (Current - 2025): Preparation
  - Inventory all email infrastructure
  - Identify DKIM key locations
  - Document SPF include chains
  - Test PQC in lab environment

Phase 2 (2025-2027): Hybrid Deployment
  - Deploy hybrid TLS on MTAs
  - Test PQC DKIM with select partners
  - Monitor interoperability
  - Maintain classical fallback

Phase 3 (2027-2030): Gradual Adoption
  - Increase PQC-only connections
  - Deprecate RSA-2048 DKIM
  - Require hybrid or PQC TLS
  - Update MTA-STS policies

Phase 4 (2030+): PQC Default
  - PQC-only where supported
  - Classical for legacy only
  - Monitor for cryptographic breaks

RFC timeline (estimated):
  - DKIM PQC extension: Draft by 2025
  - TLS 1.3 PQC: RFC 9000+ series ongoing
  - SMTP PQC considerations: TBD
```

---

## Part XIV: Compliance and Automation

### 80. Compliance Requirements

Regulatory mandates:

```
PCI DSS 4.0:
  Requirement 4.2.1:
    "Strong cryptography is used to safeguard PAN during
     transmission over open, public networks"

  Email implications:
    - TLS required for email with cardholder data
    - MTA-STS or DANE recommended
    - Document email encryption policy

HIPAA:
  §164.312(e)(1):
    "Implement technical security measures to guard against
     unauthorized access to ePHI transmitted over networks"

  Email implications:
    - Encryption in transit (TLS)
    - Consider end-to-end encryption
    - Document transmission security

NIST 800-177 (Trustworthy Email):
  Recommendations:
    - Deploy SPF with -all
    - Deploy DKIM with ≥2048-bit RSA
    - Deploy DMARC with p=reject
    - Deploy STARTTLS
    - Consider DANE or MTA-STS

FedRAMP:
  SC-8 (Transmission Confidentiality):
    "Protect the confidentiality of transmitted information"

  Email controls:
    - TLS 1.2+ required
    - Certificate validation
    - DMARC enforcement
```

### 81. Audit Evidence

Documentation requirements:

```
DNS Record Evidence:
  # Capture current records with timestamps
  date >> email-audit.txt
  dig TXT example.com >> email-audit.txt
  dig TXT _dmarc.example.com >> email-audit.txt
  dig TXT selector._domainkey.example.com >> email-audit.txt
  dig TXT _smtp._tls.example.com >> email-audit.txt
  dig TXT _mta-sts.example.com >> email-audit.txt

DMARC Report Archive:
  - Store all aggregate reports (XML)
  - Store forensic reports if collected
  - Retention: Per policy (typically 1 year)
  - Format: Original + parsed JSON

TLS-RPT Report Archive:
  - Store all TLS reports (JSON)
  - Track failure remediation
  - Retention: Per policy

Configuration Evidence:
  - MTA configuration files
  - DKIM key locations (not private keys)
  - OpenDKIM/OpenDMARC configs
  - MTA-STS policy file

Monitoring Evidence:
  - Alert configurations
  - Dashboard screenshots
  - Incident response records

Third-Party Authorization:
  - List of authorized senders
  - SPF include justifications
  - DKIM delegation records
  - Vendor security assessments
```

### 82. CI/CD Integration

Automated verification:

```yaml
# .github/workflows/email-security.yml
name: Email Security Verification

on:
  schedule:
    - cron: '0 0 * * *'  # Daily
  workflow_dispatch:

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Check SPF
        run: |
          SPF=$(dig +short TXT ${{ vars.DOMAIN }} | grep "v=spf1")
          if [[ ! "$SPF" =~ "-all" ]]; then
            echo "::error::SPF missing hard fail (-all)"
            exit 1
          fi

      - name: Check DMARC
        run: |
          DMARC=$(dig +short TXT _dmarc.${{ vars.DOMAIN }})
          if [[ ! "$DMARC" =~ "p=reject" ]]; then
            echo "::warning::DMARC not at p=reject"
          fi

      - name: Check DKIM key strength
        run: |
          for SELECTOR in ${{ vars.DKIM_SELECTORS }}; do
            KEY=$(dig +short TXT ${SELECTOR}._domainkey.${{ vars.DOMAIN }})
            if [ -z "$KEY" ]; then
              echo "::error::DKIM selector $SELECTOR not found"
              exit 1
            fi
          done

      - name: Check MTA-STS
        run: |
          curl -sf https://mta-sts.${{ vars.DOMAIN }}/.well-known/mta-sts.txt \
            | grep -q "mode: enforce" || echo "::warning::MTA-STS not enforcing"

      - name: Check TLS-RPT
        run: |
          dig +short TXT _smtp._tls.${{ vars.DOMAIN }} | grep -q "v=TLSRPTv1" \
            || echo "::warning::TLS-RPT not configured"

      - name: Scan with QuReddy
        run: |
          qureddy scan email ${{ vars.DOMAIN }} --format sarif -o email.sarif
          if jq -e '.runs[].results[] | select(.level == "error")' email.sarif; then
            echo "::error::Critical email security findings"
            exit 1
          fi

      - name: Upload results
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: email.sarif
```

### 83. References

**Core RFCs:**
- RFC 5321 - SMTP
- RFC 5322 - Internet Message Format
- RFC 7208 - SPF
- RFC 6376 - DKIM Signatures
- RFC 7489 - DMARC
- RFC 8617 - ARC Protocol
- RFC 8601 - Authentication-Results Header
- RFC 8460 - SMTP TLS Reporting
- RFC 8461 - MTA-STS
- RFC 6698 - DANE TLSA
- RFC 7672 - DANE for SMTP
- RFC 8463 - DKIM Ed25519

**NIST Publications:**
- SP 800-45 - Guidelines on Electronic Mail Security
- SP 800-177 - Trustworthy Email
- SP 800-57 - Key Management

**Tools:**
- QuReddy - Email security scanning
- OpenDKIM - DKIM implementation
- OpenDMARC - DMARC implementation
- OpenARC - ARC implementation
- Postfix - MTA
- mta-sts-daemon - MTA-STS for Postfix/Exim
- parsedmarc - DMARC report parsing

**Verification:**
- MXToolbox - DNS and email testing
- DMARC Analyzer - Report aggregation
- Google Postmaster Tools - Delivery metrics
- Microsoft SNDS - Delivery metrics
- mail-tester.com - Deliverability testing
- dmarcian - DMARC analysis

**Standards Organizations:**
- M3AAWG - Messaging Anti-Abuse Working Group
- IETF dmarc WG - DMARC Working Group
- CA/Browser Forum - Certificate standards

---

