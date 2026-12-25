## DNS Security Masterclass: Part 1 (Sections 1-26)

---

# DNS Security Masterclass

**How DNS cryptography protects domain resolution from tampering and surveillance.**

DNS underlies every internet service. DNSSEC authenticates responses. DoH and DoT encrypt queries. CAA and TLSA records constrain certificate issuance. This masterclass covers DNS security from protocol to deployment.

---

## Part I: Foundation

### 1. DNS Security Layers

Protection mechanisms:

| Layer | Technology | Protection |
|---|---|---|
| Authenticity | DNSSEC | Response integrity |
| Privacy | DoH, DoT | Query encryption |
| Issuance | CAA | CA constraints |
| Binding | DANE/TLSA | Certificate pinning |
| Routing | RPKI | BGP security |

### 2. Threat Model

DNS attack vectors:

| Attack | Method | Impact |
|---|---|---|
| Cache poisoning | Forge responses | Redirect traffic |
| Query surveillance | Passive monitoring | Privacy breach |
| MITM | Intercept queries | Full compromise |
| BGP hijack | Route hijacking | DNS takeover |
| Registrar attack | Account compromise | Domain theft |

### 3. DNSSEC Overview

Authentication chain:

```
Root Zone (.)
    ↓ signed by root KSK
TLD (.com)
    ↓ signed by .com KSK
Domain (example.com)
    ↓ signed by domain KSK
Records (A, MX, TXT)
    ↓ signed by domain ZSK
```

### 4. DNS Encryption

Query privacy:

| Protocol | Port | Transport |
|---|---|---|
| DNS (plain) | 53 | UDP/TCP |
| DoT | 853 | TLS |
| DoH | 443 | HTTPS |
| DoQ | 853 | QUIC |
| DNSCrypt | 443 | Custom |

### 5. Certificate Controls

DNS-based certificate security:

| Record | Purpose |
|---|---|
| CAA | Authorize CAs |
| TLSA | Pin certificates |
| CNAME | Alias validation |
| TXT | Domain validation |

---

## Part II: DNSSEC

### 6. DNSSEC Records

Record types:

| Record | Purpose |
|---|---|
| DNSKEY | Public keys |
| RRSIG | Signature |
| DS | Delegation signer |
| NSEC | Authenticated denial |
| NSEC3 | Hashed denial |

### 7. Key Types

DNSSEC key hierarchy:

| Key | Role | Lifetime |
|---|---|---|
| KSK | Key Signing Key | 1-2 years |
| ZSK | Zone Signing Key | 1-3 months |
| CSK | Combined Key | 1 year |

### 8. Signature Algorithms

DNSSEC algorithm support:

| ID | Algorithm | Status |
|---|---|---|
| 5 | RSASHA1 | Deprecated |
| 7 | RSASHA1-NSEC3 | Deprecated |
| 8 | RSASHA256 | Standard |
| 10 | RSASHA512 | Standard |
| 13 | ECDSAP256SHA256 | Recommended |
| 14 | ECDSAP384SHA384 | Recommended |
| 15 | ED25519 | Modern |
| 16 | ED448 | Modern |

### 9. Chain of Trust

Validation path:

```bash
# Query with DNSSEC validation
dig +dnssec +multiline example.com

# Check DS record
dig DS example.com @8.8.8.8

# Verify DNSKEY
dig DNSKEY example.com +dnssec
```

### 10. NSEC vs NSEC3

Denial of existence:

| Type | Mechanism | Drawback |
|---|---|---|
| NSEC | Plain names | Zone enumeration |
| NSEC3 | Hashed names | Offline cracking |
| NSEC5 | PQC hashing | Future |

### 11. Key Rollover

ZSK rollover methods:

| Method | Steps | Downtime |
|---|---|---|
| Pre-publish | Add new, sign, remove old | None |
| Double-sign | Sign with both keys | None |
| Algorithm roll | New algorithm transition | Risk |

### 12. KSK Rollover

Root KSK ceremony:

| Step | Action |
|---|---|
| Generate | Air-gapped HSM |
| Publish | Add to root zone |
| Wait | DS propagation |
| Sign | Use new KSK |
| Revoke | Remove old KSK |

---

## Part III: DNS Privacy

### 13. DNS over TLS (DoT)

Encrypted DNS queries:

```bash
# Query with DoT using kdig
kdig @1.1.1.1 +tls example.com

# OpenSSL DoT test
openssl s_client -connect 1.1.1.1:853 -servername cloudflare-dns.com
```

### 14. DNS over HTTPS (DoH)

HTTPS-based DNS:

```bash
# DoH query
curl -H "accept: application/dns-json" \
  "https://cloudflare-dns.com/dns-query?name=example.com&type=A"

# DoH with wire format
curl -H "accept: application/dns-message" \
  "https://dns.google/dns-query?dns=q80BAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
```

### 15. DNS over QUIC (DoQ)

QUIC transport:

| Feature | DoT | DoH | DoQ |
|---|---|---|---|
| Transport | TCP+TLS | TCP+TLS+HTTP | QUIC |
| Port | 853 | 443 | 853 |
| Latency | 2-3 RTT | 2-3 RTT | 1 RTT |
| Multiplexing | No | Yes | Yes |

### 16. Oblivious DoH (ODoH)

Privacy proxy:

```
Client → Proxy → Resolver → Answer
         ↑
    Cannot see query
```

| Component | Knows |
|---|---|
| Proxy | Client IP |
| Resolver | Query content |
| Neither | Both |

### 17. Provider Selection

Public resolvers:

| Provider | DoT | DoH | DoQ |
|---|---|---|---|
| Cloudflare | 1.1.1.1 | cloudflare-dns.com | Yes |
| Google | 8.8.8.8 | dns.google | No |
| Quad9 | 9.9.9.9 | dns.quad9.net | Yes |
| NextDNS | Custom | Custom | Yes |

### 18. Client Configuration

Enable encrypted DNS:

| OS | Method |
|---|---|
| macOS | System Preferences → Network → DNS |
| iOS | Settings → Privacy → DNS |
| Windows | Settings → Network → DNS |
| Android | Private DNS setting |
| Linux | systemd-resolved |

---

## Part IV: CAA Records

### 19. CAA Overview

Certificate Authority Authorization:

```dns
example.com.  CAA  0 issue "letsencrypt.org"
example.com.  CAA  0 issuewild "letsencrypt.org"
example.com.  CAA  0 iodef "mailto:security@example.com"
```

### 20. CAA Properties

Record tags:

| Tag | Purpose |
|---|---|
| issue | Authorize CA for domain |
| issuewild | Authorize CA for wildcard |
| iodef | Report violations |
| contactemail | ACME contact |
| contactphone | Contact phone |

### 21. CAA Policy Examples

Common configurations:

```dns
# Single CA
example.com.  CAA  0 issue "letsencrypt.org"
example.com.  CAA  0 issuewild ";"

# Multiple CAs
example.com.  CAA  0 issue "letsencrypt.org"
example.com.  CAA  0 issue "digicert.com"

# Deny all issuance
example.com.  CAA  0 issue ";"
```

### 22. CAA Validation

CA compliance check:

```bash
# Query CAA records
dig CAA example.com

# Check parent domains
dig CAA com
dig CAA .
```

### 23. CAA and DNSSEC

Signed CAA records:

| Scenario | Security |
|---|---|
| CAA + DNSSEC | Full protection |
| CAA only | MITM possible |
| DNSSEC only | No CA constraint |

### 24. CAA Reporting

Violation notification:

```dns
# Email reporting
example.com.  CAA  0 iodef "mailto:security@example.com"

# HTTPS reporting
example.com.  CAA  0 iodef "https://example.com/caa-report"
```

### 25. CAA Best Practices

| Practice | Benefit |
|---|---|
| Enable CAA | Prevent mis-issuance |
| Specify issuewild | Control wildcards |
| Enable iodef | Get violation alerts |
| Sign with DNSSEC | Prevent CAA bypass |
| Audit CT logs | Detect violations |

### 26. CAA Limitations

What CAA cannot prevent:

| Gap | Explanation |
|---|---|
| CA compromise | CA ignores CAA |
| BGP hijack | Redirect validation |
| DNS hijack | Forge CAA response |
| Subdomain takeover | Dangling CNAME |

## DNS Security Masterclass: Part 2 (Sections 27-54)

---

## Part V: DANE/TLSA

### 27. DANE Overview

DNS-Based Authentication of Named Entities:

```
TLSA record → Certificate constraint
     ↓
   DNSSEC signed
     ↓
   Resolver validates
     ↓
   Client enforces
```

### 28. TLSA Record Format

Record structure:

```dns
_443._tcp.example.com. TLSA 3 1 1 <hash>

Usage | Selector | Matching Type | Certificate Data
  3   |    1     |      1        |   SHA-256 hash
```

### 29. TLSA Usage Field

Certificate constraint type:

| Value | Name | Meaning |
|---|---|---|
| 0 | PKIX-TA | CA constraint |
| 1 | PKIX-EE | End-entity constraint |
| 2 | DANE-TA | Trust anchor |
| 3 | DANE-EE | End-entity pin |

### 30. TLSA Selector Field

Certificate element:

| Value | Selector | Use |
|---|---|---|
| 0 | Full certificate | Complete cert |
| 1 | SubjectPublicKeyInfo | Public key only |

### 31. TLSA Matching Type

Hash algorithm:

| Value | Algorithm | Output |
|---|---|---|
| 0 | Exact | Full data |
| 1 | SHA-256 | 32 bytes |
| 2 | SHA-512 | 64 bytes |

### 32. TLSA Generation

Create TLSA records:

```bash
# Generate TLSA for certificate
openssl x509 -in cert.pem -noout -pubkey | \
  openssl pkey -pubin -outform DER | \
  openssl dgst -sha256 -binary | \
  xxd -p -c 256

# Using ldns
ldns-dane create example.com 443 3 1 1

# Using hash-slinger
tlsa --create --selector 1 --mtype 1 example.com
```

### 33. DANE for SMTP

MTA-STS alternative:

```dns
_25._tcp.mail.example.com. TLSA 3 1 1 <hash>
_smtp._tcp.example.com.    TLSA 2 1 1 <hash>
```

### 34. DANE Validation

Client verification:

```bash
# Test DANE with OpenSSL
openssl s_client -connect example.com:443 -dane_tlsa_domain example.com

# Using ldns-dane
ldns-dane verify example.com 443
```

### 35. DANE Deployment

| Requirement | Purpose |
|---|---|
| DNSSEC signed zone | Authenticate TLSA |
| TLSA records | Pin certificates |
| Client support | Enforce constraints |
| Monitoring | Detect mismatches |

---

## Part VI: DNS Attacks

### 36. Cache Poisoning

Attack mechanism:

```
Attacker                     Resolver
    |                           |
    |-- Flood responses ------->|
    |   (guessed transaction ID)|
    |                           |
    |   Victim query            |
    |   example.com A?          |
    |                           |
    |   Inject false response   |
    |   example.com → 6.6.6.6   |
```

### 37. Kaminsky Attack

Amplified poisoning:

| Step | Action |
|---|---|
| 1 | Query random.example.com |
| 2 | Flood responses with authority |
| 3 | Inject NS for example.com |
| 4 | Control entire zone |

### 38. MITM on DNS

Interception points:

| Location | Attack |
|---|---|
| Client to resolver | Query manipulation |
| Resolver to auth | Response spoofing |
| BGP level | Redirect resolver |
| ISP level | Transparent proxy |

### 39. Zone Walking

NSEC enumeration:

```bash
# Enumerate zone with NSEC
ldns-walk example.com

# NSEC3 hashcat attack
hashcat -m 8300 nsec3_hashes.txt wordlist.txt
```

### 40. DNS Amplification

DDoS vector:

| Query | Response | Amplification |
|---|---|---|
| ANY | Full zone | 70x |
| TXT | Large record | 50x |
| DNSSEC | Signatures | 40x |

### 41. Subdomain Takeover

Dangling DNS:

```dns
# Vulnerable CNAME
shop.example.com. CNAME app.heroku.com.
# If app.heroku.com is unclaimed, attacker claims it
```

---

## Part VII: Monitoring

### 42. QuReddy DNS Scanning

Scan DNS configuration:

```bash
# Check domain DNS security
qureddy scan dns example.com --format cbom

# Check DNSSEC status
qureddy scan dns example.com --dnssec --format json

# Scan CAA records
qureddy scan dns example.com --caa --format sarif
```

### 43. DNSSEC Validation

Check signature chain:

```bash
# Validate DNSSEC
dig +dnssec +cd example.com

# Check DS records
dig DS example.com @8.8.8.8

# Verify chain
delv @8.8.8.8 example.com A +rtrace
```

### 44. Certificate Transparency

Monitor DNS-related issuance:

```bash
# Query CT logs
curl "https://crt.sh/?q=%.example.com&output=json" | jq '.[] | .name_value'

# Check CAA violations
grep -v "letsencrypt" ct_results.json
```

### 45. DNS Query Logging

Monitor resolution:

| Source | Data |
|---|---|
| Resolver logs | Query volume, failures |
| Passive DNS | Historical lookups |
| Netflow | DNS traffic patterns |
| RPZ feeds | Threat intelligence |

### 46. DANE Monitoring

TLSA record health:

```bash
# Check TLSA validity
ldns-dane verify example.com 443

# Monitor certificate changes
tlsa --verify example.com 443

# Alert on mismatch
qureddy scan dns example.com --dane --warn
```

---

## Part VIII: Implementation

### 47. DNSSEC Signing

Zone signing setup:

```bash
# Generate KSK
dnssec-keygen -f KSK -a ECDSAP256SHA256 example.com

# Generate ZSK
dnssec-keygen -a ECDSAP256SHA256 example.com

# Sign zone
dnssec-signzone -S -K keys/ -o example.com zone.db
```

### 48. Automated DNSSEC

Managed signing:

| Provider | Method |
|---|---|
| Cloudflare | Automatic |
| Route53 | One-click |
| Google Cloud | Managed |
| BIND | dnssec-policy |

### 49. DoT Server Setup

DNS over TLS server:

```yaml
# Unbound configuration
server:
  tls-port: 853
  tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt
  tls-service-key: /etc/unbound/server.key
  tls-service-pem: /etc/unbound/server.pem
```

### 50. DoH Server Setup

DNS over HTTPS server:

```yaml
# dnsdist configuration
addDOHLocal("0.0.0.0:443", "/etc/ssl/server.pem", "/etc/ssl/server.key", "/dns-query")
```

### 51. Response Policy Zones

Threat blocking:

```dns
# Block malicious domain
malware.com.rpz-nsdname   CNAME .
phishing.com.rpz-nsdname  CNAME .

# Redirect to sinkhole
*.malware.com   A   192.168.1.1
```

### 52. Split-Horizon DNS

Internal vs external resolution:

| View | Scope | Records |
|---|---|---|
| Internal | Corporate network | Private IPs |
| External | Internet | Public IPs |

### 53. DNS Firewall

Query filtering:

| Rule | Action |
|---|---|
| Known malware | Block |
| DGA domains | Block |
| Typosquatting | Alert |
| New domains | Monitor |

### 54. DNSSEC Troubleshooting

Common issues:

| Symptom | Cause | Fix |
|---|---|---|
| SERVFAIL | Signature expired | Re-sign zone |
| No validation | Missing DS | Update registrar |
| Partial validation | Algorithm mismatch | Check resolver |
| Resolution failure | NSEC denial | Check coverage |

## DNS Security Masterclass: Part 3 (Sections 55-68)

---

## Part IX: Post-Quantum DNS

### 55. PQC Signatures in DNSSEC

Quantum-resistant algorithms:

| Algorithm | Signature Size | Public Key |
|---|---|---|
| RSA-2048 | 256 bytes | 256 bytes |
| ECDSA P-256 | 64 bytes | 64 bytes |
| ML-DSA-44 | 2420 bytes | 1312 bytes |
| SLH-DSA-128s | 7856 bytes | 32 bytes |

### 56. DNSSEC PQC Challenges

Migration constraints:

| Challenge | Impact |
|---|---|
| Signature size | UDP fragmentation |
| Response size | TCP fallback |
| Validation time | Resolver latency |
| Key rollover | Algorithm transition |

### 57. Hybrid DNSSEC

Dual signatures:

```
RRSIG (classical) + RRSIG (PQC)
     ↓
Both must validate
     ↓
Gradual migration
```

### 58. DNS Transport Security

Future directions:

| Technology | PQC Status |
|---|---|
| DoT | ML-KEM in TLS 1.3 |
| DoH | ML-KEM in HTTPS |
| DoQ | ML-KEM in QUIC |
| DNSSEC | ML-DSA, SLH-DSA |

---

## Part X: Enterprise Deployment

### 59. DNS Architecture

Enterprise design:

```
External DNS (public)
       ↓
DMZ resolvers
       ↓
Internal recursive
       ↓
Active Directory DNS
       ↓
Endpoints
```

### 60. DNS Security Zones

Network segmentation:

| Zone | DNS Server | Features |
|---|---|---|
| Public | External auth | DNSSEC, CAA |
| DMZ | Forwarding | DoT upstream |
| Internal | Recursive | RPZ, logging |
| Management | Restricted | ACLs |

### 61. High Availability

DNS resilience:

| Pattern | Implementation |
|---|---|
| Geographic | Multi-region NS |
| Anycast | Same IP, multiple PoPs |
| Primary/Secondary | Zone transfer |
| Load balancing | DNS-based failover |

### 62. DNS Logging

Audit requirements:

| Field | Purpose |
|---|---|
| Timestamp | Timeline |
| Client IP | Source |
| Query name | Target |
| Query type | Record type |
| Response code | Status |
| Response time | Performance |

---

## Part XI: Compliance

### 63. DNS Security Standards

Regulatory requirements:

| Standard | DNS Requirements |
|---|---|
| NIST 800-53 | SC-20, SC-21, SC-22 |
| PCI DSS 4.0 | Requirement 1.4 |
| HIPAA | Access controls |
| SOC 2 | CC6.1 |

### 64. DNS Audit Checklist

Verification items:

```
[ ] DNSSEC enabled and valid
[ ] CAA records present
[ ] DoT/DoH for privacy
[ ] DANE/TLSA for binding
[ ] Query logging enabled
[ ] RPZ threat feeds
[ ] Zone transfer restricted
[ ] AXFR over TLS
[ ] Registry lock enabled
[ ] Multi-factor registrar auth
```

### 65. CI/CD Integration

Automated DNS security:

```yaml
- name: DNS security scan
  run: |
    qureddy scan dns example.com --format sarif -o dns.sarif

- name: Check findings
  run: |
    if jq -e '.runs[].results | length > 0' dns.sarif; then
      exit 1
    fi
```

---

## Part XII: References

### 66. Export Formats

Generate evidence:

```bash
# CBOM with DNS inventory
qureddy scan dns example.com --format cbom -o dns-cbom.json

# SARIF findings
qureddy scan dns example.com --format sarif -o dns.sarif

# JSON report
qureddy scan dns example.com --format json -o dns-report.json
```

### 67. Best Practices Summary

| Practice | Benefit |
|---|---|
| Enable DNSSEC | Response integrity |
| Use DoT/DoH | Query privacy |
| Publish CAA | Constrain CAs |
| Deploy DANE | Certificate binding |
| Enable logging | Threat detection |
| Use RPZ | Malware blocking |
| Monitor CT | Detect mis-issuance |
| Registry lock | Prevent hijack |

### 68. References

**RFCs:**
- RFC 4033 - DNSSEC Introduction
- RFC 4034 - DNSSEC Resource Records
- RFC 4035 - DNSSEC Protocol Modifications
- RFC 5155 - NSEC3
- RFC 6698 - DANE/TLSA
- RFC 6844 - CAA
- RFC 7671 - DANE Updates
- RFC 7858 - DNS over TLS
- RFC 8484 - DNS over HTTPS
- RFC 9250 - DNS over QUIC

**NIST:**
- SP 800-81 - Secure DNS Deployment
- SP 800-53 - SC-20, SC-21, SC-22

**Tools:**
- QuReddy - DNS security scanning
- ldns-dane - DANE verification
- delv - DNSSEC debugging
- kdig - DNS query tool
- Unbound - Recursive resolver
- PowerDNS - Authoritative server
- dnsdist - DNS load balancer

**Resources:**
- ICANN - DNSSEC Deployment
- Cloudflare - DNS Security
- crt.sh - Certificate Transparency

---

*Agent: claude-opus-4-5*
