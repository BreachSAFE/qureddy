## TLS Security Masterclass: Part 1 (Sections 1-26)

---

# TLS Security Masterclass

**What can a TLS handshake tell you about cryptographic posture?**

A TLS handshake reveals the entire cryptographic negotiation between client and server: protocol versions, cipher suites, key exchange algorithms, certificate chains, and extensions. Each choice exposes strengths and weaknesses. This masterclass teaches you to analyze TLS connections from ClientHello to finished, understand post-quantum readiness, and verify your infrastructure with QuReddy.

---

## Part I: Foundation

### 1. TLS Cryptographic Signals

A TLS handshake reveals:

| Signal | What it means |
|---|---|
| `TLSv1.3` | Modern protocol version |
| `TLS_AES_256_GCM_SHA384` | AEAD cipher suite |
| `x25519` | ECDH key exchange |
| `x25519_kyber768` | Hybrid PQC key exchange |
| `ECDSA P-256` | Certificate signature |
| `OCSP stapling` | Revocation checking |

### 2. TLS Threat Model

TLS protects against:
- **Passive eavesdropping**: Encryption prevents interception
- **Active tampering**: Integrity prevents modification
- **Impersonation**: Certificates prove identity
- **Replay attacks**: Nonces prevent replay

TLS does not protect against:
- Compromised private keys
- Malicious certificate authorities
- Application-layer vulnerabilities
- Side-channel attacks

### 3. Trust Hierarchy

```
Root CA
    ↓ Cross-signed or self-signed
Intermediate CA
    ↓ Issues end-entity certificates
Server Certificate
    ↓ Presented in handshake
TLS Session
    ↓ Encrypted channel
Application Data
```

**Attack surface:** Each level can be compromised.

### 4. The TLS Handshake

TLS 1.3 handshake flow:

```
Client                                 Server
   |                                      |
   | -------- ClientHello ------------>   |
   |          + key_share                 |
   |          + signature_algorithms      |
   |          + supported_versions        |
   |                                      |
   | <------- ServerHello -------------   |
   |          + key_share                 |
   | <------- EncryptedExtensions -----   |
   | <------- Certificate -------------   |
   | <------- CertificateVerify -------   |
   | <------- Finished ----------------   |
   |                                      |
   | -------- Finished --------------->   |
   |                                      |
   | <======= Application Data =======>   |
```

### 5. Protocol Comparison

| Feature | TLS 1.2 | TLS 1.3 |
|---|---|---|
| Handshake RTT | 2-RTT | 1-RTT (0-RTT resumption) |
| Key Exchange | RSA, DHE, ECDHE | ECDHE, DHE only |
| Cipher Suites | 300+ | 5 |
| PFS Required | Optional | Mandatory |
| Record Encryption | CBC, GCM | AEAD only |
| Session Resumption | Session IDs, tickets | PSK, tickets |

---

## Part II: Protocol History

### 6. SSL Origins

Secure Sockets Layer:

**1995 - SSL 2.0:** Netscape
- First public release
- Serious cryptographic flaws
- MAC-then-encrypt

**1996 - SSL 3.0:** Netscape
- Protocol redesign
- Still vulnerable (POODLE)

### 7. TLS 1.0

**1999 - RFC 2246:**
- Renamed from SSL 3.1
- Minor security improvements
- BEAST vulnerability

**Deprecation:**
- PCI DSS prohibited: June 2018
- IETF deprecated: March 2021 (RFC 8996)

### 8. TLS 1.1

**2006 - RFC 4346:**
- Explicit IV for CBC
- Protection against BEAST
- Still vulnerable to other attacks

**Deprecation:**
- Same timeline as TLS 1.0
- RFC 8996: "MUST NOT be used"

### 9. TLS 1.2

**2008 - RFC 5246:**
- AEAD cipher suites
- SHA-256 minimum
- Flexible extensions
- Still widely deployed

**Key features:**
- Authenticated encryption (GCM, CCM)
- Signature hash negotiation
- Extended master secret

### 10. TLS 1.3

**2018 - RFC 8446:**
- Major protocol simplification
- Mandatory forward secrecy
- 1-RTT handshake
- Encrypted handshake messages

**Removed:**
- RSA key exchange
- CBC mode ciphers
- Compression
- Renegotiation

### 11. Post-Quantum TLS

**2024 - Hybrid key exchange:**

| Standard | Algorithm | Key Size |
|---|---|---|
| FIPS 203 | ML-KEM-768 | 1184 bytes |
| draft-ietf-tls-hybrid | x25519_mlkem768 | hybrid |
| Cloudflare | X25519Kyber768Draft00 | hybrid |

**Timeline:**
- 2024: Browser experiments
- 2025: IETF standardization
- 2027: Enterprise adoption

### 12. Cipher Suite Evolution

| Era | Cipher Suite | Security |
|---|---|---|
| 1990s | SSL_RSA_WITH_RC4_128_MD5 | Broken |
| 2000s | TLS_RSA_WITH_AES_128_CBC_SHA | Weak |
| 2010s | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 | Good |
| 2020s | TLS_AES_256_GCM_SHA384 | Strong |
| 2024+ | TLS_AES_256_GCM_SHA384 + hybrid KEM | PQC |

### 13. Certificate Evolution

| Era | Algorithm | Key Size | Status |
|---|---|---|---|
| 1990s | RSA-MD5 | 512-bit | Broken |
| 2000s | RSA-SHA1 | 1024-bit | Deprecated |
| 2010s | RSA-SHA256 | 2048-bit | Current |
| 2010s | ECDSA P-256 | 256-bit | Current |
| 2020s | Ed25519 | 256-bit | Emerging |
| 2024+ | ML-DSA-65 | 1952 bytes | PQC |

### 14. Key Exchange History

| Algorithm | Year | Status |
|---|---|---|
| RSA | 1977 | Deprecated (no PFS) |
| DHE | 1976 | Weak unless ≥2048-bit |
| ECDHE P-256 | 2000s | Current |
| X25519 | 2016 | Recommended |
| X25519+Kyber | 2024 | PQC hybrid |
| ML-KEM | 2024 | FIPS 203 |

### 15. HSTS and Preloading

HTTP Strict Transport Security:

**2012 - RFC 6797:**
```
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

**HSTS Preload:**
- Browser-shipped list
- Requires 1-year max-age
- 200,000+ domains preloaded

---

## Part III: Attack Encyclopedia

### 16. BEAST Attack

**CVE-2011-3389:** Browser Exploit Against SSL/TLS

**Mechanism:**
- CBC mode with predictable IV
- Chosen-plaintext attack
- Recovers session cookies

**Mitigations:**
- TLS 1.1+ (explicit IV)
- RC4 (broken, avoid)
- 1/n-1 record splitting

### 17. CRIME and BREACH

**CRIME (CVE-2012-4929):** Compression Ratio Info-leak Made Easy

**Mechanism:**
- TLS compression leaks plaintext length
- Chosen-plaintext with known prefix

**BREACH (CVE-2013-3587):**
- HTTP compression (gzip)
- Same attack principle

**Mitigation:** Disable compression.

### 18. Lucky Thirteen

**CVE-2013-0169:** CBC padding oracle timing attack

**Mechanism:**
- Timing difference in MAC verification
- 2^23 queries to decrypt

**Mitigations:**
- Constant-time MAC checking
- AEAD cipher suites

### 19. Heartbleed

**CVE-2014-0160:** OpenSSL heartbeat buffer over-read

**Mechanism:**
```
Heartbeat request: "HELLO" (5 bytes)
  Claimed length: 65535 bytes
Response: "HELLO" + 65530 bytes of memory
```

**Impact:**
- Private keys leaked
- Session data exposed
- 17% of servers affected

### 20. POODLE

**CVE-2014-3566:** Padding Oracle On Downgraded Legacy Encryption

**Mechanism:**
- SSL 3.0 CBC padding
- 256 requests per byte

**CVE-2014-8730:** TLS POODLE
- Same attack on TLS 1.0 implementations

**Mitigation:** Disable SSL 3.0.

### 21. FREAK

**CVE-2015-0204:** Factoring RSA Export Keys

**Mechanism:**
- Downgrade to 512-bit RSA_EXPORT
- Factor key in hours
- MitM decryption

**Root cause:** 1990s export restrictions.

### 22. Logjam

**CVE-2015-4000:** DHE downgrade to 512-bit

**Mechanism:**
- Downgrade to DHE_EXPORT
- 512-bit DH factorable
- 1024-bit DH vulnerable to nation-states

**Mitigation:** 2048-bit DH minimum.

### 23. DROWN

**CVE-2016-0800:** Decrypting RSA with Obsolete and Weakened eNcryption

**Mechanism:**
- SSLv2 enabled on any server sharing key
- Bleichenbacher oracle
- Cross-protocol attack

**Scale:** 33% of HTTPS servers vulnerable.

### 24. ROBOT

**CVE-2017-13099:** Return Of Bleichenbacher's Oracle Threat

**Mechanism:**
- RSA PKCS#1 v1.5 padding oracle
- Side channels in modern TLS stacks
- Facebook, Citrix, Cisco affected

**Mitigation:** Disable RSA key exchange.

### 25. Raccoon

**CVE-2020-1968:** DH timing attack

**Mechanism:**
- Timing leak in DH premaster secret
- Leading zeros reveal bits
- Server-side timing required

**Mitigation:** TLS 1.3 (no static DH).

### 26. Certificate Attacks

**CA compromises:**

| Year | CA | Impact |
|---|---|---|
| 2011 | DigiNotar | Iran MITM, 500+ certs |
| 2011 | Comodo | 9 rogue certs |
| 2012 | Trustwave | Subordinate CA abuse |
| 2015 | CNNIC | Unauthorized Google cert |
| 2017 | WoSign/StartCom | Backdated SHA-1 certs |

## TLS Security Masterclass: Part 2 (Sections 27-54)

---

## Part IV: Cipher Suites

### 27. Cipher Suite Structure

TLS 1.2 cipher suite naming:

```
TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
     │      │        │    │   │    │
     │      │        │    │   │    └─ PRF hash
     │      │        │    │   └────── Key size
     │      │        │    └────────── Mode
     │      │        └─────────────── Algorithm
     │      └──────────────────────── Authentication
     └─────────────────────────────── Key exchange
```

TLS 1.3 simplified:
```
TLS_AES_256_GCM_SHA384
     │    │   │    │
     │    │   │    └─ HKDF hash
     │    │   └────── Mode
     │    └────────── Key size
     └─────────────── Algorithm
```

### 28. Recommended Cipher Suites

TLS 1.3 (all recommended):
```
TLS_AES_256_GCM_SHA384
TLS_CHACHA20_POLY1305_SHA256
TLS_AES_128_GCM_SHA256
```

TLS 1.2 (best to worst acceptable):
```
TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
```

### 29. Weak Cipher Suites

| Cipher | Weakness | Action |
|---|---|---|
| `*_WITH_RC4_*` | RC4 broken | Remove |
| `*_WITH_3DES_*` | Sweet32 | Remove |
| `*_WITH_DES_*` | 56-bit key | Remove |
| `*_EXPORT_*` | 40/56-bit | Remove |
| `*_NULL_*` | No encryption | Remove |
| `*_WITH_*_CBC_*` | Padding oracle | Avoid |
| `TLS_RSA_WITH_*` | No PFS | Avoid |

### 30. Key Exchange Analysis

| Algorithm | PFS | PQC Safe | Recommendation |
|---|---|---|---|
| RSA | No | No | Disable |
| DHE-1024 | Yes | No | Disable |
| DHE-2048 | Yes | No | Accept |
| ECDHE P-256 | Yes | No | Accept |
| X25519 | Yes | No | Prefer |
| X25519+Kyber768 | Yes | Yes | Prefer |
| ML-KEM-768 | Yes | Yes | Future |

### 31. Signature Algorithms

Certificate and handshake signatures:

| Algorithm | Status | Notes |
|---|---|---|
| MD5 | Broken | Refuse |
| SHA-1 | Deprecated | Refuse |
| SHA-256 | Current | Accept |
| SHA-384 | Current | Accept |
| SHA-512 | Current | Accept |
| Ed25519 | Modern | Prefer |
| ML-DSA | PQC | Future |

### 32. AEAD Analysis

Authenticated Encryption with Associated Data:

| Mode | Speed | Safety | Notes |
|---|---|---|---|
| GCM | Fast (AES-NI) | Nonce-misuse catastrophic | Watch for IV reuse |
| CCM | Moderate | Nonce-misuse catastrophic | Less common |
| ChaCha20-Poly1305 | Fast (no AES-NI) | Nonce-misuse catastrophic | Mobile/software |
| CBC+HMAC | Slower | Padding oracle risk | TLS 1.2 only |

### 33. Perfect Forward Secrecy

PFS protects past sessions if long-term key compromised:

**With PFS (ephemeral key exchange):**
```
Session 1: ECDHE key pair → shared secret → session keys
Session 2: New ECDHE key pair → new shared secret → new session keys
```

**Without PFS (RSA key exchange):**
```
All sessions: Same RSA key → same decryption capability
Compromise: Decrypt all past and future traffic
```

---

## Part V: Certificate Validation

### 34. Certificate Chain

```
Root CA (self-signed, in trust store)
    │
    └── Intermediate CA (cross-signed)
            │
            └── End-entity certificate (server)
```

**Validation steps:**
1. Build chain to trusted root
2. Check each signature
3. Verify validity periods
4. Check revocation status
5. Verify name constraints
6. Check key usage

### 35. Certificate Fields

| Field | Purpose | Example |
|---|---|---|
| Subject | Identity | CN=example.com |
| Issuer | CA identity | CN=DigiCert |
| Serial | Unique ID | 0x0123456789 |
| Not Before | Start validity | Jan 1, 2024 |
| Not After | End validity | Jan 1, 2025 |
| Public Key | Cryptographic key | RSA 2048-bit |
| SAN | Subject Alt Names | DNS:www.example.com |
| Key Usage | Permitted uses | digitalSignature |

### 36. Extended Validation

| Type | Validation | Visual |
|---|---|---|
| DV | Domain control | Padlock |
| OV | Organization verified | Padlock |
| EV | Extended validation | Green bar (deprecated) |

**Reality:** All provide same encryption. EV visual indicators removed from browsers (2019).

### 37. Certificate Transparency

**RFC 6962:** Public audit logs

```
Certificate → CA → CT Log → SCT → Certificate
                     ↓
              Public Monitor → Alert
```

**SCT Delivery:**
- Embedded in certificate
- TLS extension
- OCSP stapling

### 38. Revocation Checking

| Method | Latency | Privacy | Reliability |
|---|---|---|---|
| CRL | High | Poor | Offline risk |
| OCSP | Medium | Poor | Soft fail |
| OCSP Stapling | Low | Good | Server-side |
| CRLite | Low | Good | Browser push |

### 39. Name Constraints

CA certificates can restrict issuance:

```
Name Constraints:
  Permitted:
    DNS:.example.com
  Excluded:
    DNS:.internal.example.com
```

**Use:** Limit subordinate CA scope.

### 40. Key Usage

| Bit | Usage | Example |
|---|---|---|
| digitalSignature | Sign handshake | ECDHE auth |
| keyEncipherment | Encrypt keys | RSA key exchange |
| keyAgreement | DH key exchange | ECDH |
| keyCertSign | Sign certificates | CA only |
| cRLSign | Sign CRLs | CA only |

---

## Part VI: TLS Extensions

### 41. Server Name Indication

SNI reveals hostname in ClientHello:

```
Extension: server_name
  Type: host_name
  Name: www.example.com
```

**Privacy:** Cleartext, enables censorship
**Solution:** Encrypted Client Hello (ECH)

### 42. ALPN

Application-Layer Protocol Negotiation:

```
Extension: application_layer_protocol_negotiation
  Protocols: h2, http/1.1
```

**Uses:**
- HTTP/2 negotiation
- gRPC protocol selection
- QUIC identification

### 43. Supported Groups

Elliptic curves and DH groups:

```
Extension: supported_groups
  Groups: x25519, secp256r1, x25519_kyber768
```

**Modern preference:**
1. x25519_kyber768 (PQC hybrid)
2. x25519
3. secp256r1 (P-256)
4. secp384r1 (P-384)

### 44. Signature Algorithms

Handshake signature preferences:

```
Extension: signature_algorithms
  Algorithms: ecdsa_secp256r1_sha256,
              rsa_pss_rsae_sha256,
              ed25519
```

### 45. Key Share

TLS 1.3 key exchange:

```
Extension: key_share
  Group: x25519
  Key Exchange: 32 bytes
```

**Optimization:** Send multiple key shares to avoid HelloRetryRequest.

### 46. Pre-Shared Key

Session resumption:

```
Extension: pre_shared_key
  Identities: ticket_0, ticket_1
  Binders: MAC_0, MAC_1
```

**0-RTT:** Early data with PSK (replay risk).

### 47. Encrypted Client Hello

Privacy enhancement (draft):

```
ClientHello:
  Outer: encrypted_client_hello extension
  Inner: real SNI, ALPN (encrypted)
```

**Deployment:** Cloudflare, Fastly testing (2024).

---

## Part VII: Verification

### 48. QuReddy TLS Scan

QuReddy scans TLS endpoints:

```bash
# Basic scan
qureddy scan tls example.com

# Specific port
qureddy scan tls example.com:8443

# Multiple hosts
qureddy scan tls host1.com host2.com host3.com

# JSON output
qureddy scan tls example.com --format json

# SARIF for CI
qureddy scan tls example.com --format sarif -o tls.sarif
```

**Findings:**
- Protocol versions
- Cipher suites
- Key exchange algorithms
- Certificate chain
- PQC readiness

### 49. Protocol Testing

Test supported versions:

```bash
# TLS 1.3 only
openssl s_client -connect example.com:443 -tls1_3

# TLS 1.2 only
openssl s_client -connect example.com:443 -tls1_2

# SSL 3.0 (should fail)
openssl s_client -connect example.com:443 -ssl3
```

### 50. Cipher Suite Testing

Enumerate cipher suites:

```bash
# Using nmap
nmap --script ssl-enum-ciphers -p 443 example.com

# Using testssl.sh
testssl.sh --cipher-per-proto example.com

# Using openssl
openssl ciphers -v 'ALL:eNULL' | while read cipher rest; do
  openssl s_client -cipher "$cipher" -connect example.com:443 2>&1 | grep -q "Cipher is" && echo "$cipher"
done
```

### 51. Certificate Testing

Examine certificate chain:

```bash
# Full chain
openssl s_client -connect example.com:443 -showcerts

# Certificate details
openssl s_client -connect example.com:443 2>/dev/null | \
  openssl x509 -noout -text

# Expiry check
openssl s_client -connect example.com:443 2>/dev/null | \
  openssl x509 -noout -dates
```

### 52. Good vs Bad Configuration

**Good configuration:**
```
Protocol:    TLS 1.3, TLS 1.2
Key Exchange: X25519, X25519+Kyber768
Cipher:      TLS_AES_256_GCM_SHA384
Certificate: ECDSA P-256, SHA-256
Chain:       Complete, no self-signed
OCSP:        Stapled
HSTS:        max-age=31536000; includeSubDomains; preload
```

**Bad configuration:**
```
Protocol:    TLS 1.0, TLS 1.1, SSL 3.0
Key Exchange: RSA, DHE-1024
Cipher:      RC4, 3DES, CBC
Certificate: RSA-SHA1, 1024-bit
Chain:       Incomplete, expired
OCSP:        Not stapled
HSTS:        Missing
```

### 53. Severity Classification

QuReddy finding severity:

| Finding | Severity |
|---|---|
| SSL 2.0/3.0 enabled | Critical |
| TLS 1.0/1.1 enabled | High |
| RC4 cipher | Critical |
| 3DES cipher | High |
| RSA key exchange | High |
| DHE < 2048-bit | High |
| Expired certificate | Critical |
| Self-signed certificate | High |
| SHA-1 signature | High |
| Missing HSTS | Medium |
| No PQC key exchange | Info |

### 54. Hardening Checklist

```
[ ] TLS 1.3 enabled
[ ] TLS 1.2 as fallback only
[ ] TLS 1.0/1.1 disabled
[ ] SSL 2.0/3.0 disabled
[ ] ECDHE or DHE-2048+ only
[ ] No RSA key exchange
[ ] AES-GCM or ChaCha20-Poly1305 only
[ ] No RC4, 3DES, CBC
[ ] RSA 2048+ or ECDSA P-256+
[ ] SHA-256+ signatures
[ ] Complete certificate chain
[ ] OCSP stapling enabled
[ ] HSTS with preload
[ ] Certificate Transparency
[ ] Consider PQC hybrid key exchange
```

## TLS Security Masterclass: Part 3 (Sections 55-68)

---

## Part VIII: Advanced Topics

### 55. TLS 1.3 0-RTT

Early data risks:

```
Client                              Server
   |                                   |
   | --- ClientHello + early_data ---> |
   |     [Encrypted request data]      |
   |                                   |
   | <--- ServerHello + accept ------  |
```

**Risks:**
- Replay attacks possible
- No forward secrecy for 0-RTT data
- Must be idempotent requests only

**Mitigations:**
- Server-side replay detection
- Limit to safe HTTP methods (GET)
- Short ticket lifetimes

### 56. Session Resumption

TLS 1.2 vs 1.3 resumption:

| Feature | TLS 1.2 | TLS 1.3 |
|---|---|---|
| Mechanism | Session ID, tickets | PSK, tickets |
| Server state | Session cache | Stateless tickets |
| Forward secrecy | Optional | Mandatory (DHE-PSK) |
| 0-RTT | No | Yes (optional) |

### 57. Certificate Pinning

Lock in expected certificates:

**HTTP Public Key Pinning (HPKP):** Deprecated (too dangerous)

**Modern alternatives:**
- Mobile app cert pinning
- Expect-CT header
- CAA DNS records

```
# CAA record
example.com. CAA 0 issue "letsencrypt.org"
example.com. CAA 0 issuewild ";"
```

### 58. TLS Interception

Corporate TLS inspection:

```
Client <---> Proxy <---> Server
        TLS      TLS
      (proxy     (original
       cert)      cert)
```

**Detection:**
- Certificate issuer check
- Expected fingerprint mismatch
- Unexpected intermediate CAs

### 59. QUIC and HTTP/3

TLS 1.3 integrated transport:

**Features:**
- TLS 1.3 built into QUIC
- 0-RTT connection establishment
- Encrypted transport headers
- Multiplexed streams

**Crypto:**
- Same cipher suites as TLS 1.3
- Key schedule integrated with QUIC

### 60. Encrypted Client Hello

Privacy enhancement:

```
Outer ClientHello:
  server_name: cloudflare-ech.com (service provider)
  encrypted_client_hello: [encrypted inner ClientHello]

Inner ClientHello (encrypted):
  server_name: private-site.com (actual target)
  ALPN, etc.
```

**Deployment:** Cloudflare, Fastly (2024)

---

## Part IX: Configuration

### 61. OpenSSL Configuration

Modern OpenSSL settings:

```ini
# openssl.cnf
[ssl_conf]
system_default = system_default_sect

[system_default_sect]
MinProtocol = TLSv1.2
CipherString = DEFAULT:!aNULL:!eNULL:!MD5:!3DES:!RC4
Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
Groups = x25519:secp256r1:x448:secp384r1
```

### 62. Nginx Configuration

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
ssl_prefer_server_ciphers off;
ssl_session_timeout 1d;
ssl_session_cache shared:SSL:10m;
ssl_session_tickets off;
ssl_stapling on;
ssl_stapling_verify on;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
```

### 63. Apache Configuration

```apache
SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1
SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
SSLHonorCipherOrder off
SSLSessionTickets off
SSLUseStapling on
SSLStaplingCache shmcb:/var/run/ocsp(128000)
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
```

### 64. HAProxy Configuration

```haproxy
global
    ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets
    tune.ssl.default-dh-param 2048

frontend https
    bind *:443 ssl crt /etc/haproxy/certs/ alpn h2,http/1.1
    http-response set-header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
```

### 65. CI/CD Integration

Continuous TLS monitoring:

```yaml
# GitHub Actions
- name: TLS Security Scan
  run: |
    qureddy scan tls ${{ vars.DOMAIN }} \
      --format sarif \
      -o tls-security.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v2
  with:
    sarif_file: tls-security.sarif

- name: Fail on critical findings
  run: |
    qureddy scan tls ${{ vars.DOMAIN }} \
      --exit-code 1 \
      --severity critical
```

---

## Part X: Evidence Export

### 66. Export Formats

Generate compliance evidence:

```bash
# SARIF for security tools
qureddy scan tls example.com --format sarif -o tls.sarif.json

# JSON for integration
qureddy scan tls example.com --format json -o tls.json

# CBOM for inventory
qureddy scan tls example.com --format cbom -o tls-cbom.json

# PDF for reports
qureddy scan tls example.com --format pdf -o tls-report.pdf

# OCSF for SIEM
qureddy scan tls example.com --format ocsf -o tls-ocsf.json
```

### 67. Best Practices Summary

| Practice | Benefit |
|---|---|
| TLS 1.3 | Modern security, 1-RTT |
| ECDHE/X25519 | Forward secrecy |
| AES-GCM | Authenticated encryption |
| HSTS preload | Force HTTPS |
| OCSP stapling | Fast revocation check |
| Certificate Transparency | Detect misissuance |
| CAA records | Restrict CA issuance |
| Short cert lifetime | Limit exposure |
| PQC hybrid | Future-proof key exchange |

---

## Part XI: References

### 68. References

**RFCs:**
- RFC 8446 - TLS 1.3
- RFC 5246 - TLS 1.2
- RFC 8996 - Deprecating TLS 1.0 and TLS 1.1
- RFC 6797 - HSTS
- RFC 6962 - Certificate Transparency
- RFC 8484 - DNS over HTTPS
- RFC 9000 - QUIC Transport
- RFC 9001 - Using TLS with QUIC

**NIST:**
- SP 800-52 Rev. 2 - TLS Implementation Guidelines
- SP 800-57 - Key Management
- SP 800-131A - Transitioning Cryptographic Algorithms
- IR 8547 - Transition to Post-Quantum Cryptography
- FIPS 203 - ML-KEM (Kyber)

**CWEs:**
- CWE-295 - Improper Certificate Validation
- CWE-319 - Cleartext Transmission of Sensitive Information
- CWE-326 - Inadequate Encryption Strength
- CWE-327 - Use of Broken or Risky Cryptographic Algorithm
- CWE-757 - Selection of Less-Secure Algorithm During Negotiation

**CVEs:**
- CVE-2011-3389 - BEAST
- CVE-2014-0160 - Heartbleed
- CVE-2014-3566 - POODLE
- CVE-2015-0204 - FREAK
- CVE-2015-4000 - Logjam
- CVE-2016-0800 - DROWN
- CVE-2017-13099 - ROBOT

**Tools:**
- testssl.sh - Comprehensive TLS testing
- sslyze - Python TLS scanner
- sslscan - OpenSSL-based scanner
- Qualys SSL Labs - Online testing
- Mozilla Observatory - Configuration checker
- crt.sh - Certificate Transparency search

**Guides:**
- Mozilla SSL Configuration Generator
- OWASP TLS Cheat Sheet
- CA/Browser Forum Baseline Requirements

---

*Agent: claude-opus-4-5*
