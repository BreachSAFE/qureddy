## DTLS Security Masterclass: Part 1 (Sections 1-26)

---

# DTLS Security Masterclass

**How Datagram TLS secures UDP-based protocols from interception and tampering.**

DTLS brings TLS security to unreliable transports. WebRTC, VoIP, and IoT protocols use DTLS for real-time encryption. This masterclass covers DTLS from protocol mechanics to deployment.

---

## Part I: Foundation

### 1. DTLS Overview

TLS for datagrams:

| Aspect | TLS | DTLS |
|---|---|---|
| Transport | TCP | UDP |
| Ordering | Guaranteed | Unreliable |
| Retransmission | TCP handles | DTLS handles |
| Fragmentation | TCP handles | DTLS handles |
| Use cases | Web, email | VoIP, gaming |

### 2. DTLS Versions

Protocol evolution:

| Version | Base | Status |
|---|---|---|
| DTLS 1.0 | TLS 1.1 | Deprecated |
| DTLS 1.2 | TLS 1.2 | Current |
| DTLS 1.3 | TLS 1.3 | Emerging |

### 3. Use Cases

DTLS applications:

| Protocol | Purpose |
|---|---|
| WebRTC | Browser real-time |
| SRTP/SRTCP | Media encryption |
| CoAP | IoT messaging |
| VPN | UDP tunnels |
| SIP/RTP | VoIP |
| QUIC | HTTP/3 transport |

### 4. Threat Model

Attack vectors:

| Attack | Method | DTLS Protection |
|---|---|---|
| Eavesdropping | Packet capture | Encryption |
| Replay | Duplicate packets | Sequence numbers |
| Tampering | Modify payload | MAC authentication |
| MITM | Interception | Certificate verification |
| DoS | Flood handshakes | Cookie exchange |

### 5. DTLS vs TLS Differences

Protocol adaptations:

| Feature | TLS | DTLS |
|---|---|---|
| Record layer | Stream | Datagram |
| Sequence numbers | Implicit | Explicit |
| Retransmission | None | Handshake retransmit |
| Anti-replay | None | Sliding window |
| Cookie | None | DoS protection |

---

## Part II: Protocol Mechanics

### 6. Record Layer

DTLS record format:

```
struct {
    ContentType type;
    ProtocolVersion version;
    uint16 epoch;
    uint48 sequence_number;
    uint16 length;
    opaque fragment[length];
} DTLSRecord;
```

### 7. Epoch and Sequence

State tracking:

| Field | Purpose |
|---|---|
| epoch | Key generation counter |
| sequence_number | Per-epoch packet order |
| epoch change | New keys activated |

### 8. Handshake Layer

Message format:

```
struct {
    HandshakeType msg_type;
    uint24 length;
    uint16 message_seq;
    uint24 fragment_offset;
    uint24 fragment_length;
    opaque body[fragment_length];
} Handshake;
```

### 9. Handshake Retransmission

Timer behavior:

| State | Action |
|---|---|
| Initial | Send, start timer |
| Timeout | Retransmit, double timer |
| Received | Stop timer, proceed |
| Max retries | Abort handshake |

### 10. Message Fragmentation

Large message handling:

```
Full Message (4000 bytes)
    ↓
Fragment 1: offset=0, length=1200
Fragment 2: offset=1200, length=1200
Fragment 3: offset=2400, length=1200
Fragment 4: offset=3600, length=400
```

### 11. Anti-Replay Window

Duplicate detection:

```
Window size: 64 packets

Received sequence: [1, 2, 3, 5, 6, 8]
Window position: 8

Packet 7: Accept (in window, unseen)
Packet 2: Reject (already seen)
Packet 100: Accept (advance window)
Packet 3: Reject (behind window)
```

### 12. Cookie Exchange

DoS prevention:

```
Client                              Server
   |                                   |
   |---- ClientHello ----------------->|
   |<--- HelloVerifyRequest + Cookie --|
   |---- ClientHello + Cookie -------->|
   |<--- ServerHello -----------------|
   |           ... continues ...       |
```

---

## Part III: DTLS 1.2

### 13. Cipher Suites

DTLS 1.2 algorithms:

| Suite | Key Exchange | Cipher | MAC |
|---|---|---|---|
| TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 | ECDHE | AES-128-GCM | SHA-256 |
| TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 | ECDHE | AES-256-GCM | SHA-384 |
| TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305 | ECDHE | ChaCha20 | Poly1305 |

### 14. DTLS 1.2 Handshake

Full handshake flow:

```
Client                              Server
   |                                   |
   |---- ClientHello ----------------->|
   |<--- HelloVerifyRequest -----------|
   |---- ClientHello (with cookie) --->|
   |<--- ServerHello -----------------|
   |<--- Certificate -----------------|
   |<--- ServerKeyExchange ------------|
   |<--- CertificateRequest -----------|
   |<--- ServerHelloDone --------------|
   |---- Certificate ----------------->|
   |---- ClientKeyExchange ------------>|
   |---- CertificateVerify ------------>|
   |---- [ChangeCipherSpec] ----------->|
   |---- Finished -------------------->|
   |<--- [ChangeCipherSpec] -----------|
   |<--- Finished ---------------------|
```

### 15. Session Resumption

Abbreviated handshake:

```
Client                              Server
   |                                   |
   |---- ClientHello (session_id) ---->|
   |<--- ServerHello (same id) --------|
   |<--- [ChangeCipherSpec] -----------|
   |<--- Finished ---------------------|
   |---- [ChangeCipherSpec] ----------->|
   |---- Finished -------------------->|
```

### 16. AEAD Encryption

Authenticated encryption:

```
Additional data = epoch || sequence_number || content_type || version || length
Nonce = write_iv XOR (epoch || sequence_number)
Ciphertext = AEAD_Encrypt(key, nonce, additional_data, plaintext)
```

### 17. Key Derivation

Master secret to keys:

```
key_block = PRF(master_secret, "key expansion",
                server_random + client_random)

client_write_MAC_key
server_write_MAC_key
client_write_key
server_write_key
client_write_IV
server_write_IV
```

### 18. Certificate Handling

X.509 in DTLS:

| Consideration | Handling |
|---|---|
| Large certificates | Fragment across records |
| Chain validation | Full PKI verification |
| Revocation | OCSP stapling |
| Performance | Session resumption |

---

## Part IV: DTLS 1.3

### 19. DTLS 1.3 Changes

Protocol improvements:

| Feature | DTLS 1.2 | DTLS 1.3 |
|---|---|---|
| Handshake RTT | 2 | 1 |
| 0-RTT | No | Yes |
| Key exchange | Negotiated | Always ECDHE |
| Record encryption | Optional | Mandatory |
| Cipher suites | Many | Few (AEAD only) |

### 20. DTLS 1.3 Handshake

Reduced round trips:

```
Client                              Server
   |                                   |
   |---- ClientHello + KeyShare ------>|
   |<--- HelloRetryRequest ------------|  (optional)
   |---- ClientHello + KeyShare ------>|  (if retry)
   |<--- ServerHello + KeyShare -------|
   |<--- {EncryptedExtensions} --------|
   |<--- {Certificate} ----------------|
   |<--- {CertificateVerify} ----------|
   |<--- {Finished} -------------------|
   |---- {Certificate} --------------->|  (if requested)
   |---- {CertificateVerify} ---------->|  (if requested)
   |---- {Finished} ------------------>|
```

### 21. ACK Mechanism

DTLS 1.3 acknowledgments:

```
ACK {
    record_numbers: [1, 2, 5, 7]
}
```

### 22. Connection ID

NAT traversal:

```
struct {
    opaque cid<0..255>;
} ConnectionId;

Record with CID:
  content_type = 25 (tls12_cid)
  connection_id
  ... encrypted payload ...
```

### 23. 0-RTT Data

Early data:

| Benefit | Risk |
|---|---|
| Reduced latency | Replay attacks |
| Application data first | No forward secrecy |
| Session tickets | Server must handle replays |

### 24. Post-Handshake Auth

After handshake:

```
Server                              Client
   |                                   |
   |---- CertificateRequest ---------->|
   |<--- Certificate ------------------|
   |<--- CertificateVerify ------------|
   |<--- Finished ---------------------|
```

### 25. Key Updates

Mid-connection rotation:

```
Client                              Server
   |                                   |
   |---- KeyUpdate ------------------>|
   |     (switch to new keys)          |
   |<--- KeyUpdate --------------------|
   |     (server switches keys)        |
```

### 26. DTLS 1.3 Cipher Suites

Mandatory algorithms:

| Suite | Description |
|---|---|
| TLS_AES_128_GCM_SHA256 | Required |
| TLS_AES_256_GCM_SHA384 | Recommended |
| TLS_CHACHA20_POLY1305_SHA256 | Recommended |

## DTLS Security Masterclass: Part 2 (Sections 27-54)

---

## Part V: DTLS-SRTP

### 27. SRTP Overview

Secure Real-time Transport Protocol:

```
DTLS handshake
       ↓
DTLS-SRTP extension
       ↓
Key export
       ↓
SRTP encryption
```

### 28. DTLS-SRTP Extension

Negotiation:

```
ClientHello extension:
  use_srtp {
    profiles: [SRTP_AES128_CM_HMAC_SHA1_80, SRTP_AEAD_AES_128_GCM]
  }

ServerHello extension:
  use_srtp {
    profile: SRTP_AEAD_AES_128_GCM
  }
```

### 29. SRTP Profiles

Protection profiles:

| Profile | Encryption | Auth |
|---|---|---|
| SRTP_AES128_CM_HMAC_SHA1_80 | AES-128-CTR | HMAC-SHA1-80 |
| SRTP_AES128_CM_HMAC_SHA1_32 | AES-128-CTR | HMAC-SHA1-32 |
| SRTP_AEAD_AES_128_GCM | AES-128-GCM | GCM |
| SRTP_AEAD_AES_256_GCM | AES-256-GCM | GCM |

### 30. Key Export

SRTP keying material:

```
client_write_SRTP_master_key
server_write_SRTP_master_key
client_write_SRTP_master_salt
server_write_SRTP_master_salt

Export label: "EXTRACTOR-dtls_srtp"
```

### 31. WebRTC Security

DTLS-SRTP in browsers:

```
Peer A                              Peer B
   |                                   |
   |<--- ICE connectivity check ------>|
   |                                   |
   |---- DTLS ClientHello ------------>|
   |<--- DTLS ServerHello -------------|
   |           ... DTLS handshake ...  |
   |                                   |
   |---- SRTP encrypted media -------->|
   |<--- SRTP encrypted media ---------|
```

### 32. Fingerprint Verification

Certificate binding:

```
SDP offer:
  a=fingerprint:sha-256 AB:CD:EF:...

DTLS handshake:
  Verify certificate fingerprint matches SDP
```

---

## Part VI: Implementation

### 33. OpenSSL DTLS

Server setup:

```c
// Create DTLS context
SSL_CTX *ctx = SSL_CTX_new(DTLS_server_method());
SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION);
SSL_CTX_use_certificate_file(ctx, "server.crt", SSL_FILETYPE_PEM);
SSL_CTX_use_PrivateKey_file(ctx, "server.key", SSL_FILETYPE_PEM);

// Enable cookie exchange
SSL_CTX_set_cookie_generate_cb(ctx, generate_cookie);
SSL_CTX_set_cookie_verify_cb(ctx, verify_cookie);
```

### 34. OpenSSL DTLS Client

Client setup:

```c
// Create DTLS context
SSL_CTX *ctx = SSL_CTX_new(DTLS_client_method());
SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION);

// Create BIO for UDP
BIO *bio = BIO_new_dgram(socket_fd, BIO_NOCLOSE);
BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, &server_addr);

// Create SSL and connect
SSL *ssl = SSL_new(ctx);
SSL_set_bio(ssl, bio, bio);
SSL_connect(ssl);
```

### 35. GnuTLS DTLS

Implementation:

```c
// Initialize session
gnutls_init(&session, GNUTLS_CLIENT | GNUTLS_DATAGRAM);
gnutls_set_default_priority(session);

// Set DTLS timeout
gnutls_dtls_set_timeouts(session, 1000, 60000);

// Perform handshake
gnutls_handshake(session);
```

### 36. wolfSSL DTLS

Embedded SSL:

```c
// Create DTLS context
WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());

// Configure
wolfSSL_CTX_load_verify_locations(ctx, "ca.crt", NULL);

// Create session
WOLFSSL *ssl = wolfSSL_new(ctx);
wolfSSL_set_fd(ssl, socket_fd);
wolfSSL_connect(ssl);
```

### 37. mbedTLS DTLS

Portable implementation:

```c
// Configure DTLS
mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
    MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT);

// Set timers
mbedtls_ssl_set_timer_cb(&ssl, &timer, mbedtls_timing_set_delay,
    mbedtls_timing_get_delay);

// Handshake
mbedtls_ssl_handshake(&ssl);
```

### 38. Connection ID Implementation

NAT-friendly DTLS:

```c
// Enable Connection ID
SSL_CTX_set_options(ctx, SSL_OP_ENABLE_DTLS1_2_CID);

// Set CID
unsigned char cid[8];
RAND_bytes(cid, sizeof(cid));
SSL_set_cid_send_len(ssl, sizeof(cid));
```

---

## Part VII: Monitoring

### 39. QuReddy DTLS Scanning

Scan DTLS endpoints:

```bash
# Scan DTLS server
qureddy scan dtls server.example.com:5061 --format cbom

# Scan WebRTC endpoint
qureddy scan dtls stun.example.com:3478 --format json

# Full protocol audit
qureddy scan dtls server.example.com:443 --format sarif -o dtls.sarif
```

### 40. OpenSSL Testing

Manual verification:

```bash
# DTLS 1.2 client test
openssl s_client -dtls1_2 -connect server:4433

# With verification
openssl s_client -dtls1_2 -connect server:4433 -CAfile ca.crt -verify 2

# Check cipher
openssl s_client -dtls1_2 -connect server:4433 -cipher ECDHE-ECDSA-AES256-GCM-SHA384
```

### 41. Wireshark Analysis

DTLS packet inspection:

| Filter | Purpose |
|---|---|
| dtls | All DTLS traffic |
| dtls.handshake | Handshake messages |
| dtls.record.content_type == 23 | Application data |
| dtls.handshake.type == 1 | ClientHello |
| dtls.handshake.type == 2 | ServerHello |

### 42. Performance Metrics

DTLS monitoring:

| Metric | Significance |
|---|---|
| Handshake latency | Connection setup time |
| Retransmission rate | Network quality |
| Packet loss | Delivery reliability |
| Cipher CPU usage | Processing overhead |

---

## Part VIII: Security Hardening

### 43. Cipher Configuration

Secure defaults:

```c
// Strong cipher list
SSL_CTX_set_cipher_list(ctx,
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305");

// Minimum version
SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION);
```

### 44. Certificate Validation

Proper verification:

```c
// Enable verification
SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, verify_callback);

// Load CA certificates
SSL_CTX_load_verify_locations(ctx, "ca-chain.crt", "/etc/ssl/certs");

// Hostname verification
SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
SSL_set1_host(ssl, expected_hostname);
```

### 45. DoS Protection

Cookie configuration:

```c
// Generate cookie
int generate_cookie(SSL *ssl, unsigned char *cookie, unsigned int *cookie_len) {
    // Include client address in cookie
    HMAC(EVP_sha256(), secret_key, 32, client_addr, addr_len, cookie, cookie_len);
    return 1;
}

// Verify cookie
int verify_cookie(SSL *ssl, const unsigned char *cookie, unsigned int cookie_len) {
    unsigned char expected[32];
    unsigned int expected_len;
    generate_cookie(ssl, expected, &expected_len);
    return cookie_len == expected_len && CRYPTO_memcmp(cookie, expected, cookie_len) == 0;
}
```

### 46. Session Management

Secure sessions:

| Practice | Implementation |
|---|---|
| Session timeout | Limit ticket lifetime |
| Ticket rotation | Rotate encryption keys |
| Client verification | Require certificates |
| Resumption limits | Cap resumptions |

### 47. Replay Protection

Window configuration:

```c
// Set replay window size
SSL_CTX_set_options(ctx, SSL_OP_DTLS1_2_REPLAY_PROTECTION);

// Custom window (if supported)
#define REPLAY_WINDOW_SIZE 128
```

### 48. MTU Configuration

Path MTU handling:

```c
// Set link MTU
BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_MTU, 1500, NULL);

// Enable PMTU discovery
BIO_ctrl(bio, BIO_CTRL_DGRAM_MTU_DISCOVER, 0, NULL);

// Get current MTU
long mtu = BIO_ctrl(bio, BIO_CTRL_DGRAM_GET_MTU, 0, NULL);
```

---

## Part IX: Troubleshooting

### 49. Handshake Failures

Common issues:

| Symptom | Cause | Fix |
|---|---|---|
| Timeout | Packet loss | Check UDP path |
| Cookie error | NAT issue | Use Connection ID |
| Certificate error | Invalid chain | Verify CA |
| Cipher mismatch | Config difference | Align cipher lists |

### 50. Performance Issues

Optimization:

| Issue | Solution |
|---|---|
| High latency | Enable session resumption |
| Packet loss | Tune retransmission |
| CPU overhead | Hardware acceleration |
| Large messages | Proper fragmentation |

### 51. NAT Traversal

Connection ID benefits:

```
Without CID:
  Client IP changes → Connection fails

With CID:
  Client IP changes → CID identifies connection
  Connection continues
```

### 52. Debugging Commands

Diagnostic tools:

```bash
# Capture DTLS traffic
tcpdump -i eth0 udp port 5061 -w dtls.pcap

# Analyze with tshark
tshark -r dtls.pcap -Y "dtls" -T fields -e dtls.handshake.type

# OpenSSL debug
openssl s_client -dtls1_2 -connect server:4433 -debug -msg
```

### 53. Error Codes

Common errors:

| Error | Description |
|---|---|
| SSL_ERROR_WANT_READ | Need more data |
| SSL_ERROR_WANT_WRITE | Need to send |
| SSL_ERROR_SYSCALL | Network error |
| SSL_ERROR_SSL | Protocol error |

### 54. Interoperability

Compatibility testing:

| Test | Method |
|---|---|
| Version negotiation | Force minimum version |
| Cipher compatibility | Test each suite |
| Certificate types | RSA, ECDSA, Ed25519 |
| Extension support | Enable/disable each |

## DTLS Security Masterclass: Part 3 (Sections 55-68)

---

## Part X: Post-Quantum DTLS

### 55. PQC Key Exchange

Quantum-resistant DTLS:

| Algorithm | Key Size | Ciphertext |
|---|---|---|
| X25519 | 32 bytes | 32 bytes |
| ML-KEM-768 | 1184 bytes | 1088 bytes |
| Hybrid | 1216 bytes | 1120 bytes |

### 56. Hybrid DTLS

Dual key exchange:

```
KeyShareEntry {
    named_group: x25519_mlkem768,
    key_exchange: X25519_public || ML-KEM-768_public
}

Shared secret = KDF(X25519_secret || ML-KEM_secret)
```

### 57. PQC Certificates

Signature algorithms:

| Algorithm | Signature Size | Public Key |
|---|---|---|
| ECDSA P-256 | 64 bytes | 65 bytes |
| ML-DSA-65 | 3293 bytes | 1952 bytes |
| SLH-DSA-128s | 7856 bytes | 32 bytes |

### 58. DTLS PQC Challenges

Implementation constraints:

| Challenge | Impact |
|---|---|
| Larger messages | More fragmentation |
| Handshake size | Higher latency |
| CPU overhead | Slower handshakes |
| Memory usage | Larger buffers |

---

## Part XI: Use Case Guides

### 59. VoIP Security

SIP/RTP configuration:

```
SIP signaling: TLS 1.3
Media: DTLS-SRTP
  - SRTP_AEAD_AES_256_GCM
  - Certificate fingerprint in SDP
  - ZRTP fallback
```

### 60. IoT/CoAP

Constrained devices:

```
CoAP over DTLS 1.2:
  - Pre-shared key (PSK) mode
  - Raw public key (RPK) mode
  - Certificate mode (resource-rich)
  - Connection ID for NAT
```

### 61. WebRTC Configuration

Browser security:

```javascript
// RTCPeerConnection configuration
const config = {
    iceServers: [{urls: 'stun:stun.example.com'}],
    certificates: [rtcCertificate],
    iceCandidatePoolSize: 0
};

// Generate certificate
RTCPeerConnection.generateCertificate({
    name: 'ECDSA',
    namedCurve: 'P-256'
}).then(cert => {
    config.certificates = [cert];
});
```

### 62. VPN Tunnels

DTLS-based VPN:

| Component | Configuration |
|---|---|
| OpenConnect | DTLS for data plane |
| Cisco AnyConnect | DTLS tunnel option |
| GlobalProtect | DTLS for performance |
| WireGuard | Custom (Noise protocol) |

---

## Part XII: Compliance

### 63. Security Standards

Requirements:

| Standard | DTLS Requirements |
|---|---|
| FIPS 140-3 | Approved algorithms |
| PCI DSS | Strong encryption |
| HIPAA | PHI protection |
| 3GPP | VoLTE security |

### 64. Audit Checklist

Verification items:

```
[ ] DTLS 1.2 or 1.3 required
[ ] No DTLS 1.0 support
[ ] Strong cipher suites only
[ ] AEAD modes (GCM, ChaCha20-Poly1305)
[ ] Certificate validation enabled
[ ] Cookie exchange enabled
[ ] Anti-replay protection enabled
[ ] Connection ID for NAT traversal
[ ] SRTP profile is AES-GCM
[ ] Session ticket rotation
```

### 65. CI/CD Integration

Automated verification:

```yaml
- name: DTLS security scan
  run: |
    qureddy scan dtls endpoint:5061 --format sarif -o dtls.sarif

- name: Check findings
  run: |
    if jq -e '.runs[].results | length > 0' dtls.sarif; then
      exit 1
    fi

- name: Verify DTLS version
  run: |
    openssl s_client -dtls1_2 -connect endpoint:5061 </dev/null 2>&1 | \
      grep -q "Protocol.*DTLSv1.2"
```

---

## Part XII: References

### 66. Export Formats

Generate evidence:

```bash
# CBOM for DTLS inventory
qureddy scan dtls server:5061 --format cbom -o dtls-cbom.json

# SARIF findings
qureddy scan dtls server:5061 --format sarif -o dtls.sarif

# JSON report
qureddy scan dtls server:5061 --format json -o dtls-report.json
```

### 67. Best Practices Summary

| Practice | Benefit |
|---|---|
| Use DTLS 1.2+ | Modern security |
| AEAD cipher suites | Authenticated encryption |
| Certificate verification | Identity validation |
| Cookie exchange | DoS prevention |
| Anti-replay | Duplicate protection |
| Connection ID | NAT stability |
| SRTP with AEAD | Media security |
| Session tickets | Resume performance |

### 68. References

**RFCs:**
- RFC 6347 - DTLS 1.2
- RFC 9147 - DTLS 1.3
- RFC 5764 - DTLS-SRTP
- RFC 5763 - DTLS-SRTP Framework
- RFC 7250 - Raw Public Keys
- RFC 9146 - Connection ID

**NIST:**
- SP 800-52 - TLS Guidelines
- SP 800-57 - Key Management

**WebRTC:**
- RFC 8826 - WebRTC Security Architecture
- RFC 8827 - WebRTC Security Considerations

**Tools:**
- QuReddy - DTLS scanning
- OpenSSL - DTLS implementation
- GnuTLS - DTLS library
- wolfSSL - Embedded DTLS
- mbedTLS - Portable DTLS
- Wireshark - Protocol analysis

**Libraries:**
- libsrtp - SRTP implementation
- OpenSSL - openssl s_client -dtls
- BoringSSL - Google's fork
- liboqs - PQC algorithms

---

*Agent: claude-opus-4-5*
