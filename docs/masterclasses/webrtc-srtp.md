## WebRTC & SRTP Security Masterclass: Part 1 (Sections 1-26)

---

# WebRTC & SRTP Security Masterclass

**How WebRTC secures real-time communication in browsers and applications.**

WebRTC enables peer-to-peer audio, video, and data channels. DTLS-SRTP encrypts media streams. This masterclass covers WebRTC security from protocol to deployment.

---

## Part I: Foundation

### 1. WebRTC Architecture

Protocol stack:

```
Application (JavaScript API)
        ↓
    Data Channel    Media Engine
        ↓               ↓
      SCTP            RTP/RTCP
        ↓               ↓
       DTLS          DTLS-SRTP
        ↓               ↓
        ICE (connectivity)
        ↓
    UDP/TCP Transport
```

### 2. Security Layers

Protection mechanisms:

| Layer | Technology | Protection |
|---|---|---|
| Signaling | TLS/WSS | Channel encryption |
| Key exchange | DTLS | Mutual authentication |
| Media | SRTP | Audio/video encryption |
| Data | DTLS | Data channel encryption |
| Identity | IdP | User authentication |

### 3. Threat Model

Attack vectors:

| Threat | Method | WebRTC Protection |
|---|---|---|
| Eavesdropping | Packet capture | SRTP encryption |
| MITM | Interception | DTLS certificates |
| Spoofing | Identity fraud | IdP assertion |
| Injection | Modify media | SRTP authentication |
| DoS | Flood connections | ICE consent |

### 4. SRTP Overview

Secure RTP:

| Feature | Purpose |
|---|---|
| Encryption | AES-CTR or AES-GCM |
| Authentication | HMAC or GCM tag |
| Replay protection | Sequence number |
| Key derivation | SRTP key schedule |

### 5. DTLS-SRTP Binding

Key exchange:

```
Peer A                              Peer B
   |                                   |
   |<----- ICE connectivity --------->|
   |                                   |
   |---- DTLS ClientHello ----------->|
   |<--- DTLS ServerHello ------------|
   |           ... DTLS handshake ... |
   |                                   |
   |---- use_srtp extension --------->|
   |<--- selected SRTP profile -------|
   |                                   |
   SRTP keys derived from DTLS master secret
```

---

## Part II: SRTP Protocol

### 6. SRTP Packet Format

Encrypted RTP:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|V=2|P|X|  CC   |M|     PT      |       sequence number         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           timestamp                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           synchronization source (SSRC) identifier            |
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
|                     encrypted payload ...                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     authentication tag                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 7. SRTP Profiles

Protection profiles:

| Profile | Encryption | Auth Tag |
|---|---|---|
| SRTP_AES128_CM_HMAC_SHA1_80 | AES-128-CTR | 80-bit HMAC |
| SRTP_AES128_CM_HMAC_SHA1_32 | AES-128-CTR | 32-bit HMAC |
| SRTP_AEAD_AES_128_GCM | AES-128-GCM | 128-bit |
| SRTP_AEAD_AES_256_GCM | AES-256-GCM | 128-bit |

### 8. SRTCP Protection

Control channel security:

```
SRTCP packet:
  RTCP header (encrypted)
  RTCP payload (encrypted)
  SRTCP index (4 bytes)
  Authentication tag
```

### 9. Key Derivation

SRTP key schedule:

```
Master Key + Master Salt
       ↓
Key Derivation Function
       ↓
├── SRTP encryption key
├── SRTP authentication key
├── SRTP salting key
├── SRTCP encryption key
├── SRTCP authentication key
└── SRTCP salting key
```

### 10. Replay Protection

Sequence number window:

```
Sliding window (64 packets default)

Received: [1001, 1002, 1005, 1007]
Window position: 1007

Packet 1003: Accept (in window, unseen)
Packet 1001: Reject (already seen)
Packet 950: Reject (behind window)
Packet 1100: Accept (advance window)
```

### 11. ROC Handling

Rollover counter:

| Scenario | ROC | Sequence | Full Index |
|---|---|---|---|
| Normal | 0 | 50000 | 50000 |
| First rollover | 1 | 100 | 65636 |
| After many | 100 | 5000 | 6558600 |

### 12. Key Lifetime

Cryptographic limits:

| Profile | Max Packets | Max Key Uses |
|---|---|---|
| AES-128-CM | 2^31 | 2^48 |
| AES-128-GCM | 2^32 | 2^36 |
| AES-256-GCM | 2^32 | 2^36 |

---

## Part III: DTLS-SRTP

### 13. use_srtp Extension

DTLS negotiation:

```
ClientHello:
  extension_type: use_srtp (14)
  profiles: [
    SRTP_AEAD_AES_256_GCM,
    SRTP_AEAD_AES_128_GCM,
    SRTP_AES128_CM_HMAC_SHA1_80
  ]
  mki: empty

ServerHello:
  extension_type: use_srtp (14)
  profile: SRTP_AEAD_AES_256_GCM
  mki: empty
```

### 14. Key Export

DTLS to SRTP:

```
SRTP keys = PRF(master_secret, "EXTRACTOR-dtls_srtp",
                client_random + server_random)

Output:
  client_write_SRTP_master_key
  server_write_SRTP_master_key
  client_write_SRTP_master_salt
  server_write_SRTP_master_salt
```

### 15. Certificate Fingerprint

SDP binding:

```
SDP offer:
  a=fingerprint:sha-256 AB:CD:EF:12:34:...

DTLS handshake:
  Verify certificate fingerprint == SDP fingerprint
```

### 16. DTLS Role

Client/server determination:

```
SDP:
  a=setup:actpass  (can be either)
  a=setup:active   (will be client)
  a=setup:passive  (will be server)

Role affects:
  - Who sends ClientHello
  - SRTP key direction
```

### 17. Identity Assertion

IdP integration:

```
SDP:
  a=identity:<base64-assertion>

Assertion contains:
  - Identity provider
  - User identity
  - Fingerprint binding
  - Signature
```

### 18. Rekeying

Mid-session key update:

```
Peer A                              Peer B
   |                                   |
   |---- DTLS renegotiation --------->|
   |           ... new DTLS keys ...   |
   |                                   |
   New SRTP keys derived
   |                                   |
   |---- SRTP with new keys --------->|
```

---

## Part IV: WebRTC API Security

### 19. RTCPeerConnection

Secure configuration:

```javascript
const config = {
  iceServers: [
    {urls: 'stun:stun.example.com:3478'},
    {
      urls: 'turn:turn.example.com:3478',
      username: 'user',
      credential: 'pass'
    }
  ],
  certificates: [rtcCertificate],
  iceCandidatePoolSize: 0,
  bundlePolicy: 'max-bundle',
  rtcpMuxPolicy: 'require'
};

const pc = new RTCPeerConnection(config);
```

### 20. Certificate Generation

Pre-generated certificates:

```javascript
// Generate ECDSA certificate
const certificate = await RTCPeerConnection.generateCertificate({
  name: 'ECDSA',
  namedCurve: 'P-256'
});

// Generate RSA certificate
const rsaCert = await RTCPeerConnection.generateCertificate({
  name: 'RSASSA-PKCS1-v1_5',
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256'
});

// Use in connection
const config = {certificates: [certificate]};
```

### 21. Identity Provider

User authentication:

```javascript
// Set identity provider
pc.setIdentityProvider('idp.example.com', {
  protocol: 'default',
  usernameHint: 'user@example.com'
});

// Get identity assertion
const assertion = await pc.getIdentityAssertion();

// Verify peer identity
pc.onidentityresult = (event) => {
  console.log('Peer identity:', event.assertion);
};
```

### 22. Stats Monitoring

Security metrics:

```javascript
const stats = await pc.getStats();
stats.forEach(report => {
  if (report.type === 'transport') {
    console.log('DTLS state:', report.dtlsState);
    console.log('DTLS cipher:', report.dtlsCipher);
    console.log('SRTP cipher:', report.srtpCipher);
  }
});
```

### 23. Data Channel Security

Encrypted data:

```javascript
// Create data channel
const dc = pc.createDataChannel('secure', {
  ordered: true,
  maxRetransmits: 3
});

// Data channel uses DTLS encryption
dc.onopen = () => {
  dc.send('Encrypted message');
};
```

### 24. Media Constraints

Privacy controls:

```javascript
const constraints = {
  audio: {
    echoCancellation: true,
    noiseSuppression: true,
    autoGainControl: true
  },
  video: {
    width: {ideal: 1280},
    height: {ideal: 720},
    facingMode: 'user'
  }
};

const stream = await navigator.mediaDevices.getUserMedia(constraints);
```

### 25. Permissions API

User consent:

```javascript
// Check permission status
const micStatus = await navigator.permissions.query({name: 'microphone'});
const camStatus = await navigator.permissions.query({name: 'camera'});

// Handle permission changes
micStatus.onchange = () => {
  console.log('Microphone permission:', micStatus.state);
};
```

### 26. Secure Context

HTTPS requirement:

| API | Secure Context Required |
|---|---|
| getUserMedia | Yes |
| RTCPeerConnection | Recommended |
| RTCCertificate | Yes |
| getDisplayMedia | Yes |

## WebRTC & SRTP Security Masterclass: Part 2 (Sections 27-54)

---

## Part V: ICE Security

### 27. ICE Overview

Interactive Connectivity Establishment:

```
Peer A                              Peer B
   |                                   |
   |---- Gather local candidates ------|
   |                                   |
   |---- Exchange via signaling ------>|
   |<--- Exchange via signaling -------|
   |                                   |
   |---- Connectivity checks --------->|
   |<--- Connectivity checks ----------|
   |                                   |
   |---- Select best pair -------------|
```

### 28. ICE Candidate Types

Connectivity options:

| Type | Description | Priority |
|---|---|---|
| host | Local interface | Highest |
| srflx | Server reflexive (STUN) | High |
| prflx | Peer reflexive | Medium |
| relay | TURN server | Lowest |

### 29. STUN Security

Server reflexive discovery:

| Attack | Protection |
|---|---|
| Response spoofing | Transaction ID |
| Amplification | No reflection |
| Privacy leak | TURN for sensitive |

```
STUN message:
  Transaction ID (96 bits random)
  MESSAGE-INTEGRITY (HMAC-SHA1)
  FINGERPRINT (CRC32)
```

### 30. TURN Security

Relay authentication:

```bash
# TURN credentials in SDP
a=ice-ufrag:random123
a=ice-pwd:verylongrandompassword

# TURN server config
turnserver -a -u user:pass -r realm.example.com
```

### 31. ICE Credentials

Short-term credentials:

| Attribute | Purpose |
|---|---|
| ice-ufrag | Username fragment |
| ice-pwd | Password (22+ chars) |
| MESSAGE-INTEGRITY | HMAC authentication |

### 32. Consent Freshness

Ongoing verification:

```
Every 15 seconds:
  Peer A → STUN Binding Request → Peer B
  Peer B → STUN Binding Response → Peer A

No response in 30 seconds:
  Connection terminated
```

### 33. ICE Restart

Security considerations:

```javascript
// Trigger ICE restart
pc.restartIce();

// Generate new credentials
const offer = await pc.createOffer({iceRestart: true});
// New ice-ufrag and ice-pwd generated
```

### 34. Trickle ICE

Incremental candidates:

```javascript
pc.onicecandidate = (event) => {
  if (event.candidate) {
    // Send candidate to peer via signaling
    sendToSignaling({
      type: 'candidate',
      candidate: event.candidate
    });
  }
};
```

---

## Part VI: Signaling Security

### 35. Signaling Channel

Transport options:

| Method | Security |
|---|---|
| WebSocket (WSS) | TLS 1.3 |
| HTTPS | TLS 1.3 |
| SIP | TLS/DTLS |
| XMPP | TLS |

### 36. SDP Security

Session Description Protocol:

```
# Secure SDP attributes
a=ice-ufrag:randomstring
a=ice-pwd:verylongrandompassword
a=fingerprint:sha-256 AB:CD:EF:...
a=setup:actpass
a=rtcp-mux
```

### 37. Offe Answer Model

Negotiation security:

| Attack | Mitigation |
|---|---|
| SDP injection | Validate format |
| Downgrade | Check required attributes |
| Fingerprint swap | Verify chain |
| SRTP removal | Require encryption |

### 38. Offe Validation

Required checks:

```javascript
function validateOffer(sdp) {
  // Check for required security
  if (!sdp.includes('a=fingerprint:')) {
    throw new Error('Missing fingerprint');
  }
  if (!sdp.includes('a=ice-ufrag:')) {
    throw new Error('Missing ICE credentials');
  }
  // Validate SRTP
  if (!sdp.includes('RTP/SAVPF')) {
    throw new Error('Encryption required');
  }
}
```

---

## Part VII: Implementation

### 39. libwebrtc

Native implementation:

```cpp
// Create PeerConnection
webrtc::PeerConnectionInterface::RTCConfiguration config;
config.type = webrtc::PeerConnectionInterface::kRelay;
config.certificates.push_back(certificate);

auto pc = factory->CreatePeerConnection(config, nullptr, nullptr, observer);

// Add secure track
pc->AddTrack(audio_track, {"stream1"});
```

### 40. Pion WebRTC

Go implementation:

```go
// Create secure configuration
config := webrtc.Configuration{
    ICEServers: []webrtc.ICEServer{
        {URLs: []string{"stun:stun.example.com:3478"}},
    },
    Certificates: []webrtc.Certificate{cert},
}

pc, _ := webrtc.NewPeerConnection(config)

// Get DTLS fingerprint
fingerprints := pc.GetSenders()[0].Transport().GetLocalParameters()
```

### 41. mediasoup

Server-side WebRTC:

```javascript
// Create WebRTC transport
const transport = await router.createWebRtcTransport({
  listenIps: [{ip: '0.0.0.0', announcedIp: '1.2.3.4'}],
  enableUdp: true,
  enableTcp: true,
  preferUdp: true
});

// DTLS parameters
const dtlsParameters = transport.dtlsParameters;
// Fingerprints included for verification
```

### 42. Janus Gateway

Media server security:

```json
{
  "janus": "create",
  "transaction": "random123",
  "admin_secret": "admin_key"
}
```

### 43. SRTP Library Usage

libsrtp example:

```c
// Initialize SRTP
srtp_init();

// Create session
srtp_policy_t policy;
srtp_crypto_policy_set_aes_gcm_256_16_auth(&policy.rtp);
srtp_crypto_policy_set_aes_gcm_256_16_auth(&policy.rtcp);
policy.key = key;

srtp_t session;
srtp_create(&session, &policy);

// Protect packet
srtp_protect(session, rtp_packet, &len);
```

### 44. OpenSSL DTLS-SRTP

Key export:

```c
// Export SRTP keying material
SSL_export_keying_material(ssl,
    keying_material, keying_material_len,
    "EXTRACTOR-dtls_srtp", 19,
    NULL, 0, 0);
```

---

## Part VIII: Monitoring

### 45. QuReddy WebRTC Scanning

Scan endpoints:

```bash
# Scan STUN/TURN server
qureddy scan webrtc stun.example.com:3478 --format cbom

# Scan WebRTC endpoint
qureddy scan webrtc turn.example.com:443 --format sarif

# Full audit
qureddy scan webrtc server.example.com --format json -o webrtc.json
```

### 46. Browser DevTools

Chrome inspection:

```
chrome://webrtc-internals/

Shows:
- ICE connection state
- DTLS state
- SRTP cipher suite
- Packet statistics
- Certificate fingerprints
```

### 47. Wireshark Analysis

Protocol inspection:

| Filter | Purpose |
|---|---|
| stun | STUN messages |
| dtls | DTLS handshake |
| rtp | RTP packets |
| rtcp | RTCP packets |

### 48. getStats API

Security metrics:

```javascript
setInterval(async () => {
  const stats = await pc.getStats();
  stats.forEach(report => {
    if (report.type === 'certificate') {
      console.log('Fingerprint:', report.fingerprint);
      console.log('Algorithm:', report.fingerprintAlgorithm);
    }
    if (report.type === 'transport') {
      console.log('DTLS state:', report.dtlsState);
      console.log('SRTP cipher:', report.srtpCipher);
      console.log('DTLS cipher:', report.dtlsCipher);
    }
  });
}, 5000);
```

---

## Part IX: Security Hardening

### 49. Cipher Configuration

Secure defaults:

```javascript
// Prefer GCM ciphers (not directly configurable in browser)
// Server-side (mediasoup):
const transport = await router.createWebRtcTransport({
  enableSctp: true,
  numSctpStreams: {OS: 1024, MIS: 1024},
  // DTLS/SRTP ciphers handled by OpenSSL config
});
```

### 50. Certificate Management

Best practices:

```javascript
// Pre-generate certificate with expiration
const cert = await RTCPeerConnection.generateCertificate({
  name: 'ECDSA',
  namedCurve: 'P-384',  // Stronger curve
  expires: Date.now() + 3600000  // 1 hour
});

// Rotate certificates
setInterval(async () => {
  const newCert = await RTCPeerConnection.generateCertificate({...});
  // Use for new connections
}, 3600000);
```

### 51. TURN Authentication

Long-term credentials:

```javascript
// Time-limited TURN credentials
const username = `${timestamp}:${userId}`;
const credential = hmacSHA1(sharedSecret, username);

const config = {
  iceServers: [{
    urls: 'turn:turn.example.com',
    username: username,
    credential: credential,
    credentialType: 'password'
  }]
};
```

### 52. Offe Sanitization

Prevent attacks:

```javascript
function sanitizeSDP(sdp) {
  // Remove dangerous lines
  const lines = sdp.split('\n').filter(line => {
    // Keep only expected attributes
    if (line.startsWith('a=')) {
      const attr = line.split(':')[0];
      return ['a=rtcp-mux', 'a=ice-ufrag', 'a=ice-pwd',
              'a=fingerprint', 'a=setup', 'a=mid',
              'a=sendrecv', 'a=rtpmap', 'a=fmtp'].includes(attr);
    }
    return true;
  });
  return lines.join('\n');
}
```

### 53. Rate Limiting

Connection protection:

```javascript
const connectionAttempts = new Map();

function rateLimitConnection(peerId) {
  const attempts = connectionAttempts.get(peerId) || 0;
  if (attempts > 10) {
    throw new Error('Rate limited');
  }
  connectionAttempts.set(peerId, attempts + 1);
  setTimeout(() => {
    connectionAttempts.set(peerId, 0);
  }, 60000);
}
```

### 54. Offe/Answer Timeout

Prevent stale sessions:

```javascript
let offerTimeout;

pc.onnegotiationneeded = async () => {
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);

  // Set timeout for answer
  offerTimeout = setTimeout(() => {
    pc.close();
    throw new Error('Answer timeout');
  }, 30000);

  sendOffer(offer);
};

function handleAnswer(answer) {
  clearTimeout(offerTimeout);
  pc.setRemoteDescription(answer);
}
```

## WebRTC & SRTP Security Masterclass: Part 3 (Sections 55-68)

---

## Part X: Post-Quantum WebRTC

### 55. PQC DTLS

Quantum-resistant key exchange:

| Algorithm | Key Size | Ciphertext |
|---|---|---|
| X25519 | 32 B | 32 B |
| ML-KEM-768 | 1184 B | 1088 B |
| Hybrid | 1216 B | 1120 B |

### 56. PQC SRTP Considerations

Impact analysis:

| Aspect | Current | PQC |
|---|---|---|
| AES-256-GCM | Secure | Secure (Grover halves) |
| Key derivation | HKDF | HKDF (safe) |
| DTLS handshake | X25519 | Hybrid ML-KEM |
| Certificate | ECDSA | ML-DSA hybrid |

### 57. Migration Path

Transition steps:

| Phase | Action |
|---|---|
| Inventory | Identify DTLS/SRTP usage |
| Test | Hybrid in staging |
| Deploy | ML-KEM hybrid |
| Monitor | Performance impact |
| Future | Full PQC certificates |

### 58. PQC Performance

Latency considerations:

| Operation | X25519 | ML-KEM-768 |
|---|---|---|
| Key generation | 0.03 ms | 0.08 ms |
| Encapsulation | 0.03 ms | 0.10 ms |
| Decapsulation | 0.03 ms | 0.09 ms |
| Handshake overhead | +0 | +0.3 ms |

---

## Part XI: Compliance

### 59. Security Standards

Requirements:

| Standard | WebRTC Requirements |
|---|---|
| HIPAA | Encrypt PHI in transit |
| PCI DSS | Strong encryption |
| GDPR | Data protection |
| FedRAMP | Government communications |

### 60. Audit Checklist

Verification items:

```
[ ] DTLS 1.2 or 1.3 required
[ ] SRTP encryption mandatory
[ ] AES-GCM preferred
[ ] Certificate fingerprint verified
[ ] ICE credentials rotated
[ ] Consent freshness enabled
[ ] Signaling over TLS
[ ] TURN credentials short-lived
[ ] No fallback to unencrypted
[ ] Stats monitoring enabled
```

### 61. Privacy Requirements

Data protection:

| Requirement | Implementation |
|---|---|
| Consent | getUserMedia prompt |
| Encryption | DTLS-SRTP |
| IP privacy | TURN relay |
| Metadata | Minimize logging |

### 62. CI/CD Integration

Automated verification:

```yaml
- name: WebRTC security scan
  run: |
    qureddy scan webrtc turn.example.com:3478 --format sarif -o webrtc.sarif

- name: Check findings
  run: |
    if jq -e '.runs[].results[] | select(.level == "error")' webrtc.sarif; then
      exit 1
    fi

- name: Verify DTLS support
  run: |
    openssl s_client -dtls1_2 -connect turn.example.com:443 </dev/null
```

---

## Part XII: References

### 63. Export Formats

Generate evidence:

```bash
# CBOM for WebRTC inventory
qureddy scan webrtc server.example.com --format cbom -o webrtc-cbom.json

# SARIF findings
qureddy scan webrtc server.example.com --format sarif -o webrtc.sarif

# JSON report
qureddy scan webrtc server.example.com --format json -o webrtc-report.json
```

### 64. Configuration Examples

Secure WebRTC setup:

```javascript
// Complete secure configuration
const config = {
  iceServers: [
    {urls: 'stun:stun.example.com:3478'},
    {
      urls: ['turn:turn.example.com:3478', 'turns:turn.example.com:443'],
      username: generateTimeBasedUsername(),
      credential: generateTimeBasedCredential()
    }
  ],
  certificates: [await RTCPeerConnection.generateCertificate({
    name: 'ECDSA',
    namedCurve: 'P-256'
  })],
  bundlePolicy: 'max-bundle',
  rtcpMuxPolicy: 'require',
  iceCandidatePoolSize: 0
};

const pc = new RTCPeerConnection(config);

// Verify peer certificate
pc.ontrack = async (event) => {
  const stats = await pc.getStats();
  stats.forEach(report => {
    if (report.type === 'certificate') {
      verifyFingerprint(report.fingerprint);
    }
  });
};
```

### 65. SDP Template

Secure SDP attributes:

```
v=0
o=- 0 0 IN IP4 0.0.0.0
s=-
t=0 0
a=group:BUNDLE 0
a=msid-semantic: WMS
m=audio 9 UDP/TLS/RTP/SAVPF 111
c=IN IP4 0.0.0.0
a=rtcp:9 IN IP4 0.0.0.0
a=ice-ufrag:randomstring
a=ice-pwd:verylongrandompassword22chars
a=ice-options:trickle
a=fingerprint:sha-256 AB:CD:EF:12:34:...
a=setup:actpass
a=mid:0
a=rtcp-mux
a=rtcp-rsize
a=sendrecv
a=rtpmap:111 opus/48000/2
```

### 66. Monitoring Commands

Health checks:

```bash
# Test STUN connectivity
stunclient stun.example.com 3478

# Test TURN connectivity
turnutils_uclient -v -u user -w pass turn.example.com

# Capture WebRTC traffic
tshark -i eth0 -f "udp port 3478 or udp portrange 10000-20000" -w webrtc.pcap

# Full security scan
qureddy scan webrtc turn.example.com --format json
```

### 67. Best Practices Summary

| Practice | Benefit |
|---|---|
| Use DTLS 1.2+ | Modern security |
| Require SRTP | Media encryption |
| Prefer AES-GCM | Authenticated encryption |
| Verify fingerprints | Identity validation |
| Short-lived TURN creds | Limit exposure |
| Enable consent freshness | Prevent hijack |
| Use TLS signaling | Channel security |
| Monitor stats | Detect issues |

### 68. References

**RFCs:**
- RFC 3711 - SRTP
- RFC 5764 - DTLS-SRTP
- RFC 5763 - DTLS-SRTP Framework
- RFC 8445 - ICE
- RFC 8489 - STUN
- RFC 8656 - TURN
- RFC 8825 - WebRTC Overview
- RFC 8826 - WebRTC Security Architecture
- RFC 8827 - WebRTC Security Considerations
- RFC 8854 - WebRTC Data Channels

**W3C:**
- WebRTC 1.0 - webrtc.org
- Media Capture and Streams

**Tools:**
- QuReddy - WebRTC scanning
- chrome://webrtc-internals/ - Browser debugging
- Wireshark - Protocol analysis
- coturn - TURN server
- Pion - Go WebRTC
- mediasoup - SFU

**Libraries:**
- libwebrtc - Google implementation
- libsrtp - SRTP library
- OpenSSL - DTLS
- liboqs - PQC algorithms

---

*Agent: claude-opus-4-5*
