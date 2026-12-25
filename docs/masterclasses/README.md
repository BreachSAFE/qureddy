# Security Protocol Masterclasses

Deep-dive technical documentation for cryptographic protocols scanned by QuReddy.

## Contents

| # | Masterclass | Sections | RFCs |
|---|---|---|---|
| 1 | [TLS Security](tls-security.md) | 68 | RFC 8446, RFC 5246, RFC 8449 |
| 2 | [Email Authentication](email-authentication.md) | 68 | RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC), RFC 8617 (ARC), RFC 8460 (TLS-RPT) |
| 3 | [DNS Security](dns-security.md) | 48 | RFC 4033 (DNSSEC), RFC 8484 (DoH), RFC 7858 (DoT), RFC 9250 (DoQ) |
| 4 | [SSH Key Security](ssh-key-security.md) | 48 | RFC 4253, RFC 8709, RFC 8731 |
| 5 | [mTLS and Kubernetes](mtls-kubernetes.md) | 48 | RFC 8446, SPIFFE |
| 6 | [MTA-STS and DANE](mta-sts-dane.md) | 48 | RFC 8461 (MTA-STS), RFC 6698 (DANE), RFC 7672 |
| 7 | [DTLS Security](dtls-security.md) | 48 | RFC 9147, RFC 6347 |
| 8 | [WebRTC and SRTP](webrtc-srtp.md) | 48 | RFC 3711 (SRTP), RFC 5764 (DTLS-SRTP), RFC 8827 |

## Purpose

Each masterclass provides:

- Protocol mechanics with RFC citations
- Cryptographic internals (algorithms, key exchange, signatures)
- Configuration examples (OpenSSL, Postfix, nginx, etc.)
- Attack vectors and defenses
- Post-quantum considerations
- QuReddy scanner integration

## QuReddy Coverage

```
qureddy scan tls <host>       # TLS, mTLS
qureddy scan email <domain>   # SPF, DKIM, DMARC, ARC, TLS-RPT, MTA-STS, DANE
qureddy scan dns <domain>     # DNSSEC, DoH, DoT, DoQ
qureddy scan ssh <host>       # SSH key algorithms, certificates
qureddy scan dtls <host>      # DTLS 1.2/1.3
qureddy scan webrtc <host>    # WebRTC, DTLS-SRTP
```

## References

- [QuReddy Documentation](../README.md)
- [QuScore Methodology](../quscore.md)
- [RFC Index](https://www.rfc-editor.org/rfc-index.html)
