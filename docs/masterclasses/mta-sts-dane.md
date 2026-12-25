## MTA-STS & DANE Masterclass: Part 1 (Sections 1-26)

---

# MTA-STS & DANE Masterclass

**How email transport security prevents interception and downgrade attacks.**

SMTP transmits email between servers. MTA-STS and DANE enforce TLS encryption on mail delivery. This masterclass covers email transport authentication from policy to deployment.

---

## Part I: Foundation

### 1. Email Transport Security

Protection layers:

| Layer | Technology | Protection |
|---|---|---|
| Transport | STARTTLS | Encryption |
| Policy | MTA-STS | Enforce TLS |
| Authentication | DANE/TLSA | Certificate pinning |
| Reporting | TLS-RPT | Delivery diagnostics |
| Sender | SPF, DKIM, DMARC | Sender validation |

### 2. SMTP Threat Model

Attack vectors:

| Attack | Method | Impact |
|---|---|---|
| Passive eavesdropping | Traffic capture | Message exposure |
| STARTTLS stripping | MITM downgrade | Force plaintext |
| DNS spoofing | MX hijacking | Mail redirection |
| Certificate fraud | Rogue CA | Impersonation |
| BGP hijacking | Route diversion | Full compromise |

### 3. STARTTLS Limitations

Opportunistic encryption weaknesses:

| Weakness | Description |
|---|---|
| Optional | Server may decline |
| Downgradeable | MITM can strip STARTTLS |
| No authentication | Any certificate accepted |
| No policy | No enforcement mechanism |

### 4. MTA-STS Overview

SMTP MTA Strict Transport Security:

```
1. Sender queries DNS for _mta-sts.example.com TXT
2. Policy URL: https://mta-sts.example.com/.well-known/mta-sts.txt
3. Sender fetches policy over HTTPS
4. Sender enforces TLS per policy
```

### 5. DANE Overview

DNS-Based Authentication of Named Entities:

```
1. Sender queries DNS for TLSA record
2. DNSSEC authenticates the record
3. Sender verifies server certificate against TLSA
4. Connection proceeds if match
```

---

## Part II: MTA-STS

### 6. MTA-STS DNS Record

TXT record format:

```dns
_mta-sts.example.com. TXT "v=STSv1; id=20241224001"
```

| Field | Purpose |
|---|---|
| v | Version (STSv1) |
| id | Policy identifier (change to update) |

### 7. MTA-STS Policy File

Policy structure:

```
version: STSv1
mode: enforce
mx: mail.example.com
mx: mail2.example.com
mx: *.example.net
max_age: 604800
```

### 8. MTA-STS Modes

Policy enforcement levels:

| Mode | Behavior |
|---|---|
| none | Disabled (testing) |
| testing | Log failures, deliver anyway |
| enforce | Reject on TLS failure |

### 9. MTA-STS MX Matching

Mail server specification:

| Pattern | Matches |
|---|---|
| mail.example.com | Exact hostname |
| *.example.com | Any subdomain |
| mail.example.com, backup.example.com | Multiple servers |

### 10. Policy Hosting

HTTPS requirements:

| Requirement | Purpose |
|---|---|
| Valid certificate | Trusted CA chain |
| HTTPS only | Secure retrieval |
| Correct path | /.well-known/mta-sts.txt |
| Content-Type | text/plain |

### 11. Policy Caching

Cache behavior:

| Scenario | Action |
|---|---|
| Fresh policy | Use cached, check max_age |
| Expired policy | Fetch new policy |
| Fetch failure | Use cached if valid |
| No cache | Opportunistic TLS |

### 12. MTA-STS Deployment

Implementation steps:

| Step | Action |
|---|---|
| 1 | Verify MX servers support TLS 1.2+ |
| 2 | Obtain valid certificates for MX hosts |
| 3 | Host policy file at mta-sts.example.com |
| 4 | Add DNS TXT record |
| 5 | Start with testing mode |
| 6 | Monitor TLS-RPT reports |
| 7 | Switch to enforce mode |

---

## Part III: DANE for SMTP

### 13. DANE TLSA Records

Record format for SMTP:

```dns
_25._tcp.mail.example.com. TLSA 3 1 1 <sha256-hash>
```

### 14. TLSA Usage Values

Certificate constraint types:

| Value | Name | Meaning |
|---|---|---|
| 0 | PKIX-TA | CA must be in public PKI |
| 1 | PKIX-EE | End cert must match, CA in PKI |
| 2 | DANE-TA | CA is trust anchor (private PKI) |
| 3 | DANE-EE | End certificate must match |

### 15. TLSA Selector Values

Certificate element:

| Value | Selector | Description |
|---|---|---|
| 0 | Cert | Full certificate |
| 1 | SPKI | SubjectPublicKeyInfo |

### 16. TLSA Matching Types

Hash algorithm:

| Value | Type | Description |
|---|---|---|
| 0 | Full | Exact match |
| 1 | SHA-256 | SHA-256 hash |
| 2 | SHA-512 | SHA-512 hash |

### 17. DANE SMTP Requirements

Implementation dependencies:

| Requirement | Purpose |
|---|---|
| DNSSEC | Authenticate TLSA |
| Valid zone | Signed parent chain |
| TLSA record | Certificate constraint |
| TLS support | Server encryption |

### 18. DANE vs MTA-STS

Comparison:

| Aspect | DANE | MTA-STS |
|---|---|---|
| DNS dependency | DNSSEC required | DNSSEC optional |
| Certificate auth | TLSA pin | CA trust |
| Deployment | Zone signing | HTTPS hosting |
| Adoption | Lower | Higher |
| Security | Higher | Good |

---

## Part IV: TLS-RPT

### 19. TLS Reporting

Report structure:

```json
{
  "organization-name": "Example Sender",
  "date-range": {
    "start-datetime": "2024-12-24T00:00:00Z",
    "end-datetime": "2024-12-24T23:59:59Z"
  },
  "contact-info": "postmaster@sender.example",
  "report-id": "2024122401",
  "policies": [...]
}
```

### 20. TLS-RPT DNS Record

Reporting endpoint:

```dns
_smtp._tls.example.com. TXT "v=TLSRPTv1; rua=mailto:tlsrpt@example.com"
```

### 21. Report Delivery

Delivery methods:

| Method | Format |
|---|---|
| mailto: | JSON email attachment |
| https: | JSON POST to endpoint |

### 22. Policy Types in Reports

Policy identification:

| Type | Description |
|---|---|
| sts | MTA-STS policy |
| tlsa | DANE TLSA record |
| no-policy-found | No policy discovered |

### 23. Failure Types

Error classifications:

| Failure | Description |
|---|---|
| starttls-not-supported | No STARTTLS |
| certificate-host-mismatch | Wrong hostname |
| certificate-expired | Expired certificate |
| certificate-not-trusted | Invalid CA chain |
| validation-failure | TLSA mismatch |
| sts-policy-invalid | Bad MTA-STS policy |
| sts-webpki-invalid | Policy fetch failed |

### 24. Report Analysis

Diagnostic workflow:

| Metric | Action |
|---|---|
| Total sessions | Volume tracking |
| Successful TLS | Encryption rate |
| Failed policies | Identify issues |
| Failure types | Root cause |

### 25. Report Aggregation

Processing reports:

```bash
# Parse TLS-RPT JSON
jq '.policies[].summary' report.json

# Count failures by type
jq '.policies[].failure-details[].result-type' report.json | sort | uniq -c
```

### 26. Monitoring Integration

Alert configuration:

| Condition | Severity |
|---|---|
| Certificate expiring | High |
| TLS failures > 5% | Medium |
| STARTTLS not offered | High |
| Policy fetch failures | Low |

## MTA-STS & DANE Masterclass: Part 2 (Sections 27-54)

---

## Part V: Implementation

### 27. Postfix MTA-STS

Client configuration:

```conf
# /etc/postfix/main.cf
smtp_tls_security_level = dane
smtp_dns_support_level = dnssec
smtp_tls_policy_maps = socketmap:unix:/var/run/mta-sts-daemon.sock:postfix
```

### 28. Postfix DANE

DANE configuration:

```conf
# /etc/postfix/main.cf
smtp_tls_security_level = dane
smtp_dns_support_level = dnssec
smtpd_tls_cert_file = /etc/ssl/certs/mail.pem
smtpd_tls_key_file = /etc/ssl/private/mail.key
```

### 29. Exim MTA-STS

Configuration:

```conf
# /etc/exim4/exim4.conf
remote_smtp:
  driver = smtp
  dnssec_request_domains = *
  tls_verify_hosts = *
  tls_verify_cert_hostnames = *
```

### 30. sendmail Configuration

DANE setup:

```conf
# /etc/mail/sendmail.mc
FEATURE(`tls_dane')
define(`confTLS_SRV_OPTIONS', `V')
```

### 31. Microsoft 365

Exchange Online:

| Feature | Support |
|---|---|
| MTA-STS outbound | Yes |
| DANE outbound | Yes (preview) |
| DNSSEC validation | Yes |
| TLS-RPT | Yes |

### 32. Google Workspace

Gmail delivery:

| Feature | Support |
|---|---|
| MTA-STS outbound | Yes |
| DANE outbound | Yes |
| TLS 1.3 | Yes |
| TLS-RPT | Yes |

---

## Part VI: Verification

### 33. QuReddy Email Scanning

Scan email security:

```bash
# Scan MTA-STS configuration
qureddy scan email example.com --format cbom

# Check DANE TLSA records
qureddy scan email example.com --dane --format json

# Full email security audit
qureddy scan email example.com --format sarif -o email.sarif
```

### 34. MTA-STS Verification

Manual checks:

```bash
# Query MTA-STS DNS record
dig TXT _mta-sts.example.com

# Fetch policy file
curl https://mta-sts.example.com/.well-known/mta-sts.txt

# Validate policy
mta-sts-cli check example.com
```

### 35. DANE Verification

TLSA validation:

```bash
# Query TLSA record
dig TLSA _25._tcp.mail.example.com

# Verify with ldns-dane
ldns-dane verify mail.example.com 25

# OpenSSL test
openssl s_client -starttls smtp -connect mail.example.com:25 -dane_tlsa_domain mail.example.com
```

### 36. TLS Configuration Check

SMTP TLS verification:

```bash
# Test STARTTLS
openssl s_client -starttls smtp -connect mail.example.com:25 -servername mail.example.com

# Check cipher suite
echo | openssl s_client -starttls smtp -connect mail.example.com:25 2>/dev/null | grep "Cipher is"
```

### 37. DNSSEC Validation

Chain verification:

```bash
# Check DNSSEC status
dig +dnssec example.com

# Verify chain
delv @8.8.8.8 _mta-sts.example.com TXT

# Check DS record
dig DS example.com @8.8.8.8
```

### 38. Report Parsing

TLS-RPT analysis:

```bash
# Extract policy failures
jq '.policies[] | select(.summary."total-failure-session-count" > 0)' report.json

# List failure types
jq '.policies[].failure-details[].result-type' report.json | sort | uniq -c
```

---

## Part VII: Troubleshooting

### 39. MTA-STS Issues

Common problems:

| Issue | Cause | Fix |
|---|---|---|
| Policy not found | DNS record missing | Add TXT record |
| Fetch failed | HTTPS error | Check certificate |
| MX mismatch | Policy hostname wrong | Update policy file |
| Certificate error | Invalid chain | Fix MX certificates |

### 40. DANE Issues

Diagnosis:

| Issue | Cause | Fix |
|---|---|---|
| TLSA not found | Missing record | Add TLSA |
| DNSSEC failure | Unsigned zone | Sign with DNSSEC |
| Hash mismatch | Certificate changed | Update TLSA |
| Selector wrong | Wrong certificate element | Fix selector value |

### 41. TLS Failures

Connection issues:

| Error | Description | Action |
|---|---|---|
| No STARTTLS | Server missing capability | Enable TLS |
| Handshake fail | Protocol mismatch | Check TLS version |
| Certificate expired | Validity period | Renew certificate |
| Name mismatch | Hostname error | Fix certificate SAN |

### 42. Report Issues

TLS-RPT problems:

| Issue | Cause | Fix |
|---|---|---|
| No reports | DNS record missing | Add TLS-RPT TXT |
| Reports bouncing | Invalid rua address | Fix mailto: address |
| Malformed reports | Parser error | Check sender |

---

## Part VIII: Security Analysis

### 43. Attack Scenarios

Threat assessment:

| Attack | Without Policy | With MTA-STS | With DANE |
|---|---|---|---|
| Passive eavesdrop | Possible | Blocked | Blocked |
| STARTTLS strip | Possible | Blocked | Blocked |
| Rogue certificate | Possible | Blocked | Blocked |
| DNS hijack | Possible | Mitigated | Blocked |

### 44. Downgrade Prevention

Protection layers:

```
1. MTA-STS: Policy requires TLS
     ↓
2. Certificate validation: Trusted CA
     ↓
3. Hostname verification: SAN matches MX
     ↓
4. DANE: TLSA pin adds second factor
```

### 45. Certificate Pinning

DANE strength:

| Scenario | Protection |
|---|---|
| CA compromise | DANE blocks wrong cert |
| Rogue issuance | TLSA mismatch fails |
| DNS spoofing | DNSSEC authenticates |

### 46. Policy Comparison

Security trade-offs:

| Factor | MTA-STS | DANE |
|---|---|---|
| Deployment complexity | Lower | Higher |
| CA dependence | Yes | Optional |
| DNS security | Optional | Required |
| First-connection | TOFU | Full |

---

## Part IX: Advanced Topics

### 47. Hybrid Deployment

Combined MTA-STS and DANE:

```dns
# MTA-STS DNS
_mta-sts.example.com. TXT "v=STSv1; id=20241224001"

# DANE TLSA
_25._tcp.mail.example.com. TLSA 3 1 1 <hash>

# TLS-RPT
_smtp._tls.example.com. TXT "v=TLSRPTv1; rua=mailto:tlsrpt@example.com"
```

### 48. Rollover Procedures

Certificate rotation:

| Phase | TLSA Action |
|---|---|
| Pre-publish | Add new TLSA before cert change |
| Activation | Install new certificate |
| Cleanup | Remove old TLSA after TTL |

### 49. MTA-STS Policy Updates

Safe rollout:

| Step | Action |
|---|---|
| 1 | Update policy file content |
| 2 | Change id in DNS TXT record |
| 3 | Wait for cache expiry |
| 4 | Verify new policy served |

### 50. Multi-Domain Setup

Multiple domains:

```dns
# Domain A
_mta-sts.a.example.com. TXT "v=STSv1; id=001"
_25._tcp.mail.a.example.com. TLSA 3 1 1 <hash>

# Domain B
_mta-sts.b.example.com. TXT "v=STSv1; id=001"
_25._tcp.mail.b.example.com. TLSA 3 1 1 <hash>
```

### 51. Backup MX Configuration

Secondary servers:

```
# Policy file
version: STSv1
mode: enforce
mx: mail1.example.com
mx: mail2.example.com
mx: backup.example.net
max_age: 604800

# TLSA for each MX
_25._tcp.mail1.example.com. TLSA 3 1 1 <hash1>
_25._tcp.mail2.example.com. TLSA 3 1 1 <hash2>
_25._tcp.backup.example.net. TLSA 3 1 1 <hash3>
```

### 52. Cloud Email Services

Provider integration:

| Provider | MTA-STS | DANE | TLS-RPT |
|---|---|---|---|
| Microsoft 365 | Supported | Preview | Supported |
| Google Workspace | Supported | Supported | Supported |
| Proofpoint | Supported | Supported | Supported |
| Mimecast | Supported | Limited | Supported |

### 53. Monitoring Dashboard

Key metrics:

| Metric | Source |
|---|---|
| TLS success rate | TLS-RPT |
| Policy fetch errors | Server logs |
| Certificate validity | Certificate monitor |
| DNSSEC health | DNS monitoring |

### 54. Incident Response

Failure handling:

| Incident | Response |
|---|---|
| Certificate expiry | Emergency renewal |
| TLSA mismatch | Pre-publish new hash |
| Policy fetch failure | Check HTTPS server |
| DNSSEC failure | Contact DNS operator |

## MTA-STS & DANE Masterclass: Part 3 (Sections 55-68)

---

## Part X: Post-Quantum Email

### 55. PQC SMTP Challenges

Quantum-resistant email:

| Challenge | Impact |
|---|---|
| Certificate size | ML-DSA signatures larger |
| TLSA hash | SHA-256 remains secure |
| TLS handshake | ML-KEM key exchange |
| Signature verification | Higher latency |

### 56. Hybrid Email TLS

Dual algorithm deployment:

```
STARTTLS with hybrid:
  - X25519 + ML-KEM-768 key exchange
  - ECDSA + ML-DSA certificate chain
  - Combined shared secret
```

### 57. DANE PQC Considerations

TLSA with PQC certificates:

| Selector | Current | PQC |
|---|---|---|
| Full cert (0) | ~1 KB | ~5 KB |
| SPKI (1) | ~100 B | ~1.5 KB |
| SHA-256 hash | 32 B | 32 B |

### 58. Migration Planning

PQC transition steps:

| Phase | Action |
|---|---|
| Inventory | Identify all MX certificates |
| Test | PQC in lab environment |
| Hybrid | Deploy dual-algorithm |
| Monitor | Performance metrics |
| Migrate | Full PQC transition |

---

## Part XI: Compliance

### 59. Email Security Standards

Regulatory requirements:

| Standard | Email Requirements |
|---|---|
| NIST 800-45 | Email security guidelines |
| PCI DSS | Encrypted transmission |
| HIPAA | PHI protection |
| GDPR | Data protection |

### 60. Audit Checklist

Verification items:

```
[ ] MTA-STS DNS record present
[ ] MTA-STS policy file accessible
[ ] MTA-STS mode is enforce (production)
[ ] All MX hosts have valid TLS certificates
[ ] DANE TLSA records present (if using)
[ ] DNSSEC enabled (if using DANE)
[ ] TLS-RPT configured
[ ] TLS 1.2+ enforced
[ ] No weak cipher suites
[ ] Certificate rotation automated
```

### 61. Evidence Collection

Documentation:

| Evidence | Method |
|---|---|
| MTA-STS policy | curl fetch |
| TLSA records | dig output |
| TLS configuration | openssl s_client |
| TLS-RPT reports | Report archive |
| Certificate details | Certificate export |

### 62. CI/CD Integration

Automated verification:

```yaml
- name: Email security scan
  run: |
    qureddy scan email example.com --format sarif -o email.sarif

- name: Check MTA-STS
  run: |
    curl -s https://mta-sts.example.com/.well-known/mta-sts.txt | \
      grep "mode: enforce"

- name: Verify DANE
  run: |
    dig +short TLSA _25._tcp.mail.example.com | \
      grep -q "3 1 1" || exit 1
```

---

## Part XII: References

### 63. Export Formats

Generate evidence:

```bash
# CBOM for email security inventory
qureddy scan email example.com --format cbom -o email-cbom.json

# SARIF for security findings
qureddy scan email example.com --format sarif -o email.sarif

# JSON detailed report
qureddy scan email example.com --format json -o email-report.json
```

### 64. Configuration Examples

Complete setup:

```dns
# MTA-STS DNS
_mta-sts.example.com. 86400 IN TXT "v=STSv1; id=20241224001"

# DANE TLSA
_25._tcp.mail.example.com. 3600 IN TLSA 3 1 1 a1b2c3d4...

# TLS-RPT
_smtp._tls.example.com. 86400 IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@example.com"

# MX records
example.com. 3600 IN MX 10 mail.example.com.
example.com. 3600 IN MX 20 backup.example.com.
```

### 65. Policy File Template

MTA-STS policy:

```
version: STSv1
mode: enforce
mx: mail.example.com
mx: backup.example.com
max_age: 604800
```

### 66. Monitoring Commands

Health checks:

```bash
# Check MTA-STS
mta-sts-cli check example.com

# Check DANE
ldns-dane verify mail.example.com 25

# Check DNSSEC
delv @8.8.8.8 _mta-sts.example.com TXT

# Full email scan
qureddy scan email example.com --format json
```

### 67. Best Practices Summary

| Practice | Benefit |
|---|---|
| Enable MTA-STS | Enforce TLS delivery |
| Deploy DANE | Certificate authentication |
| Enable TLS-RPT | Delivery diagnostics |
| Use DNSSEC | DNS authentication |
| Monitor reports | Detect issues |
| Automate certs | Prevent expiry |
| Test rollouts | Avoid outages |
| Document policy | Audit evidence |

### 68. References

**RFCs:**
- RFC 8461 - SMTP MTA Strict Transport Security
- RFC 8460 - SMTP TLS Reporting
- RFC 7672 - SMTP Security via DANE
- RFC 6698 - DANE TLSA Record
- RFC 3207 - SMTP STARTTLS
- RFC 8446 - TLS 1.3

**NIST:**
- SP 800-45 - Email Security Guidelines
- SP 800-177 - Trustworthy Email

**Tools:**
- QuReddy - Email security scanning
- mta-sts-cli - MTA-STS testing
- ldns-dane - DANE verification
- postfix-mta-sts-resolver - Postfix plugin
- Hardenize - Online testing

**Resources:**
- MTA-STS Validator - mta-sts.mailcontrol.com
- DANE SMTP Validator - dane.sys4.de
- SSL Labs - ssllabs.com
- Hardenize - hardenize.com

---

*Agent: claude-opus-4-5*
