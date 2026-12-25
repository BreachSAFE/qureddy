## SSH Key File Security Masterclass: Part 1 (Sections 1-26)

---

# SSH Key File Security Masterclass

**How to secure SSH keys from generation to rotation across infrastructure.**

SSH keys authenticate users and systems. Poor key hygiene leads to credential theft and persistent access. This masterclass covers SSH key security from file format to enterprise management.

---

## Part I: Foundation

### 1. SSH Key Types

Authentication algorithms:

| Type | Algorithm | Status |
|---|---|---|
| ssh-rsa | RSA | Deprecated (SHA-1) |
| rsa-sha2-256 | RSA | Current |
| rsa-sha2-512 | RSA | Current |
| ssh-dss | DSA | Deprecated |
| ecdsa-sha2-nistp256 | ECDSA P-256 | Current |
| ecdsa-sha2-nistp384 | ECDSA P-384 | Current |
| ssh-ed25519 | Ed25519 | Recommended |
| sk-ssh-ed25519 | Ed25519+FIDO2 | Hardware-backed |

### 2. Key Sizes

Security levels:

| Algorithm | Minimum | Recommended |
|---|---|---|
| RSA | 2048 bits | 4096 bits |
| DSA | 1024 bits | Avoid |
| ECDSA | P-256 | P-384 |
| Ed25519 | 256 bits | 256 bits (fixed) |

### 3. File Formats

Key storage formats:

| Format | Description |
|---|---|
| OpenSSH | Native format (PEM-like) |
| PEM | PKCS#1 or PKCS#8 |
| PKCS#8 | Standard private key |
| PuTTY PPK | Windows PuTTY format |
| RFC 4716 | Standard public key |

### 4. Key Components

File contents:

| File | Contains |
|---|---|
| id_ed25519 | Private key (encrypted or plain) |
| id_ed25519.pub | Public key |
| known_hosts | Server fingerprints |
| authorized_keys | Allowed public keys |

### 5. Threat Model

Attack vectors:

| Threat | Method | Impact |
|---|---|---|
| Key theft | File copy | Persistent access |
| Passphrase crack | Brute force | Key compromise |
| Agent hijack | Socket access | Session theft |
| Weak algorithm | Cryptanalysis | Key recovery |
| Hardcoded keys | Source code | Widespread access |

---

## Part II: Key Generation

### 6. Key Generation Commands

Creating keys:

```bash
# Ed25519 (recommended)
ssh-keygen -t ed25519 -C "user@example.com"

# RSA 4096
ssh-keygen -t rsa -b 4096 -C "user@example.com"

# ECDSA P-384
ssh-keygen -t ecdsa -b 384 -C "user@example.com"

# FIDO2 hardware key
ssh-keygen -t ed25519-sk -C "user@example.com"
```

### 7. Passphrase Protection

Encryption options:

| Format | Cipher | KDF |
|---|---|---|
| OpenSSH | AES-256-CTR | bcrypt |
| PEM (old) | AES-128-CBC | MD5 |
| PKCS#8 | AES-256-CBC | PBKDF2 |

```bash
# Generate with strong passphrase
ssh-keygen -t ed25519 -a 100 -C "user@example.com"
# -a 100: bcrypt rounds (more = slower to crack)
```

### 8. Key Conversion

Format transformation:

```bash
# OpenSSH to PEM
ssh-keygen -p -m PEM -f id_rsa

# PEM to OpenSSH
ssh-keygen -p -m RFC4716 -f id_rsa

# PuTTY to OpenSSH
puttygen key.ppk -O private-openssh -o id_rsa
```

### 9. Passphrase Change

Update encryption:

```bash
# Change passphrase
ssh-keygen -p -f ~/.ssh/id_ed25519

# Add passphrase to unencrypted key
ssh-keygen -p -f ~/.ssh/id_ed25519

# Increase KDF rounds
ssh-keygen -p -a 200 -f ~/.ssh/id_ed25519
```

### 10. Certificate Generation

SSH certificates:

```bash
# Create CA key
ssh-keygen -t ed25519 -f ca_key -C "CA"

# Sign user key
ssh-keygen -s ca_key -I user@example.com -n username \
  -V +52w id_ed25519.pub

# Sign host key
ssh-keygen -s ca_key -I server.example.com -h \
  -n server.example.com -V +52w ssh_host_ed25519_key.pub
```

### 11. Certificate Options

Signing constraints:

```bash
# Limited certificate
ssh-keygen -s ca_key -I user -n username \
  -O force-command="/usr/bin/rsync" \
  -O source-address="10.0.0.0/8" \
  -O no-port-forwarding \
  -O no-pty \
  -V +1d id_ed25519.pub
```

### 12. Fingerprints

Key identification:

```bash
# View fingerprint (SHA256)
ssh-keygen -l -f ~/.ssh/id_ed25519.pub

# MD5 fingerprint (legacy)
ssh-keygen -l -E md5 -f ~/.ssh/id_ed25519.pub

# Visual fingerprint
ssh-keygen -lv -f ~/.ssh/id_ed25519.pub
```

---

## Part III: Key Storage

### 13. File Permissions

Required permissions:

| File | Permission | Numeric |
|---|---|---|
| ~/.ssh/ | drwx------ | 700 |
| id_* (private) | -rw------- | 600 |
| id_*.pub | -rw-r--r-- | 644 |
| authorized_keys | -rw------- | 600 |
| known_hosts | -rw-r--r-- | 644 |
| config | -rw------- | 600 |

```bash
# Fix permissions
chmod 700 ~/.ssh
chmod 600 ~/.ssh/id_*
chmod 644 ~/.ssh/*.pub
```

### 14. SSH Agent

Key caching:

```bash
# Start agent
eval $(ssh-agent)

# Add key with timeout
ssh-add -t 3600 ~/.ssh/id_ed25519

# Add with confirmation
ssh-add -c ~/.ssh/id_ed25519

# List loaded keys
ssh-add -l

# Remove all keys
ssh-add -D
```

### 15. Agent Forwarding

Security considerations:

| Risk | Mitigation |
|---|---|
| Agent hijack | Avoid forwarding |
| Socket exposure | Restrict access |
| Hop compromise | Use ProxyJump |

```bash
# Safer alternative: ProxyJump
ssh -J bastion.example.com target.example.com

# In config
Host target
  ProxyJump bastion.example.com
```

### 16. Hardware Keys

FIDO2 security keys:

```bash
# Generate FIDO2 key
ssh-keygen -t ed25519-sk -O resident -O verify-required

# Use with YubiKey
ssh-keygen -t ecdsa-sk -O application=ssh:work

# Resident key (stored on device)
ssh-keygen -K  # Download from device
```

### 17. Key Encryption Formats

Private key headers:

```
# Modern OpenSSH format
-----BEGIN OPENSSH PRIVATE KEY-----
(bcrypt-encrypted, AES-256-CTR)
-----END OPENSSH PRIVATE KEY-----

# Legacy PEM format
-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,IV
(PBKDF1-based)
-----END RSA PRIVATE KEY-----
```

### 18. Config File Security

SSH client configuration:

```bash
# ~/.ssh/config
Host *
  AddKeysToAgent yes
  IdentitiesOnly yes
  HashKnownHosts yes
  PasswordAuthentication no
  PubkeyAuthentication yes
  PreferredAuthentications publickey

Host production
  Hostname prod.example.com
  User deploy
  IdentityFile ~/.ssh/id_ed25519_prod
  ForwardAgent no
```

---

## Part IV: Scanning

### 19. QuReddy SSH Key Scanning

Scan for key issues:

```bash
# Scan directory for SSH keys
qureddy scan ssh-keys ~/.ssh --format cbom

# Scan entire filesystem
qureddy scan ssh-keys /home --recursive --format json

# Find weak keys
qureddy scan ssh-keys /etc/ssh --format sarif -o ssh.sarif
```

### 20. Key Strength Analysis

Algorithm assessment:

| Finding | Severity |
|---|---|
| DSA key | Critical |
| RSA < 2048 | Critical |
| RSA 2048 | Medium |
| RSA-SHA1 | High |
| Unencrypted private key | High |
| Weak KDF rounds | Medium |

### 21. Secret Detection

Find exposed keys:

```bash
# Search for private keys in code
grep -r "BEGIN.*PRIVATE KEY" ./

# Find unprotected keys
find . -name "id_*" ! -name "*.pub" -exec ls -la {} \;

# QuReddy code scan
qureddy scan dir ./src --secrets --format sarif
```

### 22. Known Hosts Analysis

Host key verification:

```bash
# View known hosts
ssh-keygen -l -f ~/.ssh/known_hosts

# Remove old entry
ssh-keygen -R hostname

# Hash known hosts
ssh-keygen -H -f ~/.ssh/known_hosts
```

### 23. Authorized Keys Audit

Access review:

```bash
# List all authorized keys
for user in /home/*/; do
  echo "=== $user ==="
  cat "${user}.ssh/authorized_keys" 2>/dev/null
done

# Parse key options
awk '{print $1, $3}' ~/.ssh/authorized_keys
```

### 24. Certificate Inspection

View certificate details:

```bash
# View certificate
ssh-keygen -L -f id_ed25519-cert.pub

# Check validity
ssh-keygen -L -f id_ed25519-cert.pub | grep Valid

# List principals
ssh-keygen -L -f id_ed25519-cert.pub | grep Principals
```

### 25. Compliance Checks

Security requirements:

```
[ ] No DSA keys
[ ] RSA keys >= 3072 bits
[ ] Ed25519 preferred
[ ] All private keys encrypted
[ ] Strong passphrases
[ ] No shared keys
[ ] Keys have expiration
[ ] Agent forwarding disabled
```

### 26. CBOM Output

Cryptographic inventory:

```json
{
  "bomFormat": "CycloneDX",
  "components": [{
    "type": "cryptographic-asset",
    "name": "id_ed25519",
    "cryptoProperties": {
      "assetType": "relatedCryptoMaterial",
      "relatedCryptoMaterialProperties": {
        "type": "privateKey",
        "algorithmRef": "ssh-ed25519",
        "state": "active"
      }
    }
  }]
}
```

## SSH Key File Security Masterclass: Part 2 (Sections 27-54)

---

## Part V: Enterprise Management

### 27. SSH Certificate Authority

Centralized authentication:

```bash
# Create user CA
ssh-keygen -t ed25519 -f /etc/ssh/ca_user_key -C "User CA"

# Create host CA
ssh-keygen -t ed25519 -f /etc/ssh/ca_host_key -C "Host CA"

# Server trust user CA
echo "TrustedUserCAKeys /etc/ssh/ca_user_key.pub" >> /etc/ssh/sshd_config

# Client trust host CA
echo "@cert-authority * $(cat /etc/ssh/ca_host_key.pub)" >> ~/.ssh/known_hosts
```

### 28. Certificate Validity

Time-limited access:

```bash
# 1-day certificate
ssh-keygen -s ca_key -I user -n username -V +1d id_ed25519.pub

# Specific time range
ssh-keygen -s ca_key -I user -n username \
  -V "20241224:20241231" id_ed25519.pub

# Check validity
ssh-keygen -L -f id_ed25519-cert.pub | grep Valid
```

### 29. Certificate Principals

Role-based access:

```bash
# Multiple principals
ssh-keygen -s ca_key -I user@example.com \
  -n "admin,deploy,root" id_ed25519.pub

# Server AuthorizedPrincipalsFile
echo "admin" > /etc/ssh/principals/server1
# sshd_config: AuthorizedPrincipalsFile /etc/ssh/principals/%h
```

### 30. Key Distribution

Deployment methods:

| Method | Use Case |
|---|---|
| SSH CA | Enterprise scale |
| Ansible | Config management |
| Cloud metadata | VM initialization |
| Vault | Secret management |
| LDAP | Directory integration |

### 31. HashiCorp Vault SSH

Dynamic credentials:

```bash
# Configure Vault SSH CA
vault secrets enable ssh
vault write ssh/config/ca generate_signing_key=true

# Sign user key
vault write ssh/sign/admin public_key=@~/.ssh/id_ed25519.pub

# OTP mode (alternative)
vault write ssh/creds/otp_role ip=192.168.1.1
```

### 32. Cloud Provider Keys

Platform integration:

| Provider | Key Management |
|---|---|
| AWS | EC2 Key Pairs, SSM Session Manager |
| GCP | OS Login, metadata |
| Azure | SSH extension, Azure AD |
| DigitalOcean | Account keys |

```bash
# AWS: Import key
aws ec2 import-key-pair --key-name mykey --public-key-material file://~/.ssh/id_ed25519.pub

# GCP: Add to project
gcloud compute project-info add-metadata --metadata-from-file ssh-keys=~/.ssh/authorized_keys
```

### 33. Rotation Procedures

Key lifecycle:

| Phase | Action |
|---|---|
| Generate | Create new key pair |
| Deploy | Add public key to servers |
| Test | Verify new key access |
| Notify | Inform users |
| Remove | Delete old public keys |
| Archive | Secure old private key |

### 34. Emergency Procedures

Key compromise response:

```bash
# 1. Revoke certificate (add serial to KRL)
ssh-keygen -k -f /etc/ssh/revoked_keys -s ca_key -z 1 compromised-cert.pub

# 2. Update servers
scp /etc/ssh/revoked_keys all-servers:/etc/ssh/
# sshd_config: RevokedKeys /etc/ssh/revoked_keys

# 3. Regenerate user key
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_new

# 4. Update authorized_keys everywhere
```

---

## Part VI: Server Configuration

### 35. SSH Server Hardening

sshd_config security:

```bash
# /etc/ssh/sshd_config
Protocol 2
Port 22

# Authentication
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
MaxAuthTries 3

# Algorithms
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com

# Access control
AllowUsers deploy admin
AllowGroups ssh-users
DenyUsers nobody

# Session
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
MaxSessions 10
```

### 36. Host Key Management

Server identity:

```bash
# Generate new host keys
ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ""
ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N ""

# Remove weak host keys
rm /etc/ssh/ssh_host_dsa_key*
rm /etc/ssh/ssh_host_ecdsa_key*

# Sign host key with CA
ssh-keygen -s ca_host_key -I "server.example.com" -h \
  -n server.example.com -V +52w /etc/ssh/ssh_host_ed25519_key.pub
```

### 37. Key Revocation List

Certificate revocation:

```bash
# Create KRL
ssh-keygen -k -f revoked_keys

# Revoke by serial number
ssh-keygen -k -f revoked_keys -s ca_key -z 123

# Revoke specific certificate
ssh-keygen -k -f revoked_keys compromised-cert.pub

# Revoke by key ID pattern
ssh-keygen -k -f revoked_keys -s ca_key hash:SHA256:...

# Configure sshd
# RevokedKeys /etc/ssh/revoked_keys
```

### 38. AuthorizedKeysCommand

Dynamic key lookup:

```bash
# /etc/ssh/sshd_config
AuthorizedKeysCommand /usr/local/bin/fetch-keys %u
AuthorizedKeysCommandUser nobody

# /usr/local/bin/fetch-keys
#!/bin/bash
curl -s "https://keys.example.com/users/$1/keys"
```

### 39. PAM Integration

Multi-factor authentication:

```bash
# /etc/pam.d/sshd
auth required pam_google_authenticator.so

# /etc/ssh/sshd_config
ChallengeResponseAuthentication yes
AuthenticationMethods publickey,keyboard-interactive
```

### 40. Bastion Host Configuration

Jump server setup:

```bash
# Bastion sshd_config
AllowTcpForwarding yes
GatewayPorts no
PermitTunnel no
X11Forwarding no

# Restrict to ProxyJump
Match User jump
  ForceCommand /bin/false
  AllowTcpForwarding yes
```

---

## Part VII: Security Analysis

### 41. Key Age Analysis

Identify old keys:

```bash
# Check key creation date
stat ~/.ssh/id_ed25519

# Find keys older than 1 year
find /home -name "id_*" -mtime +365 2>/dev/null

# QuReddy age check
qureddy scan ssh-keys --max-age 365 ~/.ssh --format json
```

### 42. Algorithm Migration

Upgrade path:

| From | To | Priority |
|---|---|---|
| DSA | Ed25519 | Critical |
| RSA-1024 | Ed25519 | Critical |
| RSA-2048 | Ed25519 or RSA-4096 | High |
| ECDSA P-256 | Ed25519 | Medium |

### 43. Weak Key Detection

Pattern matching:

```bash
# Find DSA keys
grep -l "ssh-dss" ~/.ssh/*.pub

# Find small RSA keys
for key in ~/.ssh/id_rsa*.pub; do
  bits=$(ssh-keygen -l -f "$key" | awk '{print $1}')
  [ "$bits" -lt 3072 ] && echo "Weak: $key ($bits bits)"
done
```

### 44. Duplicate Key Detection

Find shared keys:

```bash
# Hash all public keys
find /home -name "*.pub" -exec sh -c 'echo "$(ssh-keygen -l -f {} | awk "{print \$2}") {}"' \; | sort

# Find duplicates
find /home -name "*.pub" -exec ssh-keygen -l -f {} \; 2>/dev/null | \
  sort | uniq -d
```

### 45. Source Code Scanning

Find embedded keys:

```bash
# Search for private keys
grep -rE "BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY" ./

# Find key-looking strings
grep -rE "ssh-(rsa|ed25519|ecdsa) AAAA" ./

# QuReddy secrets scan
qureddy scan dir ./src --secrets --format sarif
```

### 46. CI/CD Security

Pipeline key management:

| Risk | Mitigation |
|---|---|
| Keys in code | Use secrets management |
| Keys in logs | Mask output |
| Long-lived keys | Use short-lived certs |
| Shared keys | Per-service keys |

```yaml
# GitHub Actions
steps:
  - name: Setup SSH
    uses: webfactory/ssh-agent@v0.5.4
    with:
      ssh-private-key: ${{ secrets.DEPLOY_KEY }}
```

---

## Part VIII: Troubleshooting

### 47. Permission Errors

Common issues:

```bash
# Error: Permissions too open
# Fix:
chmod 600 ~/.ssh/id_ed25519
chmod 700 ~/.ssh

# Error: Owner bad
# Fix:
chown -R $USER:$USER ~/.ssh
```

### 48. Authentication Failures

Debugging:

```bash
# Verbose client
ssh -vvv user@server

# Check server logs
journalctl -u sshd -f

# Test specific key
ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes user@server
```

### 49. Agent Issues

Troubleshooting:

```bash
# Check agent running
echo $SSH_AUTH_SOCK
ssh-add -l

# Restart agent
eval $(ssh-agent)
ssh-add ~/.ssh/id_ed25519

# Forward agent debugging
ssh -A -vvv user@server
```

### 50. Certificate Problems

Diagnosis:

```bash
# View certificate
ssh-keygen -L -f cert.pub

# Check expiration
ssh-keygen -L -f cert.pub | grep Valid

# Verify CA signature
# Server log: "Certificate invalid: not yet valid"
# Fix: Sync time (NTP)
```

### 51. Known Hosts Issues

Resolution:

```bash
# Error: Host key changed
# Remove old entry
ssh-keygen -R hostname

# Skip verification (dangerous)
ssh -o StrictHostKeyChecking=no user@server

# Proper fix: Verify new fingerprint
ssh-keyscan -H hostname >> ~/.ssh/known_hosts
```

### 52. Format Compatibility

Cross-platform issues:

```bash
# Windows line endings
dos2unix ~/.ssh/id_ed25519

# Format mismatch
ssh-keygen -p -m PEM -f id_rsa
ssh-keygen -p -m RFC4716 -f id_rsa

# PuTTY conversion
puttygen id_ed25519.ppk -O private-openssh -o id_ed25519
```

### 53. Performance Issues

Optimization:

| Issue | Solution |
|---|---|
| Slow agent | Reduce loaded keys |
| Slow connection | Use ControlMaster |
| DNS delay | UseDNS no (server) |
| GSSAPI delay | GSSAPIAuthentication no |

```bash
# ControlMaster config
Host *
  ControlMaster auto
  ControlPath ~/.ssh/sockets/%r@%h-%p
  ControlPersist 600
```

### 54. Logging and Audit

Security monitoring:

```bash
# Server auth log
grep sshd /var/log/auth.log

# Failed attempts
grep "Failed password" /var/log/auth.log

# Successful logins
grep "Accepted publickey" /var/log/auth.log

# Key fingerprints used
grep "Accepted publickey" /var/log/auth.log | awk '{print $NF}'
```

## SSH Key File Security Masterclass: Part 3 (Sections 55-68)

---

## Part IX: Post-Quantum SSH

### 55. PQC SSH Status

Quantum-resistant algorithms:

| Algorithm | Standard | SSH Support |
|---|---|---|
| ML-KEM-768 | FIPS 203 | OpenSSH 9.x (hybrid) |
| ML-DSA-65 | FIPS 204 | Experimental |
| NTRU | Round 3 | Experimental |
| sntrup761 | NIST candidate | OpenSSH 8.5+ |

### 56. Hybrid Key Exchange

Current implementation:

```bash
# OpenSSH 9.x hybrid KEX
# sntrup761x25519-sha512@openssh.com

# Client config
Host *
  KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
```

### 57. PQC Migration Path

Transition steps:

| Phase | Action |
|---|---|
| Inventory | Identify all SSH keys |
| Test | Hybrid KEX in staging |
| Deploy | Enable hybrid KEX |
| Monitor | Performance metrics |
| Future | PQC signatures (ML-DSA) |

### 58. PQC Key Sizes

Size comparison:

| Algorithm | Private | Public | Signature |
|---|---|---|---|
| Ed25519 | 64 B | 32 B | 64 B |
| RSA-4096 | ~3.2 KB | 512 B | 512 B |
| ML-DSA-65 | 4032 B | 1952 B | 3293 B |
| SLH-DSA-128s | 64 B | 32 B | 7856 B |

---

## Part X: Automation

### 59. Ansible Key Management

Automated deployment:

```yaml
# Deploy SSH key
- name: Add SSH key
  authorized_key:
    user: deploy
    key: "{{ lookup('file', 'files/deploy_key.pub') }}"
    state: present

# Manage sshd_config
- name: Configure SSH
  template:
    src: sshd_config.j2
    dest: /etc/ssh/sshd_config
  notify: Restart sshd
```

### 60. Terraform Key Management

Infrastructure as code:

```hcl
# AWS key pair
resource "aws_key_pair" "deploy" {
  key_name   = "deploy-key"
  public_key = file("~/.ssh/id_ed25519.pub")
}

# GCP project keys
resource "google_compute_project_metadata" "ssh_keys" {
  metadata = {
    ssh-keys = "deploy:${file("~/.ssh/id_ed25519.pub")}"
  }
}
```

### 61. GitHub Actions SSH

CI/CD integration:

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - name: Setup SSH
        run: |
          mkdir -p ~/.ssh
          echo "${{ secrets.SSH_PRIVATE_KEY }}" > ~/.ssh/id_ed25519
          chmod 600 ~/.ssh/id_ed25519
          ssh-keyscan -H ${{ secrets.HOST }} >> ~/.ssh/known_hosts

      - name: Deploy
        run: ssh deploy@${{ secrets.HOST }} "cd /app && git pull"
```

### 62. Key Rotation Script

Automated rotation:

```bash
#!/bin/bash
# rotate-ssh-key.sh

NEW_KEY="$HOME/.ssh/id_ed25519_new"
OLD_KEY="$HOME/.ssh/id_ed25519"

# Generate new key
ssh-keygen -t ed25519 -f "$NEW_KEY" -N "" -C "$(date +%Y%m%d)"

# Deploy new key
for server in $(cat servers.txt); do
  ssh-copy-id -i "$NEW_KEY.pub" "$server"
done

# Test new key
for server in $(cat servers.txt); do
  ssh -i "$NEW_KEY" -o IdentitiesOnly=yes "$server" "exit" || exit 1
done

# Replace old key
mv "$OLD_KEY" "$OLD_KEY.old"
mv "$NEW_KEY" "$OLD_KEY"
mv "$NEW_KEY.pub" "$OLD_KEY.pub"

# Remove old key from servers
for server in $(cat servers.txt); do
  ssh "$server" "grep -v '$OLD_FINGERPRINT' ~/.ssh/authorized_keys > ~/.ssh/authorized_keys.tmp && mv ~/.ssh/authorized_keys.tmp ~/.ssh/authorized_keys"
done
```

---

## Part XI: Compliance

### 63. Security Standards

Requirements:

| Standard | SSH Requirements |
|---|---|
| NIST 800-53 | IA-2, IA-5, SC-12 |
| PCI DSS | Requirement 8 |
| CIS Benchmark | SSH hardening |
| STIG | UNIX SSH controls |

### 64. Audit Checklist

Verification items:

```
[ ] No password authentication
[ ] No root login
[ ] RSA keys >= 3072 bits
[ ] Ed25519 preferred
[ ] All private keys encrypted
[ ] Passphrase >= 15 characters
[ ] Key rotation < 1 year
[ ] Certificate-based auth (enterprise)
[ ] Agent forwarding disabled
[ ] No shared keys
[ ] Strong KexAlgorithms
[ ] Strong Ciphers
[ ] Strong MACs
```

### 65. CI/CD Integration

Automated compliance:

```yaml
- name: SSH key scan
  run: |
    qureddy scan ssh-keys ~/.ssh --format sarif -o ssh.sarif

- name: Check findings
  run: |
    if jq -e '.runs[].results[] | select(.level == "error")' ssh.sarif; then
      exit 1
    fi

- name: Verify SSH config
  run: |
    sshd -T | grep -E "passwordauthentication|permitrootlogin"
```

---

## Part XII: References

### 66. Export Formats

Generate evidence:

```bash
# CBOM for SSH key inventory
qureddy scan ssh-keys ~/.ssh --format cbom -o ssh-cbom.json

# SARIF findings
qureddy scan ssh-keys /home --format sarif -o ssh.sarif

# JSON report
qureddy scan ssh-keys /etc/ssh --format json -o ssh-report.json
```

### 67. Best Practices Summary

| Practice | Benefit |
|---|---|
| Use Ed25519 | Modern security |
| Strong passphrase | Key protection |
| Agent with timeout | Session management |
| SSH certificates | Centralized auth |
| Key rotation | Limit exposure |
| No agent forwarding | Prevent hijack |
| Audit authorized_keys | Access control |
| Monitor auth logs | Detect abuse |

### 68. References

**OpenSSH:**
- openssh.com - Official documentation
- ssh-keygen(1) - Key generation
- sshd_config(5) - Server configuration
- ssh_config(5) - Client configuration

**Standards:**
- RFC 4253 - SSH Transport
- RFC 4252 - SSH Authentication
- RFC 4254 - SSH Connection
- RFC 8709 - Ed25519 for SSH
- RFC 8731 - Secure Shell (SSH) KEX Method Using Curve25519/448

**NIST:**
- SP 800-53 - Security Controls
- SP 800-57 - Key Management
- IR 7966 - Security of SSH

**Tools:**
- QuReddy - SSH key scanning
- ssh-audit - Server auditing
- ssh-keygen - Key management
- ssh-agent - Key caching
- Vault - Secret management

**CIS Benchmarks:**
- CIS SSH Benchmark
- CIS Linux Benchmark (SSH section)

---

*Agent: claude-opus-4-5*
