## mTLS & Kubernetes Security Masterclass: Part 1 (Sections 1-26)

---

# mTLS & Kubernetes Security Masterclass

**How mutual TLS secures service-to-service communication in cloud-native environments.**

Kubernetes workloads communicate over internal networks. mTLS authenticates both ends of every connection. Service meshes automate certificate management. This masterclass covers mTLS from protocol to production.

---

## Part I: Foundation

### 1. mTLS Fundamentals

Mutual authentication:

```
Client                              Server
   |                                   |
   |---- ClientHello ---------------->|
   |<--- ServerHello + Cert ----------|
   |---- Client Cert + Verify ------->|
   |<--- Verify ----------------------|
   |                                   |
   Both sides authenticated
```

### 2. TLS vs mTLS

Authentication comparison:

| Aspect | TLS | mTLS |
|---|---|---|
| Server auth | Yes | Yes |
| Client auth | No | Yes |
| Certificates | Server only | Both parties |
| Use case | Public web | Internal services |
| Trust model | CA hierarchy | Mutual trust |

### 3. Kubernetes Security Layers

Defense in depth:

| Layer | Protection |
|---|---|
| Pod security | Container isolation |
| Network policy | Traffic filtering |
| Service mesh | Encrypted traffic |
| mTLS | Mutual authentication |
| RBAC | Authorization |

### 4. Certificate Hierarchy

PKI structure:

```
Root CA
    ↓
Intermediate CA (cluster-level)
    ↓
Workload Certificates
    ↓
Per-pod identity
```

### 5. Service Identity

Workload identification:

| Method | Identity |
|---|---|
| SPIFFE | spiffe://cluster/ns/svc |
| Kubernetes | system:serviceaccount:ns:sa |
| Istio | cluster.local/ns/ns/sa/sa |
| Linkerd | identity.linkerd.cluster.local |

---

## Part II: Certificate Management

### 6. cert-manager

Kubernetes certificate automation:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: example-cert
spec:
  secretName: example-tls
  duration: 2160h
  renewBefore: 360h
  issuerRef:
    name: cluster-issuer
    kind: ClusterIssuer
  commonName: example.default.svc
  dnsNames:
    - example.default.svc
    - example.default.svc.cluster.local
```

### 7. ClusterIssuer

CA configuration:

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: selfsigned-ca
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: internal-ca
spec:
  ca:
    secretName: ca-key-pair
```

### 8. SPIFFE/SPIRE

Identity framework:

```
SPIRE Server (CA)
       ↓
SPIRE Agent (node)
       ↓
Workload API
       ↓
X.509 SVID
```

### 9. Workload Identity

SPIFFE ID format:

```
spiffe://trust-domain/path

Examples:
spiffe://cluster.local/ns/default/sa/api
spiffe://prod.example.com/region/us-east/service/payments
```

### 10. Certificate Rotation

Automated renewal:

| Component | Rotation Period |
|---|---|
| Root CA | 5-10 years |
| Intermediate | 1-2 years |
| Workload | 24-72 hours |
| Session | Per-connection |

### 11. Secret Management

Certificate storage:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: service-tls
type: kubernetes.io/tls
data:
  tls.crt: <base64-cert>
  tls.key: <base64-key>
  ca.crt: <base64-ca>
```

### 12. CSR Approval

Kubernetes certificate signing:

```yaml
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: pod-csr
spec:
  request: <base64-csr>
  signerName: kubernetes.io/kubelet-serving
  usages:
    - digital signature
    - key encipherment
    - server auth
    - client auth
```

---

## Part III: Service Mesh

### 13. Istio mTLS

Mesh configuration:

```yaml
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
```

### 14. Istio mTLS Modes

Authentication modes:

| Mode | Behavior |
|---|---|
| DISABLE | Plaintext only |
| PERMISSIVE | Accept both |
| STRICT | mTLS required |

### 15. Destination Rules

Client mTLS configuration:

```yaml
apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: default
spec:
  host: "*.local"
  trafficPolicy:
    tls:
      mode: ISTIO_MUTUAL
```

### 16. Linkerd mTLS

Automatic encryption:

```bash
# Enable mTLS for namespace
kubectl annotate namespace default linkerd.io/inject=enabled

# Check mTLS status
linkerd viz stat deploy -n default
```

### 17. Linkerd Identity

Certificate hierarchy:

```
Trust anchor (root CA)
       ↓
Issuer (intermediate)
       ↓
Workload certificates
       ↓
Proxy identity
```

### 18. Cilium mTLS

eBPF-based mesh:

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: mtls-policy
spec:
  endpointSelector:
    matchLabels:
      app: api
  ingress:
    - fromEndpoints:
        - matchLabels:
            app: frontend
      authentication:
        mode: required
```

---

## Part IV: Implementation

### 19. Sidecar Proxy

Envoy configuration:

```yaml
static_resources:
  listeners:
    - name: mtls_listener
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                tls_certificates:
                  - certificate_chain: {filename: "/certs/server.crt"}
                    private_key: {filename: "/certs/server.key"}
                validation_context:
                  trusted_ca: {filename: "/certs/ca.crt"}
```

### 20. Direct mTLS

Application-level mTLS:

```go
// Server
tlsConfig := &tls.Config{
    ClientCAs:  caCertPool,
    ClientAuth: tls.RequireAndVerifyClientCert,
}

// Client
tlsConfig := &tls.Config{
    Certificates: []tls.Certificate{clientCert},
    RootCAs:      caCertPool,
}
```

### 21. gRPC mTLS

Secure gRPC:

```go
// Server
creds := credentials.NewTLS(&tls.Config{
    Certificates: []tls.Certificate{serverCert},
    ClientAuth:   tls.RequireAndVerifyClientCert,
    ClientCAs:    caCertPool,
})
server := grpc.NewServer(grpc.Creds(creds))

// Client
creds := credentials.NewTLS(&tls.Config{
    Certificates: []tls.Certificate{clientCert},
    RootCAs:      caCertPool,
})
conn, _ := grpc.Dial(addr, grpc.WithTransportCredentials(creds))
```

### 22. Network Policy

Layer 3/4 filtering:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-ingress
spec:
  podSelector:
    matchLabels:
      app: api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: frontend
      ports:
        - protocol: TCP
          port: 8080
```

### 23. Authorization Policy

Layer 7 authorization:

```yaml
apiVersion: security.istio.io/v1beta1
kind: AuthorizationPolicy
metadata:
  name: api-authz
spec:
  selector:
    matchLabels:
      app: api
  rules:
    - from:
        - source:
            principals: ["cluster.local/ns/default/sa/frontend"]
      to:
        - operation:
            methods: ["GET", "POST"]
            paths: ["/api/*"]
```

### 24. Service Accounts

Kubernetes identity:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: api-service
  annotations:
    spiffe.io/spiffeId: "spiffe://cluster.local/ns/default/sa/api"
---
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      serviceAccountName: api-service
```

### 25. Pod Security

Container constraints:

```yaml
apiVersion: v1
kind: Pod
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        readOnlyRootFilesystem: true
```

### 26. Secret Injection

Certificate mounting:

```yaml
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      volumeMounts:
        - name: tls-certs
          mountPath: /etc/tls
          readOnly: true
  volumes:
    - name: tls-certs
      secret:
        secretName: service-tls
```

## mTLS & Kubernetes Security Masterclass: Part 2 (Sections 27-54)

---

## Part V: Monitoring

### 27. mTLS Verification

Check connection status:

```bash
# Istio mTLS status
istioctl authn tls-check deployment/api.default

# Linkerd mTLS status
linkerd viz stat deploy -n default --from deploy/frontend

# OpenSSL verification
openssl s_client -connect api.default:443 \
  -cert client.crt -key client.key -CAfile ca.crt
```

### 28. Certificate Inspection

Examine workload certificates:

```bash
# Extract certificate from Istio sidecar
kubectl exec deploy/api -c istio-proxy -- \
  openssl s_client -connect localhost:15000 2>/dev/null | \
  openssl x509 -noout -text

# cert-manager certificate status
kubectl get certificate -o wide
kubectl describe certificate example-cert
```

### 29. QuReddy Kubernetes Scanning

Scan cluster certificates:

```bash
# Scan all TLS endpoints in namespace
qureddy scan tls *.default.svc.cluster.local --format cbom

# Scan service mesh certificates
qureddy scan k8s --namespace default --format sarif

# Generate CBOM for cluster
qureddy scan k8s --all-namespaces --format cbom -o cluster-cbom.json
```

### 30. Mesh Telemetry

Observability data:

| Metric | Purpose |
|---|---|
| istio_requests_total | Request count |
| istio_tcp_connections_opened_total | Connection count |
| envoy_ssl_handshake | Handshake success |
| envoy_ssl_ciphers | Cipher usage |

### 31. Audit Logging

Security events:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: RequestResponse
    resources:
      - group: certificates.k8s.io
        resources: ["certificatesigningrequests"]
      - group: ""
        resources: ["secrets"]
```

### 32. Alert Configuration

Certificate monitoring:

```yaml
groups:
  - name: mtls-alerts
    rules:
      - alert: CertificateExpiringSoon
        expr: |
          certmanager_certificate_expiration_timestamp_seconds
          - time() < 86400 * 7
        labels:
          severity: warning
        annotations:
          summary: "Certificate expiring in 7 days"
```

---

## Part VI: Troubleshooting

### 33. Connection Failures

Diagnosis steps:

| Symptom | Check |
|---|---|
| Connection refused | Service exists, port open |
| TLS handshake failed | Certificate validity |
| Certificate verify failed | CA trust chain |
| Connection reset | mTLS mode mismatch |

### 34. Certificate Errors

Common issues:

```bash
# Certificate expired
openssl x509 -in cert.pem -noout -dates

# Wrong CA
openssl verify -CAfile ca.crt cert.pem

# Key mismatch
openssl x509 -noout -modulus -in cert.pem | md5sum
openssl rsa -noout -modulus -in key.pem | md5sum
```

### 35. Istio Debugging

mTLS troubleshooting:

```bash
# Check proxy configuration
istioctl proxy-config cluster deploy/api -n default

# View TLS configuration
istioctl proxy-config secret deploy/api -n default

# Analyze issues
istioctl analyze -n default
```

### 36. Linkerd Debugging

Connection diagnostics:

```bash
# Check proxy status
linkerd viz stat deploy -n default

# Tap requests
linkerd viz tap deploy/api -n default

# Check identity
linkerd identity
```

### 37. Network Policy Issues

Connectivity checks:

```bash
# Test connection
kubectl exec deploy/frontend -- curl -v https://api:8080

# Check network policies
kubectl get networkpolicies -n default

# Describe policy
kubectl describe networkpolicy api-ingress
```

### 38. cert-manager Debugging

Certificate troubleshooting:

```bash
# Check certificate status
kubectl describe certificate example-cert

# View certificate request
kubectl get certificaterequest

# Check issuer
kubectl describe clusterissuer internal-ca

# View events
kubectl get events --field-selector reason=IssueError
```

---

## Part VII: Advanced Patterns

### 39. Zero Trust Architecture

Principles applied:

| Principle | Implementation |
|---|---|
| Verify explicitly | mTLS authentication |
| Least privilege | Authorization policies |
| Assume breach | Encrypt all traffic |
| Continuous verification | Short-lived certificates |

### 40. Mesh Federation

Multi-cluster mTLS:

```yaml
# Primary cluster
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
spec:
  values:
    global:
      meshID: mesh1
      multiCluster:
        clusterName: cluster1
      network: network1
```

### 41. External Service Integration

mTLS to external endpoints:

```yaml
apiVersion: networking.istio.io/v1beta1
kind: ServiceEntry
metadata:
  name: external-api
spec:
  hosts:
    - api.external.com
  ports:
    - number: 443
      name: https
      protocol: HTTPS
  resolution: DNS
---
apiVersion: networking.istio.io/v1beta1
kind: DestinationRule
metadata:
  name: external-api
spec:
  host: api.external.com
  trafficPolicy:
    tls:
      mode: MUTUAL
      clientCertificate: /etc/certs/client.crt
      privateKey: /etc/certs/client.key
      caCertificates: /etc/certs/ca.crt
```

### 42. Gateway mTLS

Ingress authentication:

```yaml
apiVersion: networking.istio.io/v1beta1
kind: Gateway
metadata:
  name: mtls-gateway
spec:
  selector:
    istio: ingressgateway
  servers:
    - port:
        number: 443
        name: https
        protocol: HTTPS
      tls:
        mode: MUTUAL
        credentialName: gateway-certs
      hosts:
        - "*.example.com"
```

### 43. Egress mTLS

Outbound security:

```yaml
apiVersion: networking.istio.io/v1beta1
kind: Gateway
metadata:
  name: egress-gateway
spec:
  selector:
    istio: egressgateway
  servers:
    - port:
        number: 443
        name: https
        protocol: HTTPS
      tls:
        mode: MUTUAL
        credentialName: egress-certs
      hosts:
        - "external.example.com"
```

### 44. Sidecar Injection

Automatic proxy deployment:

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    istio-injection: enabled
---
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: istio-sidecar-injector
webhooks:
  - name: sidecar-injector.istio.io
    namespaceSelector:
      matchLabels:
        istio-injection: enabled
```

---

## Part VIII: Security Hardening

### 45. TLS Configuration

Cipher suite restrictions:

```yaml
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: tls-ciphers
spec:
  configPatches:
    - applyTo: NETWORK_FILTER
      match:
        listener:
          filterChain:
            filter:
              name: envoy.filters.network.http_connection_manager
      patch:
        operation: MERGE
        value:
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
            common_http_protocol_options:
              headers_with_underscores_action: REJECT_REQUEST
```

### 46. Certificate Constraints

Validation requirements:

| Constraint | Purpose |
|---|---|
| Key usage | Limit operations |
| Extended key usage | Server/client auth |
| Name constraints | Restrict subjects |
| Path length | CA hierarchy depth |
| Validity period | Short-lived certs |

### 47. RBAC Hardening

Minimal permissions:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: cert-reader
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["service-tls"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: cert-reader-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: cert-reader
subjects:
  - kind: ServiceAccount
    name: api-service
```

### 48. Secret Encryption

etcd encryption:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - aescbc:
          keys:
            - name: key1
              secret: <base64-encoded-key>
      - identity: {}
```

### 49. Pod Security Standards

Restricted policy:

```yaml
apiVersion: pod-security.kubernetes.io/v1
kind: PodSecurityPolicy
metadata:
  name: restricted
spec:
  privileged: false
  allowPrivilegeEscalation: false
  requiredDropCapabilities:
    - ALL
  volumes:
    - 'configMap'
    - 'secret'
    - 'emptyDir'
  hostNetwork: false
  hostIPC: false
  hostPID: false
  runAsUser:
    rule: MustRunAsNonRoot
```

### 50. Admission Control

Policy enforcement:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: mtls-validator
webhooks:
  - name: mtls.security.example.com
    rules:
      - apiGroups: ["apps"]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["deployments"]
    failurePolicy: Fail
```

### 51. Network Segmentation

Microsegmentation:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-all
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-mesh
spec:
  podSelector:
    matchLabels:
      app: api
  ingress:
    - from:
        - podSelector:
            matchLabels:
              mesh: enabled
```

### 52. Runtime Security

Container protection:

| Control | Tool |
|---|---|
| Syscall filtering | Seccomp |
| LSM | AppArmor, SELinux |
| Network monitoring | Cilium Tetragon |
| File integrity | Falco |
| Image scanning | Trivy |

### 53. Secrets Rotation

Automated key rotation:

```yaml
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: rotating-secret
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: vault
    kind: ClusterSecretStore
  target:
    name: service-tls
  data:
    - secretKey: tls.crt
      remoteRef:
        key: pki/issue/service
        property: certificate
```

### 54. Compliance Controls

Kubernetes security standards:

| Standard | Controls |
|---|---|
| CIS Benchmark | Cluster hardening |
| NSA/CISA | Kubernetes guidance |
| PCI DSS | Network segmentation |
| SOC 2 | Access controls |
| NIST 800-190 | Container security |

## mTLS & Kubernetes Security Masterclass: Part 3 (Sections 55-68)

---

## Part IX: Post-Quantum mTLS

### 55. PQC in Service Mesh

Quantum-resistant migration:

| Component | Classical | PQC |
|---|---|---|
| Key exchange | X25519 | ML-KEM-768 |
| Signatures | ECDSA P-256 | ML-DSA-65 |
| Root CA | RSA-4096 | SLH-DSA-128s |
| Workload certs | ECDSA P-256 | ML-DSA-44 |

### 56. Hybrid mTLS

Dual algorithm deployment:

```
Client                              Server
   |                                   |
   |---- X25519 + ML-KEM ------------>|
   |<--- ECDSA + ML-DSA cert ---------|
   |---- ECDSA + ML-DSA cert -------->|
   |                                   |
   Combined key: KDF(X25519 || ML-KEM)
```

### 57. SPIFFE PQC

Future identity standards:

| Attribute | Current | PQC |
|---|---|---|
| SVID signature | ECDSA | ML-DSA, SLH-DSA |
| Key algorithm | P-256 | ML-KEM-768 |
| Certificate size | ~1 KB | ~5 KB |
| Rotation impact | Minimal | Higher bandwidth |

### 58. Migration Planning

Kubernetes PQC transition:

| Phase | Action |
|---|---|
| Inventory | Identify all certificates |
| Test | PQC in staging |
| Hybrid | Deploy dual-algorithm |
| Monitor | Performance impact |
| Migrate | Full PQC deployment |

---

## Part X: Enterprise Patterns

### 59. Multi-Tenant Isolation

Namespace security:

```yaml
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: tenant-mtls
  namespace: tenant-a
spec:
  mtls:
    mode: STRICT
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: tenant-isolation
  namespace: tenant-a
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              tenant: a
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              tenant: a
```

### 60. Cross-Cluster Communication

Federated mTLS:

```yaml
# Cluster A trust bundle
apiVersion: v1
kind: ConfigMap
metadata:
  name: cluster-b-ca
data:
  ca.crt: |
    -----BEGIN CERTIFICATE-----
    <Cluster B root CA>
    -----END CERTIFICATE-----
---
# Remote cluster endpoint
apiVersion: networking.istio.io/v1beta1
kind: ServiceEntry
metadata:
  name: cluster-b-service
spec:
  hosts:
    - api.cluster-b.local
  endpoints:
    - address: 10.0.0.1
      ports:
        https: 443
```

### 61. GitOps Integration

Certificate management in Git:

```yaml
# Sealed secret for certificate
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: service-tls
spec:
  encryptedData:
    tls.crt: AgBy...
    tls.key: AgCc...
---
# ArgoCD application
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: cert-manager
spec:
  source:
    repoURL: https://charts.jetstack.io
    chart: cert-manager
  destination:
    namespace: cert-manager
```

### 62. Service Mesh Selection

Comparison matrix:

| Feature | Istio | Linkerd | Cilium |
|---|---|---|---|
| mTLS | SPIFFE/SVID | Custom | eBPF |
| Performance | Medium | High | Highest |
| Complexity | High | Low | Medium |
| L7 policy | Full | Basic | Full |
| Observability | Extensive | Good | Good |

---

## Part XI: Compliance

### 63. Audit Requirements

Compliance evidence:

| Requirement | Evidence |
|---|---|
| Encryption in transit | mTLS configuration |
| Certificate management | cert-manager policies |
| Access control | RBAC bindings |
| Network segmentation | Network policies |
| Key rotation | Certificate lifecycle |

### 64. Compliance Mapping

Standards alignment:

| Standard | Kubernetes Control |
|---|---|
| PCI DSS 4.2.1 | TLS 1.2+ for cardholder data |
| HIPAA 164.312(e)(1) | Encryption for PHI |
| SOC 2 CC6.1 | Logical access controls |
| FedRAMP SC-8 | Transmission confidentiality |

### 65. CI/CD Security Scanning

Pipeline integration:

```yaml
- name: Scan mTLS configuration
  run: |
    qureddy scan k8s --namespace default --format sarif -o mtls.sarif

- name: Verify certificate status
  run: |
    kubectl get certificate -A -o json | \
      jq '.items[] | select(.status.conditions[].status != "True")'

- name: Check network policies
  run: |
    kubectl get networkpolicy -A -o yaml | \
      qureddy analyze --policy network-policy.yml
```

---

## Part XII: References

### 66. Export Formats

Generate evidence:

```bash
# CBOM for Kubernetes certificates
qureddy scan k8s --all-namespaces --format cbom -o k8s-cbom.json

# SARIF for mTLS findings
qureddy scan k8s --namespace prod --format sarif -o mtls.sarif

# JSON inventory
qureddy scan k8s --format json -o k8s-inventory.json
```

### 67. Best Practices Summary

| Practice | Benefit |
|---|---|
| Enable STRICT mTLS | Mandatory encryption |
| Short-lived certs | Reduced exposure |
| Automate rotation | Prevent expiration |
| Network policies | Defense in depth |
| Authorization policies | Fine-grained access |
| Service accounts | Workload identity |
| Secret encryption | Protect at rest |
| Audit logging | Compliance evidence |

### 68. References

**Kubernetes:**
- Kubernetes Security - kubernetes.io/docs/concepts/security/
- CIS Kubernetes Benchmark
- NSA/CISA Kubernetes Hardening Guide

**Service Mesh:**
- Istio Security - istio.io/docs/concepts/security/
- Linkerd mTLS - linkerd.io/features/automatic-mtls/
- Cilium Network Policy - docs.cilium.io/

**Identity:**
- SPIFFE - spiffe.io
- SPIRE - spiffe.io/spire/
- cert-manager - cert-manager.io

**Standards:**
- NIST 800-204 - Security Strategies for Microservices
- NIST 800-190 - Container Security Guide
- PCI DSS 4.0 - Requirements 1, 2, 4

**Tools:**
- QuReddy - Kubernetes certificate scanning
- kube-bench - CIS benchmark checker
- kubeaudit - Cluster auditing
- Falco - Runtime security
- OPA/Gatekeeper - Policy enforcement

---

*Agent: claude-opus-4-5*
