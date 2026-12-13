<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# ADR: Authorization architecture for the QuReddy MCP server

**Status:** Proposed
**Scope:** Who issues, checks, and exchanges tokens between an MCP client and `qureddy-mcp`
**Related:** [mcp-server-adr.md](mcp-server-adr.md) (server design), milestone
"MCP Server — QuReddy CLI Agent Interface"

**Learning path:** [mcp-masterclass.md](mcp-masterclass.md) walks through these ADRs with wire payloads and code evidence.

## Contents

1. [Decision summary](#1-decision-summary)
2. [Roles](#2-roles)
3. [Token flow](#3-token-flow)
4. [Requirements](#4-requirements)
5. [Conformance evidence](#5-conformance-evidence)
6. [What the current `qureddy.mcp` does (main, Python)](#6-what-the-current-qureddymcp-does-main-python)
7. [Reference implementations](#7-reference-implementations)
8. [Compatibility findings](#8-compatibility-findings)
9. [Rauthy hardening for the lab](#9-rauthy-hardening-for-the-lab)
10. [Decisions](#10-decisions)
11. [Rollout](#11-rollout)
12. [Tracking](#12-tracking)
13. [Evidence sources](#13-evidence-sources)

## 1. Decision summary

| Decision | Choice |
| --- | --- |
| Authorization server (lab) | Rauthy v0.38.3 or later (Rust, Apache-2.0) |
| Authorization server (production) | The customer's IdP (Okta, Entra); Rauthy is a lab and demo IdP |
| Gateway / edge resource server | Target: Rust MCP gateway ([mcp-gateway-adr.md](mcp-gateway-adr.md), epic #1191). Interim: agentgateway OSS, `provider` unset for Rauthy |
| Token exchange | Mint STS, RFC 8693 delegation with an `act` chain |
| Client registration | Client ID Metadata Documents (CIMD); DCR only for older clients |
| Signing | User token `EdDSA` (Rauthy default; agentgateway cannot parse `Ed25519` or `ML-DSA-*` headers, CX-02); scoped token `ML-DSA-65` from Mint STS |
| Behind the gateway | `qureddy-mcp` accepts one credential: a Mint STS token with `aud` = `qureddy-mcp`, over mTLS from the gateway (§4.3). Every client authentication mode ends at the gateway |
| MCP server implementation standard | Apollo MCP Server (Rust, rmcp) patterns; QuReddy adds scan runner, SSRF guard, output sanitizing, OBO (§7.3) |
| Token passthrough | Never: the user token stops at the gateway, the scan subprocess gets no token |

## 2. Roles

| Role | Component | Rules it must meet |
| --- | --- | --- |
| Authorization server | Rauthy | OAuth 2.1 draft-17 §3-4; MCP 2026-07-28 AS rules (CIMD, RFC 8414, RFC 9207 `iss`, RFC 8707) |
| Public resource server | Rust MCP gateway (interim: agentgateway) | OAuth 2.1 §5; RFC 9728; RFC 9449; MCP audience and passthrough rules |
| Token exchange service | Mint STS | RFC 8693; RFC 6749 §5 token-endpoint rules |
| Internal resource server | `qureddy-mcp` | Same as the gateway, for tokens issued by Mint STS |

Neither gateway issues user tokens. agentgateway Its metadata proxy, client-registration shim, and Entra
authorize/token proxy (`crates/agentgateway/src/mcp/auth.rs`) adapt IdPs that lack MCP features;
Rauthy needs none of them.

## 3. Token flow

### 3.0 Overview

The diagrams in §3 show the interim agentgateway edge. The Rust MCP gateway takes the same legs and adds DPoP, step-up and pre-auth limits ([mcp-gateway-adr.md](mcp-gateway-adr.md) §5).

```mermaid
sequenceDiagram
    participant C as MCP client
    participant R as Rauthy
    participant G as agentgateway
    participant M as Mint STS
    participant Q as qureddy-mcp
    C->>G: POST /qureddy/mcp (no token)
    G-->>C: 401 resource_metadata
    C->>R: CIMD + authorize (S256, resource) + token
    R-->>C: user token (EdDSA, aud includes gateway MCP URL)
    C->>G: tools/call + user token
    G->>M: RFC 8693 (subject = user token, actor = gateway)
    M-->>G: scoped token (ML-DSA-65, aud = qureddy-mcp, act chain)
    G->>Q: tools/call + scoped token only
    Q-->>G: result + CBOM
    G-->>C: result
```

Rendered: [diagrams/auth-overview.svg](diagrams/auth-overview.svg)

ASCII fallback:

```text
client --1 no token--> gateway --401--> client
client --CIMD, authorize S256, token--> Rauthy --user token (EdDSA)--> client
client --tools/call + user token--> gateway --RFC 8693--> Mint STS --scoped token (ML-DSA-65)--> gateway
gateway --scoped token only--> qureddy-mcp --spawn, no token--> qureddy CLI --> scan target
```

### 3.1 Topology

```mermaid
flowchart LR
    subgraph PUB["Public zone (TLS 1.3, X25519MLKEM768)"]
        C["MCP client<br/>Claude, CIMD client_id"]
        B["Browser<br/>user sign-in"]
    end
    subgraph EDGE["Edge"]
        G["agentgateway<br/>PRM, 401, JWT check, CEL"]
    end
    subgraph IDP["Identity"]
        R["Rauthy AS<br/>issuer https://rauthy/auth/v1/"]
    end
    subgraph INT["Internal zone (mTLS)"]
        M["Mint STS<br/>RFC 8693, ML-DSA-65"]
        Q["qureddy-mcp<br/>Rust, rmcp"]
        X["qureddy CLI<br/>subprocess, no token"]
    end
    T[("Scan target<br/>TLS / SSH")]
    C -->|"1-4, 16, 30"| G
    C -->|"5-6, 14-15, R1"| R
    B -->|"7, 10-13"| R
    R -->|"8-9 CIMD fetch"| C
    G -->|"17-18 JWKS"| R
    G -->|"21, 23 token exchange"| M
    M -->|"22 JWKS"| R
    G -->|"24, 29 scoped token only"| Q
    Q -->|"25 JWKS"| M
    Q -->|"27 spawn"| X
    X -->|"28 probes"| T
    classDef pub fill:#1e3a5f,stroke:#60a5fa,color:#e0f2fe
    classDef edge fill:#3b1f5f,stroke:#c084fc,color:#f3e8ff
    classDef idp fill:#5f3b1f,stroke:#fb923c,color:#ffedd5
    classDef int fill:#1f5f3b,stroke:#4ade80,color:#dcfce7
    classDef tgt fill:#5f1f1f,stroke:#f87171,color:#fee2e2
    class C,B pub
    class G edge
    class R idp
    class M,Q,X int
    class T tgt
```

Rendered: [diagrams/auth-topology.svg](diagrams/auth-topology.svg)

```text
PUBLIC                EDGE              IDENTITY            INTERNAL (mTLS)
client ---1-4,16-->  agentgateway --17--> Rauthy <--22-- Mint STS
client ---5-15----------------------->  Rauthy             ^   |
browser --7-13----------------------->  Rauthy             |   | 23 scoped token
                     agentgateway ------------21----------+   v
                     agentgateway ---24 scoped token---> qureddy-mcp --25--> Mint JWKS
                                                         qureddy-mcp --27--> qureddy CLI --28--> target
```

### 3.2 Discovery and sign-in (legs 1-13)

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client
    participant B as Browser
    participant G as agentgateway
    participant R as Rauthy
    C->>G: POST /qureddy/mcp, Mcp-Method, no Authorization
    G-->>C: 401 WWW-Authenticate Bearer resource_metadata, scope
    C->>G: GET /.well-known/oauth-protected-resource/qureddy/mcp
    G-->>C: 200 resource, authorization_servers, scopes_supported
    C->>R: GET /.well-known/oauth-authorization-server/auth/v1
    R-->>C: 200 issuer, endpoints, S256, CIMD supported, iss supported
    B->>R: GET /authorize client_id=CIMD URL, S256, state, resource
    R->>C: GET client.json (SSRF guarded)
    C-->>R: 200 client metadata, redirect_uris
    R-->>B: login form (client name, redirect host)
    B->>R: POST credentials or passkey, MFA
    R-->>B: 302 redirect_uri?code, state, iss
    B->>C: code, state, iss (client checks state and iss)
```

Rendered: [diagrams/auth-legs-01-13.svg](diagrams/auth-legs-01-13.svg)

```text
1  client -> gw      POST /qureddy/mcp (no token)
2  gw -> client      401 + resource_metadata + scope
3  client -> gw      GET PRM (RFC 9728)
4  gw -> client      200 PRM
5  client -> rauthy  GET AS metadata (RFC 8414 path insertion)
6  rauthy -> client  200 metadata (S256, CIMD, iss)
7  browser -> rauthy GET /authorize (CIMD client_id, S256, resource)
8  rauthy -> host    GET client.json (SSRF guard)
9  host -> rauthy    200 client metadata
10 rauthy -> browser login form
11 browser -> rauthy credentials / passkey / MFA
12 rauthy -> browser 302 code + state + iss
13 browser -> client code + state + iss
```

### 3.3 Token and edge (legs 14-20, R1)

```mermaid
sequenceDiagram
    participant C as MCP client
    participant G as agentgateway
    participant R as Rauthy
    C->>R: POST /oidc/token code, code_verifier, resource
    R-->>C: 200 no-store, access_token EdDSA aud=gateway URL, refresh_token
    Note over C,R: R1 refresh: rotated, old token deleted, resource may only narrow
    C->>G: POST /qureddy/mcp Authorization Bearer, Mcp-Method tools/call, Mcp-Name scan_tls
    G->>R: GET /oidc/certs (cache miss)
    R-->>G: JWKS OKP + RSA (AKP skipped)
    Note over G: kid, iss exact, aud contains gateway URL, exp, nbf, CEL tool + group
    G-->>C: deny: 401 invalid_token or 403 insufficient_scope (403 not emitted today, agentgateway#47)
```

Rendered: [diagrams/auth-legs-14-20.svg](diagrams/auth-legs-14-20.svg)

```text
14 client -> rauthy  POST /token (code, verifier, resource)
15 rauthy -> client  200 user token EdDSA, aud includes gateway URL
R1 client -> rauthy  refresh (rotation)
16 client -> gw      tools/call + Bearer user token (DPoP pending #1172)
17 gw -> rauthy      GET JWKS (cache miss)
18 rauthy -> gw      JWKS
19 gw local          signature, iss, aud, exp, nbf, CEL
20 gw -> client      401 / 403 on deny
```

### 3.4 On-behalf-of and scan (legs 21-30)

```mermaid
sequenceDiagram
    participant C as MCP client
    participant G as agentgateway
    participant M as Mint STS
    participant R as Rauthy
    participant Q as qureddy-mcp
    participant X as qureddy CLI
    participant T as Scan target
    G->>M: POST /token RFC 8693 subject=user token, actor=gateway JWT, audience=qureddy-mcp, private_key_jwt (mTLS)
    M->>R: GET discovery + JWKS (pinned CA, mint-sts#412)
    M-->>G: 200 no-store, Pragma, scoped token ML-DSA-65, sub=user, act chain, aud=qureddy-mcp, max 5 min
    G->>Q: tools/call + scoped token only (mTLS)
    Q->>M: GET /jwks (cache miss)
    Note over Q: iss=Mint, aud=qureddy-mcp, exp, act.sub=agentgateway, scope per tool
    Q->>X: spawn qureddy scan tls, QUREDDY_BLOCK_INTERNAL_TARGETS=1, no token
    X->>T: TLS ClientHello probes, no credentials
    T-->>X: ServerHello, certificate chain
    X-->>Q: exit 0 / 2 / 3 / 4 / 70 + JSON
    Q-->>G: 200 structuredContent + CBOM, or task handle
    G-->>C: 200 result unchanged
```

Rendered: [diagrams/auth-legs-21-30.svg](diagrams/auth-legs-21-30.svg)

```text
21 gw -> mint        RFC 8693 exchange (mTLS, private_key_jwt)
22 mint -> rauthy    discovery + JWKS (pinned CA)
23 mint -> gw        scoped token ML-DSA-65, act chain
24 gw -> qmcp        tools/call + scoped token only
25 qmcp -> mint      JWKS
26 qmcp local        iss, aud, exp, act, scope
27 qmcp -> cli       spawn, no token, internal targets blocked
28 cli -> target     probes
29 qmcp -> gw        result + CBOM or task handle
30 gw -> client      result
```

### 3.5 Every leg

Hosts: `rauthy` (IdP / AS, issuer `https://rauthy/auth/v1/`), `gw` (agentgateway, public edge), `mint` (Mint STS, internal), `qureddy-mcp` (internal), `client` (MCP client, for example Claude). Public legs: TLS 1.3 with X25519MLKEM768. Internal legs: mTLS. Endpoints for Rauthy and Mint STS are taken from their routers (`src/api/src/oidc.rs`, `crates/sts-http/src/router.rs`).

#### A. Discovery

| # | From → to | Request | Response | Checks and failures |
| --- | --- | --- | --- | --- |
| 1 | client → gw | `POST https://gw/qureddy/mcp` with `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method: tools/call`, `Mcp-Name: scan_tls`, no `Authorization` | see 2 | Host and Origin allowlist (DNS rebinding) |
| 2 | gw → client |  | `401` + `WWW-Authenticate: Bearer resource_metadata="https://gw/.well-known/oauth-protected-resource/qureddy/mcp", scope="qureddy:scan"` | MCP: 401 for missing or invalid token |
| 3 | client → gw | `GET /.well-known/oauth-protected-resource/qureddy/mcp` | see 4 |  |
| 4 | gw → client |  | `200` `{resource: "https://gw/qureddy/mcp", authorization_servers: ["https://rauthy/auth/v1/"], scopes_supported: ["qureddy:scan"], bearer_methods_supported: ["header"]}` | RFC 9728 |
| 5 | client → rauthy | `GET /.well-known/oauth-authorization-server/auth/v1` (RFC 8414 path insertion; falls back to `/.well-known/openid-configuration`) | see 6 |  |
| 6 | rauthy → client |  | `200` with `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `code_challenge_methods_supported`, `client_id_metadata_document_supported: true`, `authorization_response_iss_parameter_supported: true` | Client stops if `code_challenge_methods_supported` lacks `S256` |

#### B. Sign-in (CIMD + authorization code + PKCE)

| # | From → to | Request | Response | Checks and failures |
| --- | --- | --- | --- | --- |
| 7 | browser → rauthy | `GET /auth/v1/oidc/authorize?response_type=code&client_id=https://claude.ai/.../client.json&redirect_uri=...&code_challenge=<S256>&code_challenge_method=S256&state=...&scope=openid qureddy:scan&resource=https://gw/qureddy/mcp` | login page, or an error page if the client or redirect is invalid (no redirect on a bad `redirect_uri`) | Client fetch below; S256 only; `resource` in the CIMD allowlist |
| 8 | rauthy → client host | `GET https://claude.ai/.../client.json` (no redirects, no proxy, public addresses only, size cap) | see 9 | SSRF guard |
| 9 | client host → rauthy |  | `200` `{client_id, client_name, redirect_uris, grant_types, token_endpoint_auth_method: "none"}` | `client_id` = URL exactly; valid JSON; cached (`cache_lifetime`) |
| 10 | rauthy → browser |  | Login form showing the client name and redirect hostname | Warn on localhost-only redirect URIs |
| 11 | browser → rauthy | `POST /auth/v1/oidc/authorize` (credentials or passkey / WebAuthn) | see 12 | MFA (`force_mfa`), brute-force limits, consent |
| 12 | rauthy → browser |  | `302 Location: <redirect_uri>?code=...&state=...&iss=https://rauthy/auth/v1/` | RFC 9207 `iss` |
| 13 | browser → client | `GET <redirect_uri>?code&state&iss` (loopback or https) |  | Client checks `state` and `iss` (SEP-2468) before redeeming |

#### C. Token endpoint

| # | From → to | Request | Response | Checks and failures |
| --- | --- | --- | --- | --- |
| 14 | client → rauthy | `POST /auth/v1/oidc/token` form: `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier`, `resource=https://gw/qureddy/mcp`; header `DPoP: <proof>` | see 15 | Code single use; verifier matches; `resource` equals the one granted at 7; DPoP proof |
| 15 | rauthy → client |  | `200` `Cache-Control: no-store`; `{access_token, token_type: "DPoP", expires_in, refresh_token, scope}`. Access token: `iss=https://rauthy/auth/v1/`, `sub`=user, `aud=[client_id, https://gw/qureddy/mcp]`, `scope`, `cnf.jkt`, signed `EdDSA` | Failures: `400` `invalid_grant` (bad code or verifier), `invalid_target` (resource). Rauthy sends some errors as `"BadRequest"` (AS-12) |
| R1 | client → rauthy | `POST /auth/v1/oidc/token` `grant_type=refresh_token`, `refresh_token`, `resource`, DPoP | `200` new pair; old refresh token deleted | Rotation; early use invalidates; `resource` may only narrow |

#### D. Tool call at the edge

| # | From → to | Request | Response | Checks and failures |
| --- | --- | --- | --- | --- |
| 16 | client → gw | `POST /qureddy/mcp` with `Authorization: Bearer <access_token>` (DPoP at the edge pending qureddy#1172), `Mcp-Method: tools/call`, `Mcp-Name: scan_tls`, body `{params: {name: "scan_tls", arguments: {target}, _meta: {io.modelcontextprotocol/protocolVersion, clientInfo}}}` | see 20 or 21 | Header and body must agree (`HeaderMismatch`) |
| 17 | gw → rauthy | `GET /auth/v1/oidc/certs` (cache miss only) | see 18 |  |
| 18 | rauthy → gw |  | `200` JWKS: `OKP`/`Ed25519` and RSA keys; `AKP` keys are skipped by the gateway |  |
| 19 | gw (local) |  |  | Signature by `kid`; `iss` exactly `https://rauthy/auth/v1/`; `aud` contains `https://gw/qureddy/mcp`; `exp`, `nbf`; DPoP proof matches `cnf.jkt`; CEL: `mcp.tool.name in [...] && "pqc-scanners" in jwt.groups` |
| 20 | gw → client (deny) |  | `401` `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="..."`, or `403` `WWW-Authenticate: Bearer error="insufficient_scope", scope="qureddy:scan", resource_metadata="..."` | Client steps up and keeps its earlier scopes |

#### E. On-behalf-of exchange

| # | From → to | Request | Response | Checks and failures |
| --- | --- | --- | --- | --- |
| 21 | gw → mint | `POST https://mint/token` (mTLS) form: `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token=<user token>`, `subject_token_type=...:access_token`, `actor_token=<gateway-signed JWT>`, `actor_token_type=...:jwt`, `audience=qureddy-mcp`, `scope=qureddy:scan`, `client_assertion_type=...:jwt-bearer`, `client_assertion=<private_key_jwt>` | see 23 |  |
| 22 | mint → rauthy | `GET /.well-known/openid-configuration` then `GET /auth/v1/oidc/certs` (bootstrap, pinned CA `STS_TRUST_ANCHOR_CA_FILE`) | JWKS | Issuer exact match (#413); allowed algorithms (#410) |
| 23 | mint → gw |  | `200` `Cache-Control: no-store`, `Pragma: no-cache`; `{access_token, issued_token_type: ...:access_token, token_type, expires_in, scope}`. Token: `iss=https://mint`, `sub`=user, `aud=qureddy-mcp`, `act={sub: "agentgateway", act: {sub: <client_id>}}`, `scope=qureddy:scan`, `client_id`, signed `ML-DSA-65`, at most 5 min | Failures: `400` `invalid_request` (bad subject or actor token), `invalid_target` (audience not in target policy), `invalid_scope`; `401` `invalid_client` (assertion). Gates: `may_act`, actor allowlist, target client and actor binding, DPoP requirement, `jti` replay |

#### F. Backend and scan

| # | From → to | Request | Response | Checks and failures |
| --- | --- | --- | --- | --- |
| 24 | gw → qureddy-mcp | `POST https://qureddy-mcp:8080/mcp` (mTLS) with `Authorization: Bearer <scoped token>` and the same `Mcp-*` headers. The user token is never forwarded | see 26 |  |
| 25 | qureddy-mcp → mint | `GET https://mint/jwks` (cache miss only) | `200` JWKS with `AKP` (ML-DSA) keys |  |
| 26 | qureddy-mcp (local) |  | `401` / `403` back to gw on failure | `iss=https://mint`; `aud=qureddy-mcp`; `exp`; `act.sub=agentgateway`; scope per tool; Host allowlist = gw only |
| 27 | qureddy-mcp → qureddy CLI | subprocess `qureddy scan tls <host:port> --format json --compact` with `QUREDDY_BLOCK_INTERNAL_TARGETS=1`, timeout, kill on drop. No token, no secrets in argv or env | exit code `0` / `2` / `3` / `4` / `70` | SSRF guard on the target |
| 28 | qureddy CLI → scan target | TLS ClientHello probes (classical, hybrid ML-KEM, PQC groups), no credentials | ServerHello, certificate chain | Read-only, open-world |
| 29 | qureddy-mcp → gw |  | `200` MCP result `resultType: "complete"` with `structuredContent` (scan JSON) and the CycloneDX CBOM, or a task handle (`io.modelcontextprotocol/tasks`) for long scans, polled with `tasks/get` | Audit: hashed `sub`, `act` chain, tool, target, exit code |
| 30 | gw → client |  | `200` result passed through unchanged | Audit at the edge; token never echoed |

Machine-to-machine (2LO): legs 5-15 become one `POST /auth/v1/oidc/token` with `grant_type=client_credentials`, `client_id`, `client_secret` (Rauthy has no `private_key_jwt`, AS-11) and `resource=https://gw/qureddy/mcp`. Legs 16-30 stay the same.

Gaps against this target: leg 15 signs `EdDSA` because the gateway cannot parse ML-DSA headers (CX-02); leg 22 needs #413, #410 and #412; leg 21's gateway-signed actor token needs a Mint STS client-as-actor mode; `may_act` is not issued by Rauthy; leg 26 needs the Mint STS verify crate built with `pqc`.

## 4. Requirements

### 4.1 Server requirements

The user's broad token never leaves `qureddy-mcp`: it is validated there, then exchanged at Mint STS for a token scoped to one downstream audience.

| ID | Requirement | Priority | Basis |
| --- | --- | --- | --- |
| SR-01 | stdio mode takes no OAuth; credentials only from the environment | P0 | MCP authorization spec, stdio rule |
| SR-02 | HTTP mode is an OAuth resource server: publish RFC 9728 protected-resource metadata, answer `401` with `WWW-Authenticate` | P0 | MCP authorization spec |
| SR-03 | Reject any token whose `aud` is not this server; check `iss`, `exp`, `nbf` | P0 | MCP spec: token passthrough forbidden |
| SR-04 | Call downstream APIs only with an RFC 8693 delegated token: `sub` = user, `act` = `qureddy-mcp`, one `aud` | P0 | NIST agent identity tenets 01 to 04 |
| SR-05 | Accept ID-JAG assertions at Mint STS through the `jwt-bearer` grant; enforce audience, `jti` replay and injection checks | P1 | IETF ID-JAG draft-06; SP 800-63C-4 FAL2 |
| SR-06 | Validate `Host` and `Origin` on every HTTP request; loopback allowlist by default | P0 | MCP transport spec; rmcp CVE-2026-42559 |
| SR-07 | Run every scan with `QUREDDY_BLOCK_INTERNAL_TARGETS=1` unless `--allow-internal` | P0 | SSRF guard |
| SR-08 | Scan targets receive no user token | P0 | Least privilege |
| SR-09 | Log `sub`, `act`, tool, target, verdict for every call; never log tokens | P0 | Tenet 10, immutable evidence |
| SR-10 | DPoP-bound tokens for HTTP clients that support them | P2 | RFC 9449 via `sts-dpop` |
| SR-11 | API keys only behind a dev feature flag, absent from release builds | P1 | Tenet 04: no static reusable secrets |
| SR-12 | Request rate limits live at agentgateway (per `sub`, per tool, per target, via CEL keys); `qureddy-mcp` caps concurrent scans and keeps a per-credential limit only when reachable without the gateway | P1 | §7.7; agentgateway `http/localratelimit.rs`, `http/remoteratelimit.rs`; Apollo AP-04 |
| SR-13 | Accept opaque tokens through RFC 7662 introspection; cache by token hash, short TTL | P2 | Apollo pattern AP-09 (#1176) |
| SR-14 | Cap request bodies (5 MiB) before JSON parsing | P1 | GitHub pattern AP-13 (#1176) |
| SR-15 | Read-only mode: operator sets the ceiling; a request header may only tighten it | P1 | GitHub pattern AP-14 (#1113) |
| SR-16 | Treat scan output as untrusted: strip tag, BiDi and invisible characters from target-supplied strings and label results untrusted | P0 | GitHub patterns AP-17, AP-18; prompt injection via certificate subjects and banners (#1178) |

### 4.2 Authorization server requirements

Held against any IdP; the Rauthy column is checked in source.

| ID | Requirement | Source | Rauthy |
| --- | --- | --- | --- |
| AS-01 | OAuth 2.1 AS; PKCE S256 only, `plain` refused | MCP auth; OAuth 2.1 draft-17 §4.1.1 | Partial: advertises and accepts `plain` (`well_known.rs:176`, `authorization_code.rs:147`). Config: per-client `challenge = S256` |
| AS-02 | `code_verifier` without an earlier `code_challenge` → `invalid_request` | OAuth 2.1 §3.2.4 | Gap: not checked (`authorization_code.rs:137`) |
| AS-03 | Exact redirect-URI match; loopback port may vary | OAuth 2.1 §4.1.1; MCP | Pass if no `*` URIs registered; set `rfc_8252_enable = true` |
| AS-04 | Code single use; reuse revokes tokens (SHOULD) | OAuth 2.1 §4.1.3 | Single use pass (`find_remove`); no revoke on reuse |
| AS-05 | Public-client refresh tokens rotated or sender-bound | OAuth 2.1 §4.3.1; MCP | Pass: delete-on-use + DPoP `cnf` |
| AS-06 | No implicit, no password grant | OAuth 2.1 §1.8 | Pass if `password` never enabled per client |
| AS-07 | AS metadata at RFC 8414 path-insertion form, with `code_challenge_methods_supported` | MCP discovery | Pass: `/.well-known/oauth-authorization-server/auth/v1` (`oidc.rs:1581`) |
| AS-08 | CIMD: fetch, `client_id` = URL, valid JSON, redirect URIs from the document, SSRF guard | MCP 2026-07-28 (DCR deprecated, PR #2858) | Pass (`clients.rs:2040-2104`); off by default: `ephemeral_clients.enable = true` |
| AS-09 | `iss` in the authorization response | SEP-2468 (RFC 9207) | Pass (`auth_codes.rs:96`) |
| AS-10 | RFC 8707 `resource` → token `aud` | MCP | Pass; CIMD clients deny by default: set `ephemeral_clients.allowed_resources` |
| AS-11 | Asymmetric client auth (`private_key_jwt`) for 2LO | NIST tenet 04 | Gap: `client_secret_*` and `none` only |
| AS-12 | Token-endpoint errors use RFC 6749 §5.2 codes; `Pragma: no-cache` | RFC 6749 §5.1-5.2; RFC 8693 §2.2.2 | Gap: `"error":"BadRequest"` / `"Unauthorized"`; no `Pragma` |

### 4.3 Authentication modes

Rule: every client authentication mode ends at the gateway. Behind it, each hop has one credential.

```mermaid
flowchart LR
    subgraph EDGE["At the gateway: client modes"]
        M1["3LO: auth code + PKCE S256 + CIMD"]
        M2["2LO: client_credentials + resource"]
        M3["Workload identity: jwt-bearer (CI)"]
        M4["ID-JAG: jwt-bearer (enterprise SSO)"]
        M5["stdio: environment, local only"]
    end
    subgraph BIND["Token binding, per client"]
        B1["DPoP (RFC 9449)"]
        B2["mTLS cert (RFC 8705)"]
        B3["bearer, allowlisted"]
    end
    subgraph BEHIND["Behind the gateway: one credential per hop"]
        H1["gateway -> Mint STS: private_key_jwt + mTLS"]
        H2["gateway -> qureddy-mcp: Mint token, aud=qureddy-mcp, mTLS"]
        H3["qureddy-mcp -> CLI: none"]
    end
    M1 & M2 & M3 & M4 --> BIND --> H1 --> H2 --> H3
```

Rendered: [diagrams/auth-modes.svg](diagrams/auth-modes.svg)

```text
client modes (3LO | 2LO | workload | ID-JAG) --binding (DPoP | RFC 8705 | bearer allowlist)--> gateway
gateway --private_key_jwt + mTLS--> Mint STS --scoped ML-DSA token--> gateway --mTLS--> qureddy-mcp --no token--> CLI
stdio: client --env credentials--> qureddy-mcp (local only, no gateway)
```

At the gateway (client to edge):

| Mode | Flow | Who | Issuer | Status | Evidence / tracking |
| --- | --- | --- | --- | --- | --- |
| 3LO | Authorization code + PKCE S256 + CIMD, `resource`, `iss` checked (RFC 9207) | Interactive clients | Rauthy (lab), customer IdP | Designed, legs 5-15 | Rauthy `clients.rs:2040`, `auth_codes.rs:96`; config §9 |
| Refresh | Rotated refresh token, `resource` may only narrow | 3LO clients | Same | Designed, leg R1 | Rauthy `validation.rs:129-165` |
| 2LO | `client_credentials` + `resource` | Services | Rauthy, customer IdP | Designed; Rauthy has shared secrets only | AS-11 |
| Workload identity | `jwt-bearer` (RFC 7523): GitHub OIDC or Kubernetes service-account token to Mint STS | CI agents | Mint STS | New | #1200 |
| ID-JAG | `jwt-bearer` with an identity assertion (draft-ietf-oauth-identity-assertion-authz-grant-06) | Enterprise SSO, cross-app | Rauthy issues (v0.38.0); Mint STS redeems | Mint branch ready, not pushed | mint-sts#411, SR-05 |
| DPoP binding | Proof per request, `cnf.jkt`, `jti` replay | Clients that sign proofs | - | Gateway stage 6 | #1185; SEP-1932 |
| RFC 8705 binding | mTLS client certificate, `cnf.x5t#S256` | Machine clients | - | New | #1201 |
| Bearer | Unbound token | Clients without DPoP | - | Allowlist per `client_id`, audited | #1203 |
| Opaque tokens | RFC 7662 introspection, hashed-token cache | Customer IdPs that issue them | Customer IdP | Optional | SR-13 |
| API key | Static key | Development only | - | Off in release builds | SR-11 |
| stdio | Credentials from the environment | Local IDE, CLI | - | Designed | SR-01 |
| Legacy registration | Pre-registered client id, or DCR | Clients without CIMD | IdP | Allowed per client; DCR deprecated in MCP | - |

Behind the gateway (one credential per hop):

| Hop | Credential | Checks | Evidence / tracking |
| --- | --- | --- | --- |
| Gateway to Mint STS | `private_key_jwt` client assertion + mTLS; gateway-signed actor token | Client id allowlist, `may_act`, target policy | Legs 21-23; #1188, mint-sts#415 |
| Mint STS to IdP | JWKS fetch with pinned CA | Issuer exact match | Leg 22; mint-sts#412, #413 |
| Gateway to `qureddy-mcp` | Mint STS token, `aud` = `qureddy-mcp`, `act` chain, at most 5 minutes; mTLS | `iss`, `aud`, `exp`, `act.sub`, scope per tool | Legs 24-26; SR-03 |
| `qureddy-mcp` to CLI | None | Target allowlist, internal-range block | Leg 27; SR-07, SR-08 |
| Revocation | Scoped tokens expire in 5 minutes; IdP revocation stops new exchanges | Cache TTL bounded by `exp` | #1202 |

Client support observed (to verify in the lab, #1212):

| Client | CIMD | DPoP | Source |
| --- | --- | --- | --- |
| MCP TypeScript SDK 2.1.0 | - | Yes (`dpop()` on `OAuthClientProvider`, SEP-1932) | WorkOS write-up of the SDK release |
| Claude Code | Yes | Not for pre-registered clients (open issue, September 2026) | Claude Code issue tracker |
| Cursor | Requested, not shipped at time of the forum thread | Unknown | Cursor forum |
| VS Code | Yes | Unknown | Vendor and third-party guides |

Consequence: the gateway sets token binding per client (#1203) instead of requiring DPoP for everyone.

## 5. Conformance evidence

Each row was checked in source at Rauthy `d168beb`, agentgateway `4689b2f`, Mint STS `9738198`.
Nothing here was run against live services yet.

| Rule | Component | Evidence | Result |
| --- | --- | --- | --- |
| CIMD `client_id` equals the document URL | Rauthy | `clients.rs:2094` | Pass |
| CIMD redirect URIs from the document; SSRF guard | Rauthy | `clients.rs:2192`, `:2052` | Pass (SSRF fixed in v0.37.1) |
| RFC 8414 path-insertion metadata | Rauthy | `oidc.rs:1581` | Pass |
| RFC 9207 `iss` on the authorization response | Rauthy | `auth_codes.rs:96` | Pass |
| PKCE S256 only, `plain` refused (OAuth 2.1 §4.1.1) | Rauthy | `well_known.rs:176`, `authorization_code.rs:147` | Fail by default, fixed by client config |
| `code_verifier` without a challenge rejected (§3.2.4) | Rauthy | `authorization_code.rs:137` | Fail (code) |
| Code reuse revokes issued tokens (§4.1.3, SHOULD) | Rauthy | `AuthCode::find_remove` | Partial |
| Refresh rotation for public clients (§4.3.1) | Rauthy | `validation.rs:129-165` | Pass |
| Token-endpoint error codes (RFC 8693 §2.2.2, RFC 6749 §5.2) | Rauthy | 14 `BadRequest` returns in `token_exchange.rs` | Fail (wire format) |
| `Pragma: no-cache` (RFC 6749 §5.1) | Rauthy | not set | Fail |
| 401 with `resource_metadata` | agentgateway | `proxy/mod.rs:845` | Pass |
| `scope` / `insufficient_scope` in the challenge | agentgateway | `bearer_challenge`, `proxy/mod.rs:838` | Missing |
| Audience check | agentgateway | `http/jwt.rs:473` | Pass when `audiences` is configured |
| DPoP-bound access tokens | agentgateway | no DPoP code in `crates/agentgateway/src` | Missing |
| Token in header only | agentgateway | `AuthorizationLocation` default; query option exists | Pass when not configured |
| RFC 8693 request and error rules | Mint STS | `request.rs`, `errors.rs` | Pass |
| `resource` absolute URI | Mint STS | `policy.rs:170` rejects `urn:` URIs | Too strict |
| Issuer compared exactly | Mint STS | `sts-verify/lib.rs:40, 215` | Fail (mint-sts #413) |

### 5.1 Scorecard (MUST and REQUIRED rows)

| Component | Pass | Partial | Fail | Worst finding |
| --- | --- | --- | --- | --- |
| Rauthy (AS) | 10 | 5 | 5 | `plain` PKCE accepted (`authorization_code.rs:147`); `code_verifier` without challenge accepted (`:137`); token-exchange errors sent as `"BadRequest"`; no `Pragma` |
| agentgateway (edge RS) | 6 | 2 | 1 | No inbound DPoP; no `insufficient_scope` / `scope` in the challenge (`proxy/mod.rs:838`); `aud` and header-only checks depend on config |
| Mint STS | 7 | 1 | 1 | Issuer trailing slash rejects every Rauthy token (mint-sts#413); valid `urn:` resources rejected (mint-sts#414) |
| qureddy-mcp | - | - | - | Not built |

## 6. What the current `qureddy.mcp` does (main, Python)

Source: `src/qureddy/mcp/_server.py` (187 lines) and the `[mcp]` extra in `pyproject.toml`,
at `origin/main` `0f1b7e8`. The Rust server (#1169) replaces it.

| Area | What the code does | Evidence | Gap against this ADR |
| --- | --- | --- | --- |
| SDK and transport | `mcp.server.mcpserver.MCPServer` (mcp `>=2,<3`), Streamable HTTP through uvicorn | `_server.py:13`, `:153-158`; `pyproject.toml` `[mcp]` | Docstring says "stdio" (`:147`); it serves HTTP |
| Bind | `127.0.0.1:8000`, fixed | `:158` | No config; no TLS |
| Tools | 2: `scan_tls`, `scan_ssh` (hostname, port, timeout) | `:51-52`, `:101-102` | Instructions promise IKE (`:37`); #1109 asks for 10 typed tools |
| Authorization | None: no PRM, no 401, no token check | whole file | SR-02, SR-03 unmet |
| Host / Origin | SDK default only; nothing configured | whole file | SR-06 not shown in code |
| Target guard | Parses target; no internal-range block | `:71`, `:121` | SR-07, #1115 |
| OpenSSL | Hard-coded Homebrew path `/opt/homebrew/opt/openssl@3.5/bin/openssl` | `:75` | Breaks on Linux and in containers |
| Errors | Returns `{"error": "...: {e}"}` as a normal result, including exception type and text | `:86-95`, `:134-143` | Not `isError: true`; leaks internals to the model |
| Output | `asdict(result)` inlined; no `outputSchema`, no CBOM, no `resource_link` | `:81`, `:129` | #1111 |
| Long scans | Synchronous call; client waits for the scan | `:77`, `:125` | #1118, MCP Tasks |
| Logging | Method, path, status per request; hostname in f-strings | `:164-184`, `:68` | No `sub`/`act` audit (SR-09) |
| Tests | None for `qureddy.mcp` in `tests/` | `tests/` | #1114 |

## 7. Reference implementations

### 7.1 Apollo MCP Server

Audited at `apollographql/apollo-mcp-server` `ba435da` (v2.4.0, MIT, Rust, rmcp 3.13,
jsonwebtoken 12). It is a GraphQL-to-MCP server and an OAuth resource server; it does not
issue tokens or exchange them. Paths are under `crates/apollo-mcp-server/src/`.

| Area | What Apollo does | Evidence | Verdict |
| --- | --- | --- | --- |
| PRM (RFC 9728) | Serves `/.well-known/oauth-protected-resource[/path]` with path insertion | `auth.rs:480-499`, `auth/protected_resource.rs` | Copy |
| 401 challenge | `Bearer resource_metadata=...` | `auth.rs:922`, `auth/www_authenticate.rs` | Copy |
| 403 step-up | `error="insufficient_scope", scope="..."` | `auth/www_authenticate.rs:55`, test `:145-157` | Copy (agentgateway lacks it, agentgateway#47) |
| Audience | `audiences` list; `aud` required unless `allow_any_audience` | `auth.rs:348-365`, `auth/valid_token.rs:133-160` | Copy; never ship `allow_any_audience` |
| Issuer | `iss` allowlist and must equal the discovered issuer of the server whose key verified the token | `auth/valid_token.rs:140-205` | Copy |
| Trailing slash | Issuers kept as strings because `Url::parse` adds `/` and breaks exact `iss` match | `auth.rs:341-343`, `:352-355` | Copy; same bug class as CX-01 |
| Algorithm choice | `alg` from the JWK, else the single advertised alg; refuses when ambiguous | `auth/networked_key_resolver.rs:449-476` | Copy |
| Opaque tokens | RFC 7662 introspection; cache by SHA-256 of the token, 60 s TTL, 100 in flight | `auth/introspection.rs:1-45` | Copy for Rauthy opaque tokens; note 60 s revocation lag |
| Rate limit | Per-credential token bucket before JWT parsing; only rejected tokens spend budget | `auth/rate_limit.rs:1-8` | Copy |
| Scopes per tool | Per-operation AND/OR groups (`@requiresScopes` style) plus global `scope_mode` | `scope_requirements.rs:1-25`, `auth.rs` `scopes`, `scope_mode` | Copy, keyed by tool name |
| Header routing | Reads `Mcp-Method` / `Mcp-Name` before the body | `auth.rs:803-829` | Copy |
| Host / Origin | Host validation on by default (loopback); Origin list empty = off | `host_validation.rs:16-38` | Copy; set Origin list in production |
| Anonymous paths | `skip_token_validation` by method, tool, or header name; only for requests with no `Authorization` | `auth.rs:255-300` | Adapt: methods only (`initialize`, `tools/list`); never the header list |
| Token passthrough | Forwards the inbound bearer to the upstream API unless `disable_auth_token_passthrough: true` | `headers.rs:31`, `auth.rs` config | Do not copy; MCP forbids passthrough. Our downstream gets nothing (SR-08) |
| Session id | Forwards `mcp-session-id` upstream | `headers.rs:35-37` | Do not copy; 2026-07-28 is stateless |
| Log hygiene | Throttled auth-failure logs | `auth/log_throttle.rs` | Copy |
| Health | Liveness and readiness endpoints | `health.rs` | Copy |
| Tasks | `TasksConfig` | `tasks.rs` | Compare with #1118 |
| DPoP, RFC 8693, CIMD | None | grep across `src/` | Ours goes further (Mint STS, Rauthy) |

### 7.2 GitHub MCP Server

Audited at `github/github-mcp-server` `4a307cb` (Go, MIT, MCP go-sdk v1.9.0). It fronts the
GitHub API and forwards the caller's GitHub token to it; GitHub's API validates the token.
Paths are from the repository root.

| Area | What GitHub does | Evidence | Verdict |
| --- | --- | --- | --- |
| PRM (RFC 9728) | Metadata with `resource`, `authorization_servers`, `scopes_supported`, `bearer_methods_supported: ["header"]`; routes with and without a stripped `/mcp` prefix | `pkg/http/oauth/oauth.go:105-141` | Copy the prefix handling (gateway path rewrite) |
| 401 challenge | Missing header: 401 + `Bearer resource_metadata=...`; malformed header: 400 | `pkg/http/middleware/token.go:28-54` | Copy |
| Step-up per tool | Computes the exact scopes the call needs from the tool and its arguments; 403 `insufficient_scope` with `scope`, `resource_metadata`, `error_description` | `pkg/http/middleware/scope_challenge.go:77-152` | Copy (argument-aware scopes) |
| Default vs opt-in scopes | Advertises a small default set; wider scopes only through a per-tool challenge | `pkg/http/oauth/oauth.go:23-29` | Copy |
| Body cap | 5 MiB request cap | `pkg/http/middleware/body_limit.go:12` | Copy |
| Read-only mode | Flag or `X-MCP-Readonly`; the header can tighten, never loosen what the operator set | `pkg/http/middleware/request_config.go:24`, README lockdown section | Copy for #1113 |
| `readOnlyHint` enforced | AST validator fails the build when a tool literal lacks `ReadOnlyHint` | `pkg/toolvalidation/readonlyhint.go:1-40` | Copy as a test for #1109 |
| Tool schema snapshots | Golden JSON per tool; a change fails the test | `internal/toolsnaps/toolsnaps.go:1-15` | Copy for #1114 |
| Output sanitizing | Strips Unicode tag characters, BiDi controls and invisible characters; neutralizes HTML | `pkg/sanitize/sanitize.go:22-153` | Copy: certificate subjects and SSH banners are attacker-written |
| Information-flow labels | Each tool output labeled trusted/untrusted and public/private | `pkg/ifc/ifc.go:25-60` | Copy: scan results are untrusted, public |
| Per-identity cache | Cache entries keyed to the caller's identity so one caller's decision is never served to another | `pkg/lockdown/lockdown.go:84-90` | Copy for any JWKS/introspection or scan cache keyed by `sub` |
| Local token validation | None: the token is forwarded to the GitHub API | `pkg/http/middleware/token.go:36-41` | Do not copy: `qureddy-mcp` validates locally (SR-03) |
| CORS | `Access-Control-Allow-Origin: *`, exposes `Mcp-Session-Id` | `pkg/http/middleware/cors.go:33-45` | Do not copy: explicit Origin list (SR-06); stateless |

### 7.3 Apollo as the baseline: our requirements against Apollo

Decision: `qureddy-mcp` follows Apollo MCP Server (Rust, rmcp, same MCP revisions) as its implementation
standard. Apollo covers the resource-server and transport layer; QuReddy adds the scan runner, the
SSRF guard, output sanitizing, and on-behalf-of. Audited at `ba435da` (v2.4.0).

Totals: 13 Adopt | 7 Build | 5 Adapt | 2 Reject | 1 Mint (of 28).

| Req | What we defined | Apollo | Evidence (`crates/apollo-mcp-server/src/`) | Verdict |
| --- | --- | --- | --- | --- |
| FR-01 | stdio and Streamable HTTP from one binary | Yes: `Transport::Stdio` and Streamable HTTP | `server.rs:99`, `runtime.rs:295` | Adopt |
| FR-02 | MCP 2026-07-28 stateless + 2025-11-25 | Yes: `stateful_mode: false`; negotiates both versions | `auth.rs:525-529`, `caching.rs:59-89` | Adopt |
| FR-03 | Run the `qureddy` subcommand, JSON output | No: tools are GraphQL operations | `graphql.rs` | Build (subprocess runner) |
| FR-04 | Exit codes 0/2/3/4/70 to distinct tool errors | Partial: returns `CallToolResult::error` (`isError`) for failures | `graphql.rs:70-110` | Adapt: same error shape, our code map |
| FR-05 | Long scans as Tasks with cancel | Yes: SEP-2663 Tasks, detach after 1 s, TTL, `max_tasks`; cancellation tokens | `tasks.rs:11-26`, `server/states.rs:367` | Adopt; add kill-child on cancel |
| FR-06 | Cap timeout and concurrency | Partial: `max_tasks` cap only; no per-call timeout | `tasks.rs:18-19` | Adapt: add timeout clamp |
| FR-07 | Toolset and tool allowlists | Partial: built-in tools toggled (`execute`, `introspect`, `search`, `validate`); operation sources choose tools | `runtime/introspection.rs:9-18` | Adapt |
| FR-08 | Runs as resources | Partial: resources for MCP Apps only | `apps/resource.rs` | Build (run resolver, #1112) |
| FR-09 | Text summary beside structured output | Yes: text content + `structured_content`; output schema optional | `graphql.rs:125-127`, `runtime.rs:562` | Adopt; turn output schema on |
| FR-10 | Stable schemas, snapshot tests | Yes: insta snapshots | `server/snapshots/` | Adopt |
| FR-11 | Health and readiness | Yes: `/health`, readiness sampling | `health.rs:52-129` | Adopt |
| FR-12 | Posture viewer as MCP App | Yes: MCP Apps support | `apps/`, `runtime.rs:230` | Adopt |
| SR-01 | stdio: credentials from env only | Yes: no OAuth on stdio | `server.rs:98-99` | Adopt |
| SR-02 | PRM + 401 + 403 step-up | Yes | `auth.rs:480-499`, `auth/www_authenticate.rs:55` | Adopt |
| SR-03 | `aud`, `iss`, `exp`, `nbf` | Yes: `aud` required, `iss` bound to key issuer, alg resolution | `auth/valid_token.rs:133-205` | Adopt; never set `allow_any_audience` |
| SR-04 | Downstream only with RFC 8693 delegated tokens | No: passes the inbound token upstream by default | `headers.rs:31` | Reject Apollo default; we spawn a CLI with no token, and Mint STS mints upstream |
| SR-05 | ID-JAG at Mint STS | No (out of scope for an RS) | - | Mint STS (#411) |
| SR-06 | Host and Origin | Yes: Host on by default; Origin list empty = off | `host_validation.rs:16-38` | Adopt; set Origin list |
| SR-07 | Block internal scan targets | No (not a scanner) | - | Build (#1115) |
| SR-08 | Targets get no user token | No: forwards token upstream unless disabled | `headers.rs:31` | Build; passthrough code removed |
| SR-09 | Audit `sub`, `act`, tool, target, verdict; no tokens in logs | Partial: OpenTelemetry spans and redacted secrets; no `act` audit | `telemetry_attributes.rs`, `main.rs:84` | Adapt: add `sub`/`act` attributes |
| SR-10 | DPoP-bound tokens | No | grep: none | Build or terminate at gateway (#1172) |
| SR-11 | No API keys in release builds | Partial: `skip_token_validation.headers` hands auth to a later layer | `auth.rs:255-300` | Reject header skip |
| SR-12 | Rate limit before JWT work | Yes | `auth/rate_limit.rs` | Adopt |
| SR-13 | RFC 7662 introspection | Yes: hashed-token cache, 60 s TTL | `auth/introspection.rs:1-45` | Adopt |
| SR-14 | Body cap | Not found in Apollo `src/` (rmcp/axum defaults only) | grep: none | Build (GitHub AP-13) |
| SR-15 | Read-only ceiling | Analog: `MutationMode` None / Explicit / All | `operations/mutation_mode.rs:10-18` | Adapt for #1113 |
| SR-16 | Sanitize target-written strings; untrusted label | No (sanitizes OTel baggage only) | `server/states/telemetry.rs:115` | Build (GitHub AP-17, AP-18) |

### 7.4 Apollo authentication modes

What Apollo accepts as authentication, checked in `crates/apollo-mcp-server/src/` at `ba435da`.

| Mode | Supported | How | Evidence |
| --- | --- | --- | --- |
| No auth (stdio) | Yes | stdio transport has no OAuth | `server.rs:98-99` |
| No auth (HTTP) | Yes | `transport.auth` omitted | `auth.rs` `Config` is optional |
| JWT access tokens | Yes | Keys from AS discovery: RFC 8414 path insertion, then OIDC (two forms) | `auth/networked_key_resolver.rs:217-219` |
| Opaque access tokens | Yes | RFC 7662 introspection; client auth `client_secret_basic` (default) or `client_secret_post` | `auth/introspection.rs:63-72` |
| Several issuers | Yes | `servers` list + `issuers` allowlist, `iss` bound to the key's server | `auth.rs:341-361` |
| Scope enforcement | Yes | Global `scope_mode` (Disabled, RequireAll, RequireAny) + per-tool scopes | `auth.rs:61-78`, `scope_requirements.rs` |
| Custom CA for the AS | Yes | `tls.ca_cert` | `auth.rs:98-141` |
| Unauthenticated methods | Yes | `skip_token_validation.methods` / `.tools` | `auth.rs:255-300` |
| API key or other header | Delegated | `skip_token_validation.headers` hands auth to a later layer | `auth.rs:255-300` |
| Upstream credentials | Yes | Token passthrough (default on), static `headers`, `forward_headers` | `headers.rs:31`, `runtime/config.rs:57`, `server.rs:56` |
| DPoP (RFC 9449) | No | - | grep: none |
| mTLS client certificates | No | - | grep: none |
| `private_key_jwt` for introspection | No | secret-based only | `auth/introspection.rs:63-72` |
| Token exchange (RFC 8693) | No | - | grep: none |

For QuReddy: JWT mode with the Mint STS issuer only, introspection off, upstream passthrough off,
static headers unused. DPoP and mTLS come from agentgateway, Mint STS, or our own code (#1172).

### 7.5 Apollo engineering standard: style, patterns, security

| Area | Apollo practice | Evidence | QuReddy rule |
| --- | --- | --- | --- |
| Toolchain | Pinned `1.92.0` | `rust-toolchain.toml` | Pin; Mint STS already pins 1.97 |
| Panics | Clippy denies `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `exit` (allowed in tests) | `Cargo.toml:73-78`, `clippy.toml` | Adopt as-is |
| Lint gate | `cargo clippy --all-targets -- --deny warnings`, `cargo fmt --check`, `cargo doc` | `.github/workflows/ci.yml:21-49` | Adopt |
| `unsafe` | Used in `apollo-schema-index/src/path.rs:40` and a test | grep | Stricter: `#![forbid(unsafe_code)]` |
| Errors | `thiserror` enums in 12 files; tool failures returned as `CallToolResult::error` | `Cargo.toml`, `graphql.rs:70-110` | Adopt; no internal text in tool errors |
| Config | `serde(deny_unknown_fields)` on 39 config types; JSON Schema via `schemars`; env overrides `APOLLO_MCP_*` | `auth.rs:337-339`, `config_schema.rs` | Adopt with `QUREDDY_MCP_*` |
| Secrets | `secrecy::SecretString` so `Debug` redacts | `runtime/graphos.rs:50`, `auth/introspection.rs:726` | Adopt for every key and token |
| Server lifecycle | Explicit state machine: starting, configuring, schema/operations configured, running | `server/states/` | Adopt |
| Async | `tokio` + `CancellationToken` for shutdown and task cancel | `server/states.rs:367,588` | Adopt; cancel kills the child process |
| Observability | `tracing` + OpenTelemetry; baggage sanitized before HTTP injection | `server/states/telemetry.rs:115` | Adopt; add `sub`, `act` attributes |
| Tests | `rstest` (107 cases in the server crate), `insta` snapshots, coverage with `cargo-llvm-cov` | `ci.yml:89-93` | Adopt |
| Conformance | MCP conformance suite per spec revision in CI | `.github/workflows/conformance.yml` | Adopt (FR-02) |
| Container | Multi-stage build, `distroless/cc-debian12`, `USER 1000:1000` | `Dockerfile:2,22,42` | Adopt |
| Release | Build attestations, macOS code signing | `release-bins.yml:79,131` | Adopt attestations; add SBOM (CycloneDX) |
| Dependencies | Renovate with vulnerability alerts | `.github/renovate.json5:29` | Stricter: add `cargo-deny` + `cargo-audit` (Apollo runs neither) |
| Action pinning | 5 of 72 `uses:` pinned to a SHA | `.github/workflows/*.yml` | Stricter: pin every action by SHA (OpenSSF Scorecard) |
| Review | `REVIEW.md`: top 5 findings, file and line, explain the consequence | `REVIEW.md` | Adopt |

Net: Apollo is the floor for style and patterns. QuReddy is stricter on `unsafe`, dependency
auditing, action pinning, and SBOMs, matching the existing QuReddy and Mint STS gates.

### 7.6 Apollo architecture (how it works)

Drawn from `crates/apollo-mcp-server/src/` at `ba435da`. Router layer order: `server/states/starting.rs:264-267`
(auth, then CORS, telemetry, health); lifecycle: `server/states.rs:118`, `:290-360`.

Components:

```mermaid
flowchart TB
    subgraph BIN["apollo-mcp-server binary"]
        CFG["runtime/ config: YAML + APOLLO_MCP_* env"]
        SM["server/states/: lifecycle state machine"]
        HTTP["axum router: client address, OTel, CORS, health"]
        AUTH["auth/: rate limit, JWT, introspection, scopes, PRM"]
        RMCP["rmcp StreamableHttpService: Host/Origin, Mcp-* headers"]
        SVC["running.rs McpService: list_tools, call_tool"]
        TOOLS["tools: operations, execute, introspect, search, validate, explorer"]
        TASKS["tasks.rs: SEP-2663, detach after 1 s"]
        GQL["graphql.rs client + headers.rs upstream headers"]
    end
    REG["apollo-mcp-registry: schema + operation sources"]
    RHAI["apollo-mcp-rhai: lifecycle hooks"]
    IDX["apollo-schema-index: Tantivy search"]
    CFG --> SM --> HTTP --> AUTH --> RMCP --> SVC --> TOOLS --> GQL
    SVC --> TASKS
    REG --> SM
    RHAI --> SVC
    IDX --> TOOLS
```

Rendered: [diagrams/apollo-components.svg](diagrams/apollo-components.svg)

```text
config -> state machine -> axum (client addr, OTel, CORS, health) -> auth -> rmcp -> McpService -> tools -> GraphQL client
registry -> state machine ; Rhai hooks -> McpService ; schema index -> tools ; McpService -> Tasks
```

Data flow and trust boundaries:

```mermaid
flowchart LR
    subgraph TB1["Untrusted: internet"]
        CL(["MCP client"])
    end
    subgraph TB2["Apollo MCP Server process"]
        P1(("1 HTTP layers"))
        P2(("2 auth"))
        P3(("3 rmcp"))
        P4(("4 tool dispatch"))
        P5(("5 GraphQL client"))
        DS1[("JWKS cache")]
        DS2[("introspection cache, SHA-256 key, 60 s")]
        DS3[("task store, TTL, max_tasks")]
    end
    subgraph TB3["Identity provider"]
        AS(["discovery, JWKS, introspection"])
    end
    subgraph TB4["Upstream"]
        API(["GraphQL API"])
        GOS(["GraphOS Uplink"])
    end
    CL -->|"JSON-RPC + Bearer"| P1 --> P2
    P2 <-->|"keys / token status"| AS
    P2 --- DS1
    P2 --- DS2
    P2 -->|"ValidToken"| P3 --> P4
    P4 --- DS3
    P4 -->|"operation + variables"| P5
    P5 -->|"query + Authorization passthrough, default on"| API
    API -->|"data"| P5
    GOS -->|"schema, operations"| P4
```

Rendered: [diagrams/apollo-dfd.svg](diagrams/apollo-dfd.svg)

```text
[internet] client --JSON-RPC+Bearer--> (1 HTTP) -> (2 auth <-> IdP; JWKS cache, introspection cache) -> (3 rmcp) -> (4 dispatch; task store)
(4) -> (5 GraphQL client) --query + Authorization passthrough--> [upstream API] ; [GraphOS] --schema, operations--> (4)
```

`tools/call` sequence:

```mermaid
sequenceDiagram
    participant C as MCP client
    participant H as axum layers
    participant A as auth middleware
    participant AS as Auth server
    participant R as rmcp service
    participant S as McpService
    participant U as GraphQL API
    C->>H: POST /mcp tools/call, Bearer, Mcp-Method, Mcp-Name
    H->>A: after trusted proxies, OTel span, CORS
    A->>A: rate limit per credential, before parsing
    A->>A: peek Mcp-Method / Mcp-Name, skip list applies only without a token
    A->>AS: JWKS or introspection on cache miss
    AS-->>A: keys or active token
    A->>A: alg, aud, iss equals key's issuer, exp, per-tool scopes
    alt invalid or missing token
        A-->>C: 401 Bearer resource_metadata
    else missing scope
        A-->>C: 403 insufficient_scope, scope
    end
    A->>R: request + ValidToken
    R->>R: Host / Origin check, header and body must match
    R->>S: call_tool
    S->>S: mutation mode, Rhai hook
    S->>U: GraphQL operation + Authorization passthrough
    U-->>S: data
    alt slow call and client supports Tasks
        S-->>C: task handle after 1 s
    else
        S-->>C: content + structuredContent, or isError
    end
```

Rendered: [diagrams/apollo-tools-call-sequence.svg](diagrams/apollo-tools-call-sequence.svg)

```text
client -> axum layers -> auth: rate limit -> peek Mcp-* -> JWKS/introspection -> alg, aud, iss, exp, scopes
  401 / 403 on failure ; else -> rmcp (Host/Origin, header = body) -> McpService -> GraphQL API -> result or task handle
```

Lifecycle:

```mermaid
stateDiagram-v2
    [*] --> Configuring: config loaded
    Configuring --> SchemaConfigured: SchemaUpdated
    Configuring --> OperationsConfigured: OperationsUpdated
    SchemaConfigured --> Starting: OperationsUpdated
    OperationsConfigured --> Starting: SchemaUpdated
    Starting --> Running: listener bound, router built
    Running --> Running: schema or operations update in place
    Configuring --> Error: NoMoreSchema, OperationError
    OperationsConfigured --> Error: NoMoreSchema
    Running --> [*]: shutdown, tasks cancelled
    Error --> [*]
```

Rendered: [diagrams/apollo-lifecycle.svg](diagrams/apollo-lifecycle.svg)

ASCII fallback:

```text
client -> [client addr, OTel, CORS] -> [auth: rate limit -> JWT/introspection -> aud/iss/exp -> scopes]
       -> [rmcp: Host/Origin, Mcp-* match] -> McpService.call_tool -> tool -> GraphQL client
       -> upstream API (Authorization forwarded by default)  ...  result or task handle -> client
lifecycle: Configuring -> SchemaConfigured | OperationsConfigured -> Starting -> Running (hot reload) ; Error
```

QuReddy mapping: keep layers 1-3 and the state machine; replace the GraphQL client (process 5) with the
`qureddy` subprocess runner, which gets no token (SR-08); drop the passthrough arrow.

### 7.7 Rate limiting: gateway or server

Checked in agentgateway `4689b2f` and Apollo `ba435da`.

| Question | agentgateway | Apollo | Evidence |
| --- | --- | --- | --- |
| Local token bucket | Yes: `max_tokens`, `tokens_per_fill`, `fill_interval`; counts requests or LLM tokens | Yes: per credential | `http/localratelimit.rs:35-68`; Apollo `auth/rate_limit.rs` |
| Bucket key | Any CEL expression, bounded by `MAX_BUCKETS`; CEL sees `jwt.*`, `mcp.tool.name`, `mcp.params.arguments.*` | Bearer credential only | `localratelimit.rs:17,56`; `cel/tests.rs:779` |
| Shared across replicas | Yes: remote rate limit service (Envoy RLS descriptors), fail-closed by default | No | `http/remoteratelimit.rs:41-79` |
| Runs before token checks | No: JWT, ext_authz, authorization, then rate limit | Yes: before JWT parsing | `proxy/httpproxy.rs:267-337` |
| MCP-shaped rejection | Yes: JSON-RPC error for tool calls | 429 | `mcp/mod.rs:218-337` |

Decision:

| Layer | Owns | Why |
| --- | --- | --- |
| agentgateway | Request rate per `jwt.sub`, per `mcp.tool.name`, and per scan target (`mcp.params.arguments.target`); remote limits when more than one replica | It sees every client first, holds the user identity, and can share counters |
| `qureddy-mcp` | Concurrent scans and task count (FR-06, Apollo `max_tasks`); per-user scan budget | Scans cost outbound probes against third parties; only the server knows when a scan ends |
| `qureddy-mcp` per-credential pre-auth limit (Apollo AP-04) | Only in deployments where it is reachable without the gateway (stdio excluded) | Behind the gateway on mTLS, unauthenticated floods cannot reach it |

Gap: agentgateway applies rate limits after JWT validation, so a flood of bad tokens is not throttled
before signature checks. Mitigation: connection limits at the load balancer, or ask upstream for a
pre-auth limit keyed by source address.

### 7.8 What we copy into `qureddy-mcp`

| # | Pattern | Our requirement | Issue |
| --- | --- | --- | --- |
| AP-01 | PRM + 401 `resource_metadata` + 403 `insufficient_scope` with `scope` | SR-02 | #1176 |
| AP-02 | `aud` required; `iss` allowlist bound to the key's issuer; issuers stored as strings | SR-03, CX-01 | #1176 |
| AP-03 | Algorithm from JWK or single advertised alg; refuse when ambiguous | SR-03 | #1176 |
| AP-04 | Per-credential rate limit before JWT work (only when reachable without the gateway, §7.7) | SR-12 | #1176 |
| AP-05 | Per-tool scopes with AND/OR groups | SR-04, CEL at the edge | #1176 |
| AP-06 | `Mcp-Method` / `Mcp-Name` read before the body | leg 16 | #1176 |
| AP-07 | Host validation on by default, explicit Origin list | SR-06 | #1176 |
| AP-08 | Anonymous `initialize` and `tools/list` only, by method name | SR-02 | #1176 |
| AP-09 | RFC 7662 introspection with hashed-token cache | new SR-13 | #1176 |
| AP-10 | Throttled auth logs, health endpoints | SR-09 | #1176 |
| AP-11 | Argument-aware step-up: 403 `insufficient_scope` names the exact scopes, with `error_description` | SR-02 | #1176 |
| AP-12 | Small default scope set; wider scopes only by challenge | SR-04 | #1176 |
| AP-13 | 5 MiB request body cap | SR-14 | #1176 |
| AP-14 | Read-only mode that a header can tighten, never loosen | SR-15, #1113 | #1113 |
| AP-15 | Build fails when a tool has no `readOnlyHint` | #1109 | #1109 |
| AP-16 | Golden tool-schema snapshots | #1114 | #1114 |
| AP-17 | Strip tag, BiDi and invisible characters from scan output | SR-16 | #1176 |
| AP-18 | Label every result untrusted / public | SR-16 | #1176 |
| AP-19 | Caches keyed to caller identity | SR-03 | #1176 |
| - | Token passthrough, session-id forwarding, header-based skip, `Allow-Origin: *`, no local validation | rejected | - |

## 8. Compatibility findings

| ID | Finding | Fix |
| --- | --- | --- |
| CX-01 | Rauthy issuer ends in `/`; Mint STS strips it from config only | mint-sts #413 |
| CX-02 | agentgateway (jsonwebtoken 11) cannot parse `Ed25519` or `ML-DSA-*` token headers | Rauthy signs `EdDSA`; post-quantum signing starts at Mint STS |
| CX-03 | agentgateway skips Rauthy `AKP` keys | None needed |
| CX-04 | Mint STS subject tokens: RS256 and ML-DSA only | mint-sts #410 |
| CX-05 | Rauthy lab CA is self-signed | mint-sts #412 |
| CX-06 | Rauthy `aud` = client id + `default_aud` + `resource` | None: both validators match on "contains" |
| CX-07 | agentgateway has no inbound DPoP; leg 16 uses a bearer token until decided | agentgateway#46, decision §10 and qureddy#1172 |
| CX-08 | Rauthy builds rustls without `prefer-post-quantum`, so X25519MLKEM768 is its last key-exchange preference | Verify with a live handshake |
| CX-09 | agentgateway never sends `insufficient_scope` or `scope` (`bearer_challenge`, `proxy/mod.rs:838-856`) | agentgateway#47 |
| CX-10 | OSS agentgateway cannot sign its own actor token (`backendAuth.oauthTokenExchange.actorToken` reads a header) | mint-sts#415 client-as-actor |
| CX-11 | Rauthy MCP features are new: token exchange v0.36.1, CIMD hardening v0.37.1 (SSRF fixed), ID-JAG v0.38.0; two v0.38.0 high advisories unpublished (CHANGELOG, GitHub advisories) | Pin v0.38.3+, re-check advisories |
| CX-12 | Rauthy has one lead and three active contributors (last 400 commits: 154 / 66 / 29 / 25) (`git log`) | Lab use only until production review |

## 9. Rauthy hardening for the lab

```toml
[ephemeral_clients]
enable = true
allowed_resources = ['https://gateway.example/qureddy/mcp']
ignore_unknown_auth_flows = true
force_mfa = true

[access]
rfc_8252_enable = true
```

Per client: `challenge = "S256"` only, no `*` redirect URIs, `password` flow never enabled.
Pin v0.38.3 or later; read the two v0.38.0 advisories when they are published.

## 10. Decisions

Decided:

| Decision | Choice | Where |
| --- | --- | --- |
| DPoP between client and gateway | Rust gateway checks DPoP (stage 6); per-client binding policy; bearer only by allowlist | Gateway ADR §6, #1185, #1203; closes the question in #1172 |
| Gateway as actor | Rust gateway signs its own actor token (`private_key_jwt`, mTLS to Mint STS) | #1188, mint-sts#415 |
| Rate limits | Gateway owns request limits; `qureddy-mcp` owns scan concurrency and budgets | §7.7 |

Open:

| Decision | Options | Tracking |
| --- | --- | --- |
| `may_act` | Custom Rauthy claim, or `enforceMayAct: false` in the lab | #1171 |
| Workload identity profile | GitHub OIDC first, Kubernetes service accounts second | #1200 |
| Multi-tenancy | Per-tenant issuer and audience | #1210 |

## 11. Rollout

| Stage | Flow | Blocked by |
| --- | --- | --- |
| 1 | Passthrough at the gateway, `aud` checked by `qureddy-mcp` | Config only |
| 2 | 2LO (`client_credentials`) | Shared secret (Rauthy has no `private_key_jwt`) |
| 3 | 3LO via CIMD | Rauthy config (§9) |
| 4 | OBO through Mint STS | mint-sts #413, #410, #412 |

## 12. Tracking

| Repo | Milestone | Items |
| --- | --- | --- |
| BreachSAFE/qureddy | #74 MCP Server — QuReddy CLI Agent Interface | #1169 Rust server (carries #1108-#1128), #1170 authorization epic, #1171 Rauthy lab, #1172 DPoP decision, #1173 live probe, #1174 Rauthy upstream findings, #1176 Apollo and GitHub patterns, #1177 engineering standard (§7.5), #1178 output sanitizing (SR-16), PR #1175 (this ADR) |
| paul007ex/mint-sts | QuReddy MCP: Rauthy + agentgateway interop | #410 EdDSA/ES256, #411 ID-JAG, #412 CA bundle, #413 issuer slash, #414 URN resource, #415 client-as-actor |
| paul007ex/agentgateway | QuReddy MCP: edge gaps | #46 inbound DPoP, #47 `insufficient_scope` |
| BreachSAFE/qureddy | #77 Rust MCP Gateway | #1191 epic, #1180-#1190 pipeline stages; auth #1200-#1203; #1205-#1210, #1212 |
| BreachSAFE/qureddy | #74 (server additions) | #1193-#1199 tool catalog; #1204 scan authorization; #1211 retention |

## 13. Evidence sources

- MCP specification 2026-07-28 changelog and 2025-11-25 authorization page.
- OAuth 2.1 draft-ietf-oauth-v2-1-17; RFC 8693; RFC 6749 §5; RFC 9728; RFC 9207; RFC 8707.
- Rauthy CHANGELOG (v0.36.1 to v0.38.3) and GitHub security advisories GHSA-wx92-7mmw-5x82,
  GHSA-7qh2-3hc5-2vqp, GHSA-x8jp-v2j6-6vjf.
- GitHub MCP Server `4a307cb`: `pkg/http/middleware/*`, `pkg/http/oauth/oauth.go`, `pkg/sanitize`, `pkg/ifc`, `pkg/toolvalidation`, `internal/toolsnaps`.
- Apollo MCP Server `ba435da` (v2.4.0): `crates/apollo-mcp-server/src/auth*`, `headers.rs`, `host_validation.rs`, `scope_requirements.rs`.
- QuReddy `origin/main` `0f1b7e8`: `src/qureddy/mcp/_server.py`.

Diagram check: every `mermaid` block here parses with `@mermaid-js/mermaid-cli` 11; rendered copies live in [`diagrams/`](diagrams/) for viewers without mermaid. Regenerate with `npx -y @mermaid-js/mermaid-cli@11 -i <block>.mmd -o diagrams/<name>.svg`.
