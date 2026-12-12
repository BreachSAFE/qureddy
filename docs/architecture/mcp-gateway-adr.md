<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# ADR: Lightweight Rust MCP gateway

**Status:** Proposed
**Scope:** The public edge in front of `qureddy-mcp` and other MCP servers
**Related:** [mcp-server-adr.md](mcp-server-adr.md), [mcp-authorization-adr.md](mcp-authorization-adr.md),
milestone "Rust MCP Gateway", milestone "MCP Server — QuReddy CLI Agent Interface"

## Contents

1. [Decision summary](#1-decision-summary)
2. [Context](#2-context)
3. [Best of breed: where each capability comes from](#3-best-of-breed-where-each-capability-comes-from)
4. [Size](#4-size)
5. [Diagrams](#5-diagrams)
6. [Request pipeline](#6-request-pipeline)
7. [Requirements](#7-requirements)
8. [Non-goals](#8-non-goals)
9. [Engineering standard](#9-engineering-standard)
10. [Rollout](#10-rollout)
11. [Open decisions](#11-open-decisions)
12. [Tracking](#12-tracking)
13. [Evidence sources](#13-evidence-sources)

## 1. Decision summary

| Decision | Choice |
| --- | --- |
| Edge | Build a Rust MCP gateway that does MCP only |
| Building blocks | `rmcp`, `axum`, `tokio`, `rustls`; Mint STS crates `sts-verify`, `sts-jose`, `sts-dpop`, `sts-replay` |
| Patterns | Apollo MCP Server (auth layer, Tasks, state machine, lint rules), GitHub MCP Server (step-up scopes, sanitizing, body cap), agentgateway (keyed rate limits, MCP-shaped errors) |
| Token exchange | Mint STS, gateway as the RFC 8693 actor with `private_key_jwt` over mTLS |
| Interim edge | agentgateway OSS until this gateway passes the live conformance probe (qureddy#1173) |
| Upstream credentials | Scoped token from Mint STS only; the user token never leaves the gateway |

## 2. Context

The authorization ADR found these gaps in agentgateway `4689b2f`, each checked in code:

| Gap | Evidence | Tracking |
| --- | --- | --- |
| No inbound DPoP | no DPoP code in `crates/agentgateway/src` | agentgateway#46 |
| No `insufficient_scope` / `scope` in the challenge | `proxy/mod.rs:838-856` | agentgateway#47 |
| Rate limits run after JWT validation | `proxy/httpproxy.rs:267-337` | ADR §7.7 |
| Gateway cannot sign its own actor token | `backendAuth.oauthTokenExchange.actorToken` reads a header | mint-sts#415 |
| `Ed25519` / `ML-DSA-*` token headers fail to parse | jsonwebtoken 11 | CX-02 |
| Size: 325k lines, 831 locked crates, LLM, A2A, xDS, UI | `find crates -name '*.rs'`, `Cargo.lock` | §4 |

Apollo MCP Server is a Rust MCP server, not a gateway, and forwards the user token upstream by
default (`headers.rs:31`). GitHub MCP Server is Go and validates no tokens locally. No existing
component has DPoP, RFC 8693 actor signing, and MCP-aware policy together.

## 3. Best of breed: where each capability comes from

| Capability | Best implementation | Evidence | Others |
| --- | --- | --- | --- |
| Panic-free lints, `deny_unknown_fields`, `SecretString` | Apollo | `Cargo.toml:73-78`, `auth.rs:337` | - |
| RFC 9728 metadata, 401 challenge | Apollo, GitHub | `auth.rs:480`, `pkg/http/middleware/token.go:28-54` | agentgateway |
| `alg` from JWK, `iss` bound to key, `aud` required | Apollo | `auth/valid_token.rs:133-205` | Mint `sts-verify` |
| Rate limit before token parsing | Apollo | `auth/rate_limit.rs` | agentgateway: after |
| Argument-aware 403 step-up | GitHub | `pkg/http/middleware/scope_challenge.go:77-152` | Apollo: scopes only |
| Body cap, read-only ceiling | GitHub | `body_limit.go:12`, `request_config.go:24` | - |
| Output sanitizing, untrusted labels | GitHub | `pkg/sanitize/sanitize.go:150`, `pkg/ifc/ifc.go` | - |
| Rate limits keyed by user, tool, arguments; shared counters | agentgateway | `http/localratelimit.rs:56`, `http/remoteratelimit.rs` | - |
| MCP-shaped rate-limit errors | agentgateway | `mcp/mod.rs:218-337` | - |
| DPoP proofs, `jkt`, replay | Mint STS | `sts-dpop` | none |
| RFC 8693 `act` chain, ID-JAG, ML-DSA signing | Mint STS | `sts-http`, `sts-jose` | Rauthy, partial |
| CIMD, RFC 9207 `iss`, RFC 8414 path insertion | Rauthy (lab), Okta / Entra (production) | `clients.rs:2040`, `auth_codes.rs:96` | - |
| Tasks, lifecycle state machine, conformance suite | Apollo | `tasks.rs`, `server/states/`, `conformance.yml` | - |
| `forbid(unsafe_code)`, `cargo-deny`, SHA-pinned actions, SBOM | QuReddy / Mint gates | qureddy#1177 | none |

## 4. Size

| Component | Rust lines | Locked crates | Scope |
| --- | --- | --- | --- |
| agentgateway `4689b2f` | 325,098 | 831 | Gateway for LLM, MCP, A2A, xDS, UI |
| Apollo MCP Server `ba435da` | 67,445 | 622 | GraphQL MCP server |
| Mint STS `9738198` | 23,416 | 277 | Token service |
| Rust MCP gateway | Target 15-25k (estimate) | Target under 300 | MCP only, reusing Mint crates |

## 5. Diagrams

### 5.1 Topology

```mermaid
flowchart LR
    subgraph PUB["Public: TLS 1.3, X25519MLKEM768"]
        C["MCP clients"]
    end
    subgraph EDGE["Edge"]
        GW["Rust MCP gateway (new)"]
    end
    subgraph ID["Identity"]
        IDP["IdP: Rauthy lab / Okta, Entra"]
        STS["Mint STS"]
    end
    subgraph INT["Internal: mTLS"]
        Q["qureddy-mcp"]
        O["other MCP servers"]
        X["qureddy CLI"]
    end
    T[("Scan targets")]
    C -->|"sign-in, PKCE"| IDP
    C -->|"tools/call + DPoP"| GW
    GW -->|"JWKS"| IDP
    GW -->|"RFC 8693"| STS
    STS -->|"JWKS"| IDP
    GW -->|"scoped token"| Q
    GW -->|"scoped token"| O
    Q -->|"spawn, no token"| X -->|"probes"| T
    classDef pub fill:#185FA5,stroke:#85B7EB,color:#E6F1FB
    classDef new fill:#993C1D,stroke:#F0997B,color:#FAECE7
    classDef idn fill:#534AB7,stroke:#AFA9EC,color:#EEEDFE
    classDef int fill:#0F6E56,stroke:#5DCAA5,color:#E1F5EE
    classDef tgt fill:#A32D2D,stroke:#F09595,color:#FCEBEB
    class C pub
    class GW new
    class IDP,STS idn
    class Q,O,X int
    class T tgt
```

Rendered: [diagrams/gateway-topology.svg](diagrams/gateway-topology.svg)

### 5.2 Crate map

```mermaid
flowchart TB
    subgraph BIN["Binaries"]
        GW["mcp-gateway"]
        STS["mint-sts"]
        Q["qureddy-mcp"]
    end
    subgraph SHARED["Shared crates (Mint STS)"]
        V["sts-verify: JWT, JWKS, issuer pinning"]
        J["sts-jose: EdDSA, ES256, RS256, ML-DSA"]
        D["sts-dpop: proofs, jkt, replay"]
        R["sts-replay: jti store"]
    end
    subgraph SDK["Upstream libraries"]
        RM["rmcp 3.x"]
        AX["axum, tokio, rustls"]
    end
    subgraph PAT["Patterns copied, not code"]
        AP["Apollo: auth layer, Tasks, state machine, lints"]
        GH["GitHub: step-up scopes, sanitize, body cap"]
        AG["agentgateway: keyed rate limits, MCP errors"]
    end
    GW --> V & J & D & R & RM & AX
    STS --> V & J & D & R & AX
    Q --> V & J & RM & AX
    AP -.-> GW & Q
    GH -.-> GW & Q
    AG -.-> GW
```

Rendered: [diagrams/gateway-crate-map.svg](diagrams/gateway-crate-map.svg)

### 5.3 Pipeline

```mermaid
flowchart TB
    S1["1 conn limit + 5 MiB body cap"] --> S2
    S2["2 Host / Origin allowlist"] --> S3
    S3["3 pre-auth rate limit: credential + IP"] --> S4
    S4["4 Mcp-Method / Mcp-Name peek, header = body"] --> S5
    S5["5 token: alg, iss bound to key, aud, exp"] --> S6
    S6["6 DPoP proof, cnf.jkt, jti replay"] --> S7
    S7["7 per-tool scopes, 403 step-up"] --> S8
    S8["8 rate limit per sub / tool / target"] --> S9
    S9["9 RFC 8693 exchange, gateway as actor"] --> S10
    S10["10 forward scoped token only"] --> S11
    S11["11 sanitize, untrusted label, audit sub + act"]
    S1 -.->|"413"| X1(["reject"])
    S2 -.->|"403"| X1
    S3 -.->|"429"| X1
    S5 -.->|"401 resource_metadata"| X1
    S6 -.->|"401 invalid_dpop_proof"| X1
    S7 -.->|"403 insufficient_scope"| X1
    S8 -.->|"JSON-RPC rate limited"| X1
```

Rendered: [diagrams/gateway-pipeline.svg](diagrams/gateway-pipeline.svg)

### 5.4 tools/call sequence

```mermaid
sequenceDiagram
    participant C as MCP client
    participant G as Rust MCP gateway
    participant I as IdP
    participant M as Mint STS
    participant Q as qureddy-mcp
    C->>G: POST /qureddy/mcp tools/call, Authorization DPoP, DPoP proof, Mcp-Method, Mcp-Name
    G->>G: 1-4 body cap, Host/Origin, pre-auth limit, header = body
    G->>I: JWKS (cache miss)
    I-->>G: keys
    G->>G: 5-6 token checks, DPoP proof bound to cnf.jkt, jti not seen
    alt token or proof bad
        G-->>C: 401 WWW-Authenticate resource_metadata / invalid_dpop_proof
    else scope missing for this tool and arguments
        G-->>C: 403 insufficient_scope, scope
    end
    G->>G: 8 rate limit per sub, tool, target
    G->>M: 9 RFC 8693 subject=user token, actor=gateway JWT, audience=qureddy-mcp, private_key_jwt, mTLS
    M-->>G: scoped token ML-DSA-65, act chain, 5 min, DPoP-bound to gateway key
    G->>Q: 10 tools/call + scoped token only, mTLS
    Q-->>G: result or task handle
    G->>G: 11 sanitize target-written strings, label untrusted, audit sub + act
    G-->>C: result
```

Rendered: [diagrams/gateway-tools-call-sequence.svg](diagrams/gateway-tools-call-sequence.svg)

### 5.5 Data flow and trust boundaries

```mermaid
flowchart LR
    subgraph TB1["Untrusted: internet"]
        CL(["MCP client"])
    end
    subgraph TB2["Gateway process"]
        P1(("1-4 cheap checks"))
        P2(("5-7 identity"))
        P3(("8-9 limit + exchange"))
        P4(("10-11 forward + response"))
        DS1[("JWKS cache")]
        DS2[("DPoP jti store")]
        DS3[("rate counters")]
        DS4[("audit log, no tokens")]
    end
    subgraph TB3["Identity"]
        IDP(["IdP"])
        STS(["Mint STS"])
    end
    subgraph TB4["Internal MCP servers"]
        Q(["qureddy-mcp"])
    end
    CL -->|"JSON-RPC + DPoP token"| P1 --> P2
    P2 --- DS1
    P2 --- DS2
    P2 <-->|"keys"| IDP
    P2 -->|"validated identity"| P3
    P3 --- DS3
    P3 <-->|"user token in, scoped token out"| STS
    P3 -->|"scoped token"| P4
    P4 <-->|"tools/call, result"| Q
    P4 --- DS4
    P4 -->|"sanitized result"| CL
```

Rendered: [diagrams/gateway-dfd.svg](diagrams/gateway-dfd.svg)

### 5.6 Rollout

```mermaid
flowchart LR
    A["Stage 1<br/>agentgateway OSS<br/>bearer at edge"] --> B["Stage 2<br/>Rust gateway in shadow<br/>same config, compare decisions"]
    B --> C["Stage 3<br/>Rust gateway primary<br/>DPoP, step-up, OBO"]
    C --> D["Stage 4<br/>agentgateway removed"]
    B -. "fails #1173 probe" .-> A
```

Rendered: [diagrams/gateway-rollout.svg](diagrams/gateway-rollout.svg)

ASCII fallback:

```text
client --DPoP token--> [1 caps][2 Host/Origin][3 pre-auth limit][4 Mcp-* match]
                       [5 token][6 DPoP][7 scopes/step-up][8 keyed limit]
                       [9 RFC 8693 at Mint STS][10 scoped token only] --mTLS--> qureddy-mcp --spawn--> CLI --> target
result <--[11 sanitize, untrusted label, audit sub+act]-- qureddy-mcp
rollout: agentgateway -> shadow -> Rust gateway primary -> agentgateway removed
```

## 6. Request pipeline

| # | Stage | Rejects with | Source | Issue |
| --- | --- | --- | --- | --- |
| 1 | Connection limit, 5 MiB body cap | 413 | GitHub `body_limit.go:12` | #1180 |
| 2 | Host and Origin allowlist | 403 | Apollo `host_validation.rs`, rmcp | #1181 |
| 3 | Pre-auth rate limit per credential and source IP | 429 | Apollo `auth/rate_limit.rs` | #1182 |
| 4 | Read `Mcp-Method` / `Mcp-Name`; header must match body | 400 | Apollo `auth.rs:803-829` | #1183 |
| 5 | Token: `alg` from JWK, `iss` bound to key, `aud`, `exp`, `nbf` | 401 + `resource_metadata` | Apollo `valid_token.rs`, Mint `sts-verify` | #1184 |
| 6 | DPoP proof, `cnf.jkt`, `jti` replay, `htm`/`htu` | 401 `invalid_dpop_proof` | Mint `sts-dpop` | #1185 |
| 7 | Per-tool, argument-aware scopes | 403 `insufficient_scope` + `scope` | GitHub `scope_challenge.go`, Apollo `scope_requirements.rs` | #1186 |
| 8 | Rate limit per `sub`, tool, target; shared counters | JSON-RPC error | agentgateway `localratelimit.rs`, `remoteratelimit.rs` | #1187 |
| 9 | RFC 8693 exchange, gateway as actor, `private_key_jwt`, mTLS | 502 / JSON-RPC error | Mint STS, mint-sts#415 | #1188 |
| 10 | Forward the scoped token only | - | MCP spec, SR-04 | #1189 |
| 11 | Sanitize target-written strings, untrusted label, audit `sub` + `act` | - | GitHub `sanitize.go`, `ifc.go` | #1190 |

## 7. Requirements

| ID | Requirement | Priority |
| --- | --- | --- |
| GW-01 | Speak MCP 2026-07-28 (stateless) and 2025-11-25 at the edge; pass the official conformance suite for both | P0 |
| GW-02 | Publish RFC 9728 metadata per protected MCP path | P0 |
| GW-03 | Accept DPoP-bound tokens; bearer only by explicit per-route opt-in | P0 |
| GW-04 | Never forward the user token upstream | P0 |
| GW-05 | Prefer X25519MLKEM768 on the public listener; mTLS to internal servers | P0 |
| GW-06 | Reject before crypto work: body cap, Host/Origin, pre-auth limit | P0 |
| GW-07 | Policy per route and tool as a typed table; no general-purpose expression language in v1 | P1 |
| GW-08 | Audit every call: hashed `sub`, `act` chain, tool, target, decision, latency; no tokens | P0 |
| GW-09 | Single static binary, distroless image, non-root, read-only filesystem | P1 |
| GW-10 | Configuration rejects unknown keys and starts only when every referenced key and CA loads | P0 |

## 8. Non-goals

| Out of scope | Reason |
| --- | --- |
| LLM routing, prompt guards, token budgets | agentgateway covers these; not MCP |
| A2A, xDS control plane, admin UI | Size and attack surface |
| Issuing user tokens | The IdP's job |
| Session state (`Mcp-Session-Id`) | MCP 2026-07-28 is stateless |

## 9. Engineering standard

Same as the server: Apollo as the floor, QuReddy stricter (authorization ADR §7.5, qureddy#1177):
clippy denies `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `exit`; `#![forbid(unsafe_code)]`;
`cargo-deny` and `cargo-audit`; every action pinned by SHA; CycloneDX SBOM; build attestations;
`deny_unknown_fields`; `SecretString`; `rstest` and snapshot tests; mutation tests on every reject path.

## 10. Rollout

| Stage | Edge | Exit criteria |
| --- | --- | --- |
| 1 | agentgateway OSS, bearer at the edge | Lab running (qureddy#1171) |
| 2 | Rust gateway in shadow: same requests, decisions compared, agentgateway serves | Zero unexplained decision differences over the probe set |
| 3 | Rust gateway primary with DPoP, step-up, OBO | qureddy#1173 passes for both MCP revisions |
| 4 | agentgateway removed | One release with no rollback |

## 11. Open decisions

| Decision | Options |
| --- | --- |
| Repository | New repository, or a crate inside the Mint STS workspace (shares `sts-*` crates) |
| Name | Working name `mcp-gateway` |
| Shared rate-limit counters | In-process only for v1, or Envoy RLS protocol as agentgateway does |
| License | PolyForm-Noncommercial (QuReddy) or Elastic-2.0 (Mint STS) |

## 12. Tracking

Milestone "Rust MCP Gateway" (#77) in BreachSAFE/qureddy: epic #1191; stages #1180-#1190 (one per row in §6).
Related: qureddy#1170 (authorization epic), #1172 (DPoP decision), #1173 (live probe), #1176
(patterns), #1177 (engineering standard), #1178 (output sanitizing); mint-sts#415 (gateway as actor);
agentgateway#46, #47.

## 13. Evidence sources

- agentgateway `4689b2f`: `crates/agentgateway/src/proxy/httpproxy.rs`, `http/localratelimit.rs`,
  `http/remoteratelimit.rs`, `mcp/mod.rs`, `proxy/mod.rs`.
- Apollo MCP Server `ba435da`: `crates/apollo-mcp-server/src/auth*`, `host_validation.rs`, `tasks.rs`,
  `server/states/`, `Cargo.toml`.
- GitHub MCP Server `4a307cb`: `pkg/http/middleware/*`, `pkg/sanitize`, `pkg/ifc`.
- Mint STS `9738198`: `crates/sts-verify`, `sts-jose`, `sts-dpop`, `sts-replay`.
- MCP specification 2026-07-28; RFC 9728, RFC 9449, RFC 8693, RFC 8707.

Diagram check: every `mermaid` block here parses with `@mermaid-js/mermaid-cli` 11; rendered copies live in [`diagrams/`](diagrams/) for viewers without mermaid. Regenerate with `npx -y @mermaid-js/mermaid-cli@11 -i <block>.mmd -o diagrams/<name>.svg`.
