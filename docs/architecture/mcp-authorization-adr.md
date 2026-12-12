<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# ADR: Authorization architecture for the QuReddy MCP server

**Status:** Proposed
**Scope:** Who issues, checks, and exchanges tokens between an MCP client and `qureddy-mcp`
**Related:** [mcp-server-adr.md](mcp-server-adr.md) (server design), milestone
"MCP Server — QuReddy CLI Agent Interface"

## Contents

1. [Decision summary](#1-decision-summary)
2. [Roles](#2-roles)
3. [Token flow](#3-token-flow)
4. [Conformance evidence](#4-conformance-evidence)
5. [Compatibility findings](#5-compatibility-findings)
6. [Rauthy hardening for the lab](#6-rauthy-hardening-for-the-lab)
7. [Open decisions](#7-open-decisions)
8. [Rollout](#8-rollout)
9. [Evidence sources](#9-evidence-sources)

## 1. Decision summary

| Decision | Choice |
| --- | --- |
| Authorization server (lab) | Rauthy v0.38.3 or later (Rust, Apache-2.0) |
| Authorization server (production) | The customer's IdP (Okta, Entra); Rauthy is a lab and demo IdP |
| Gateway / edge resource server | agentgateway OSS, `provider` unset for Rauthy |
| Token exchange | Mint STS, RFC 8693 delegation with an `act` chain |
| Client registration | Client ID Metadata Documents (CIMD); DCR only for older clients |
| Signing | User token `EdDSA` (gateway limit); scoped token `ML-DSA-65` |
| Token passthrough | Never: the user token stops at the gateway, the scan subprocess gets no token |

## 2. Roles

| Role | Component | Rules it must meet |
| --- | --- | --- |
| Authorization server | Rauthy | OAuth 2.1 draft-17 §3-4; MCP 2026-07-28 AS rules (CIMD, RFC 8414, RFC 9207 `iss`, RFC 8707) |
| Public resource server | agentgateway | OAuth 2.1 §5; RFC 9728; MCP audience and passthrough rules |
| Token exchange service | Mint STS | RFC 8693; RFC 6749 §5 token-endpoint rules |
| Internal resource server | `qureddy-mcp` | Same as the gateway, for tokens issued by Mint STS |

agentgateway issues no user tokens. Its metadata proxy, client-registration shim, and Entra
authorize/token proxy (`crates/agentgateway/src/mcp/auth.rs`) adapt IdPs that lack MCP features;
Rauthy needs none of them.

## 3. Token flow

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

ASCII fallback:

```text
client --1 no token--> gateway --401--> client
client --CIMD, authorize S256, token--> Rauthy --user token (EdDSA)--> client
client --tools/call + user token--> gateway --RFC 8693--> Mint STS --scoped token (ML-DSA-65)--> gateway
gateway --scoped token only--> qureddy-mcp --spawn, no token--> qureddy CLI --> scan target
```

All 30 legs, with requests, responses, and failure codes, are in the architecture spec
"claude-qureddy-mcp-architecture-requirements", section "Target architecture - every leg".

## 4. Conformance evidence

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

## 5. Compatibility findings

| ID | Finding | Fix |
| --- | --- | --- |
| CX-01 | Rauthy issuer ends in `/`; Mint STS strips it from config only | mint-sts #413 |
| CX-02 | agentgateway (jsonwebtoken 11) cannot parse `Ed25519` or `ML-DSA-*` token headers | Rauthy signs `EdDSA`; post-quantum signing starts at Mint STS |
| CX-03 | agentgateway skips Rauthy `AKP` keys | None needed |
| CX-04 | Mint STS subject tokens: RS256 and ML-DSA only | mint-sts #410 |
| CX-05 | Rauthy lab CA is self-signed | mint-sts #412 |
| CX-06 | Rauthy `aud` = client id + `default_aud` + `resource` | None: both validators match on "contains" |
| CX-07 | agentgateway has no inbound DPoP | Decision in §7 |
| CX-08 | Rauthy builds rustls without `prefer-post-quantum`, so X25519MLKEM768 is its last key-exchange preference | Verify with a live handshake |

## 6. Rauthy hardening for the lab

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

## 7. Open decisions

| Decision | Options |
| --- | --- |
| DPoP between client and gateway | Bearer at the edge (DPoP from Mint STS onward), or add inbound DPoP to agentgateway |
| Gateway as actor | Mint STS client-as-actor mode, or an actor token passed by header |
| `may_act` | Custom Rauthy claim, or `enforceMayAct: false` in the lab |

## 8. Rollout

| Stage | Flow | Blocked by |
| --- | --- | --- |
| 1 | Passthrough at the gateway, `aud` checked by `qureddy-mcp` | Config only |
| 2 | 2LO (`client_credentials`) | Shared secret (Rauthy has no `private_key_jwt`) |
| 3 | 3LO via CIMD | Rauthy config (§6) |
| 4 | OBO through Mint STS | mint-sts #413, #410, #412 |

## 9. Evidence sources

- MCP specification 2026-07-28 changelog and 2025-11-25 authorization page.
- OAuth 2.1 draft-ietf-oauth-v2-1-17; RFC 8693; RFC 6749 §5; RFC 9728; RFC 9207; RFC 8707.
- Rauthy CHANGELOG (v0.36.1 to v0.38.3) and GitHub security advisories GHSA-wx92-7mmw-5x82,
  GHSA-7qh2-3hc5-2vqp, GHSA-x8jp-v2j6-6vjf.
