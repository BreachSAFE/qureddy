<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# QuReddy MCP masterclass

A guided reading of the three MCP ADRs, with the wire payloads, the code that proves each claim, and what
breaks when a rule is skipped. Read it top to bottom; each module ends with the ADR sections to read next and
a check.

**Companion ADRs:** [mcp-server-adr.md](mcp-server-adr.md) (server, tools, NIST),
[mcp-authorization-adr.md](mcp-authorization-adr.md) (legs, auth modes, evidence),
[mcp-gateway-adr.md](mcp-gateway-adr.md) (Rust gateway).

Payload values in this document are illustrative; field names and rules come from the cited specification or
source line. Code excerpts are quoted from the commits named in each module.

## Contents

1. [M1. Why this exists](#m1-why-this-exists)
2. [M2. MCP on the wire](#m2-mcp-on-the-wire)
3. [M3. The cast and the trust boundaries](#m3-the-cast-and-the-trust-boundaries)
4. [M4. Sign-in: 3LO with PKCE and CIMD](#m4-sign-in-3lo-with-pkce-and-cimd)
5. [M5. On-behalf-of: RFC 8693 at Mint STS](#m5-on-behalf-of-rfc-8693-at-mint-sts)
6. [M6. Binding tokens to the caller: DPoP and RFC 8705](#m6-binding-tokens-to-the-caller-dpop-and-rfc-8705)
7. [M7. Evidence: what the code really does](#m7-evidence-what-the-code-really-does)
8. [M8. Reference implementations](#m8-reference-implementations)
9. [M9. The Rust gateway pipeline](#m9-the-rust-gateway-pipeline)
10. [M10. Tools, results, and untrusted output](#m10-tools-results-and-untrusted-output)
11. [M11. Delivery: milestones, lanes, blockers](#m11-delivery-milestones-lanes-blockers)
12. [Final exam](#final-exam)

```mermaid
flowchart LR
    C["MCP client"] -->|"M4 sign-in"| IDP["IdP: Rauthy lab, Okta / Entra"]
    C -->|"M2, M6 tools/call + token"| GW["M9 MCP gateway"]
    GW -->|"M5 RFC 8693"| STS["Mint STS"]
    STS --> IDP
    GW -->|"scoped token only"| Q["M10 qureddy-mcp"]
    Q -->|"no token"| X["qureddy CLI"] --> T[("M1 scan targets")]
```

Rendered: [diagrams/masterclass-map.svg](diagrams/masterclass-map.svg)

```text
client --M4 sign-in--> IdP ; client --M2/M6 tools/call + token--> gateway (M9)
gateway --M5 RFC 8693--> Mint STS --> IdP ; gateway --scoped token--> qureddy-mcp (M10) --no token--> CLI --> targets (M1)
```

## M1. Why this exists

**The deadline.** NIST IR 8547 (final, October 2026) sets two dates for every quantum-vulnerable
public-key algorithm, whatever the key size:

| Date | Rule | IR 8547 |
| --- | --- | --- |
| After 2030 | Deprecated | §4.1.1 (signatures), §4.1.2 (key establishment) |
| After 2035 | Disallowed | same |
| 2030-12-31 | High-value assets: post-quantum key establishment | §1, §4 |
| 2031-12-31 | High-value assets: post-quantum signatures | §1, §4 |

**Why key exchange first.** An attacker can record a TLS session today and decrypt it once a large quantum
computer exists ("harvest now, decrypt later", HNDL). A forged signature only matters while the
signature is being checked, so signatures can wait a year longer; recorded traffic cannot be un-recorded.

**What QuReddy reports for one endpoint.** The engine computes a verdict per scan
(`src/qureddy/scanners/common/posture.py:358`), with these values (`src/qureddy/core/vocabulary.py:32-81`):

| Field | Values | Meaning for a TLS endpoint |
| --- | --- | --- |
| `readiness` | `quantum_vulnerable`, `classically_weak`, `transitional_hybrid`, `quantum_safe`, `unknown`, `not_applicable` | `transitional_hybrid`: an ML-KEM hybrid group was negotiated, the certificate is still classical |
| `hndl_exposure` | `protected`, `protected_defeasible`, `at_risk`, `unknown` | `at_risk`: key exchange is classical, recorded traffic is exposed |
| `pqc_support` | `hybrid_observed`, `pure_pq_observed`, `classical_only_observed`, `unknown`, `not_testable` | What the server actually negotiated, not what it advertises |

Example: a server that negotiates `X25519MLKEM768` with an RSA certificate is `transitional_hybrid` and
`hndl_exposure: protected`, but still has a 2031/2035 signature deadline on the certificate.

**Who asks for this output.** NIST SP 1800-38B (NCCoE) describes discovery tools whose output feeds risk
prioritization; CISA's automated discovery and inventory (ACDI) strategy measures agency progress with
those inventories. QuReddy's inventory format is a CycloneDX 1.7 CBOM.

**Read next:** server ADR §1-2 and §4.2 (ranking basis).

**Check.** A server negotiates `X25519` with an ML-DSA certificate. What is its HNDL exposure, and which
deadline does it miss first? *(At risk: key exchange is classical. It misses the 2030 key-establishment
date for high-value assets even though its signature is already post-quantum.)*

## M2. MCP on the wire

MCP 2026-07-28 runs JSON-RPC 2.0 over Streamable HTTP and is stateless: there is no `Mcp-Session-Id`, and
each request repeats what the server needs to route it.

**A tool call**, as the client sends it:

```http
POST /qureddy/mcp HTTP/1.1
Host: mcp.example.com
Content-Type: application/json
Authorization: Bearer eyJhbGciOiJFZERTQSIs...
Mcp-Method: tools/call
Mcp-Name: qureddy_scan_tls

{"jsonrpc": "2.0", "id": 7, "method": "tools/call",
 "params": {"name": "qureddy_scan_tls", "arguments": {"target": "example.com:443"},
            "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}}
```

Rules that follow from this request:

| Rule | Why | Where enforced |
| --- | --- | --- |
| `Mcp-Method` and `Mcp-Name` must match the body | Policy and rate limits read headers before parsing the body; a mismatch would let a caller label a `tools/call` as something cheaper | Gateway stage 4; rmcp |
| Host and Origin are checked | DNS rebinding: a web page can make a browser reach `localhost` servers | Gateway stage 2; rmcp |
| The token's `aud` names this server | A token minted for another server must not work here | Gateway stage 5; `qureddy-mcp` |
| The token is never forwarded | Token passthrough lets one compromised server spend the user's authority elsewhere | Gateway stage 10 |

**The result**, in three layers (server ADR §4.3):

```json
{"jsonrpc": "2.0", "id": 7, "result": {
  "content": [
    {"type": "text", "text": "example.com:443 - transitional_hybrid - 2 findings, highest low"},
    {"type": "resource_link", "uri": "qureddy://runs/r_7f3a/scan.cdx.json",
     "name": "CBOM", "mimeType": "application/vnd.cyclonedx+json"}
  ],
  "structuredContent": {"schema": "qureddy.mcp.scan_summary.v1", "readiness": "transitional_hybrid", "...": "..."}
}}
```

- **Text** gives the model the answer without parsing.
- **`structuredContent`** matches the tool's declared `outputSchema`, so agents can rely on field names.
- **`resource_link`** keeps the full `scan.json` (6 KB for the two-finding golden file, more for real scans)
  out of the context window until someone asks for it.
- **Tasks:** a scan that runs past about 1 s returns a task handle instead; the client polls for the result.
- **Errors:** a failed scan returns `isError: true` with a code mapped from the CLI exit status (2 target
  failed, 3 local dependency, 4 usage, 70 internal), and no exception text.

**Read next:** server ADR §3 and §4.3; authorization ADR §3.0.

**Check.** Why does the current Python server's error handling fail the last rule? *(It returns
`{"error": f"Internal error: {type(e).__name__}: {e}"}` as a normal result, not `isError`, and leaks the
exception type and text: `src/qureddy/mcp/_server.py:86-95` at `0f1b7e8`.)*

## M3. The cast and the trust boundaries

| Component | Role | Holds | Checks | Never does |
| --- | --- | --- | --- | --- |
| IdP (Rauthy lab, Okta or Entra) | Authorization server | User accounts, signing keys | Passwords, passkeys, MFA, PKCE | Talk to MCP servers |
| MCP gateway | Public resource server, policy enforcement point | Actor key, DPoP replay store, rate counters | Everything in the 11 stages | Forward the user token |
| Mint STS | Token exchange service | ML-DSA-65 signing key | Subject and actor tokens, `may_act`, target policy | Issue tokens to unknown audiences |
| `qureddy-mcp` | Internal resource server | Run bundles | Mint token: `iss`, `aud`, `exp`, `act`, scope | Pass any token to the CLI |
| `qureddy` CLI | Scanner | OpenSSL 3.5 and 1.0.2u binaries | Target parse, internal-range block | See any credential |

Trust boundaries: internet to gateway; gateway to identity services; gateway to internal servers (mTLS);
server to scan targets (untrusted data comes back).

**Read next:** authorization ADR §1-2.

**Check.** Which component would you compromise to scan arbitrary hosts with someone else's identity, and
what stops it? *(The gateway. Mint STS only issues tokens for allowlisted audiences and scopes, and
`qureddy-mcp` enforces the target allowlist and ownership proof itself: #1204.)*

## M4. Sign-in: 3LO with PKCE and CIMD

**Step 1, discovery.** The first call has no token; the gateway answers with a pointer:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/qureddy/mcp", scope="qureddy:scan"
```

The protected-resource metadata (RFC 9728) names the authorization server:

```json
{"resource": "https://mcp.example.com/qureddy/mcp",
 "authorization_servers": ["https://rauthy.lab/auth/v1/"],
 "scopes_supported": ["qureddy:scan", "qureddy:read"],
 "bearer_methods_supported": ["header"]}
```

**Step 2, the client identifies itself with a URL** (Client ID Metadata Document, CIMD). Rauthy fetches
the document, with an SSRF guard, and checks that `client_id` equals the URL it fetched:

```json
{"client_id": "https://client.example/mcp/client.json",
 "client_name": "Example MCP client",
 "redirect_uris": ["http://127.0.0.1:33418/callback"],
 "grant_types": ["authorization_code", "refresh_token"],
 "token_endpoint_auth_method": "none"}
```

**Step 3, authorize with PKCE S256 and a resource indicator:**

```http
GET /auth/v1/oidc/authorize?response_type=code
  &client_id=https%3A%2F%2Fclient.example%2Fmcp%2Fclient.json
  &redirect_uri=http%3A%2F%2F127.0.0.1%3A33418%2Fcallback
  &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
  &state=af0ifjsldkj&resource=https%3A%2F%2Fmcp.example.com%2Fqureddy%2Fmcp&scope=openid%20qureddy%3Ascan
```

**Step 4, the redirect carries `iss`** (RFC 9207), so the client can refuse a code from the wrong server:

```http
HTTP/1.1 302 Found
Location: http://127.0.0.1:33418/callback?code=SplxlOBeZQQYbYS6WxSbIA&state=af0ifjsldkj&iss=https%3A%2F%2Frauthy.lab%2Fauth%2Fv1%2F
```

**Step 5, the token.** The client sends `code` and `code_verifier`; Rauthy returns an EdDSA-signed user
token. Its decoded claims (Rauthy puts `client_id`, default audiences and the `resource` into `aud`):

```json
{"iss": "https://rauthy.lab/auth/v1/", "sub": "u_123",
 "aud": ["https://client.example/mcp/client.json", "https://mcp.example.com/qureddy/mcp"],
 "scope": "openid qureddy:scan", "exp": 1765580000}
```

| Mistake | What it allows | Control |
| --- | --- | --- |
| Accepting `plain` PKCE | A stolen authorization code is usable by anyone who saw the challenge | Per-client `challenge = S256` in Rauthy (authorization ADR §9) |
| No `resource` | A token valid for every server the user can reach | RFC 8707 `resource`; gateway checks `aud` |
| Ignoring `iss` on the redirect | Mix-up attack between two authorization servers | Client checks `iss`; Rauthy sends it |
| Wildcard redirect URIs | Code delivered to an attacker's URL | Exact match; no `*` in Rauthy config |

**Read next:** authorization ADR §3.2-3.3, §4.2, legs 1-20 in §3.5.

**Check.** The user token's `aud` contains two values. Which one does the gateway require, and why is the
other one harmless? *(The MCP URL. The client's own id is in `aud` because Rauthy adds it; a token
audience list only grants access where a server accepts one of the values.)*

## M5. On-behalf-of: RFC 8693 at Mint STS

The gateway never forwards the user token. It asks Mint STS for a new token for one audience, naming
itself as the actor.

**The request** (RFC 8693 §2.1; `actor_token_type` is required whenever `actor_token` is present):

```http
POST /token HTTP/1.1
Host: mint.internal
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<user token>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&actor_token=<gateway-signed JWT>
&actor_token_type=urn:ietf:params:oauth:token-type:jwt
&audience=qureddy-mcp
&scope=qureddy:scan
&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
&client_assertion=<private_key_jwt>
```

**The response** (RFC 8693 §2.2.1; RFC 6749 §5.1 requires `Cache-Control: no-store`):

```http
HTTP/1.1 200 OK
Cache-Control: no-store
Pragma: no-cache
Content-Type: application/json

{"access_token": "<ML-DSA-65 JWT>",
 "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
 "token_type": "Bearer", "expires_in": 300, "scope": "qureddy:scan"}
```

**The scoped token's claims** (RFC 8693 §4.1 `act`; nesting records each earlier actor):

```json
{"iss": "https://mint.internal", "sub": "u_123", "aud": "qureddy-mcp", "scope": "qureddy:scan",
 "act": {"sub": "mcp-gateway", "act": {"sub": "https://client.example/mcp/client.json"}},
 "exp": 1765579700, "jti": "4f1c..."}
```

**Delegation, not impersonation.** `sub` is still the user, so audit and authorization stay per user;
`act` says who is acting. An impersonation token would drop `act`, and the server could not tell the agent
from the user.

**ID-JAG** uses the same Mint STS endpoint with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`
and an `assertion` from the IdP (`typ` `oauth-id-jag+jwt`, `aud` = Mint, bound to the client). Mint STS
branch for #411 implements it; it issues no `act` and accepts each assertion once.

| Error | RFC 8693 / 6749 rule | Mint STS | Rauthy (token exchange) |
| --- | --- | --- | --- |
| Bad request shape | §2.2.2: `invalid_request` | `invalid_request` | `"BadRequest"` (14 returns in `token_exchange.rs`) |
| Unknown audience | `invalid_target` | `invalid_target` | - |
| Response headers | §5.1: `no-store` and `Pragma: no-cache` | Both | `no-store` only |

**Read next:** authorization ADR §3.4, legs 21-30, §4.3 "Behind the gateway".

**Check.** Why must `aud` be `qureddy-mcp` and not the gateway's URL? *(The scoped token is spent at
`qureddy-mcp`. If it named the gateway, any other server behind the gateway could replay it.)*

## M6. Binding tokens to the caller: DPoP and RFC 8705

A bearer token works for whoever holds it. Binding makes a stolen token useless without the client's key.

**DPoP (RFC 9449)**, one proof per request:

```http
POST /qureddy/mcp HTTP/1.1
Authorization: DPoP eyJhbGciOiJFZERTQSIs...
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Li4ufX0...
```

Decoded proof:

```json
{"header":  {"typ": "dpop+jwt", "alg": "ES256", "jwk": {"kty": "EC", "crv": "P-256", "x": "...", "y": "..."}},
 "payload": {"jti": "e1j3V_bKic8-LAEB", "htm": "POST", "htu": "https://mcp.example.com/qureddy/mcp",
             "iat": 1765579400, "ath": "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"}}
```

The gateway checks the signature with the embedded key, that the key's thumbprint equals the token's
`cnf.jkt`, that `htm`/`htu` match this request, `ath` hashes this token, `iat` is fresh, and `jti` is new.

**RFC 8705** binds the token to a TLS client certificate (`cnf.x5t#S256`) instead, for machine clients.

**Client support decides the policy.** DPoP shipped in the MCP TypeScript SDK (client 2.1.0, SEP-1932), but
an open Claude Code issue (September 2026) reports no DPoP proof for pre-registered clients, and Cursor
users were still asking for CIMD. So the gateway sets binding per client (#1203): DPoP where supported,
RFC 8705 for machines, bearer only from an audited allowlist.

**Read next:** authorization ADR §4.3 (modes and client table); gateway ADR §6 stage 6, §7.1.

**Check.** Which stage rejects a replayed DPoP request, and what store does it need? *(Stage 6, the `jti`
replay store; if the store is down, the gateway fails closed: gateway ADR §8.1.)*

## M7. Evidence: what the code really does

Every gap in the ADRs points at a line. Four that change the design:

**Rauthy accepts `plain` PKCE and skips PKCE when no challenge was sent**
(`sebadob/rauthy` `d168beb`, `src/service/src/oidc/grant_types/authorization_code.rs:138-147`):

```rust
if code.challenge.is_some() {
    if req_data.code_verifier.is_none() { /* BadRequest */ }
    if code.challenge_method.as_ref().unwrap().eq("plain") {
```

Metadata advertises both (`src/data/src/entity/well_known.rs:176`):
`code_challenge_methods_supported: ["plain", "S256"]`. OAuth 2.1 allows only S256, and requires
rejecting a `code_verifier` when no challenge was sent. Lab fix: S256 per client (authorization ADR §9).

**Mint STS rejects every Rauthy token on the issuer slash** (`paul007ex/mint-sts` `9738198`,
`crates/sts-verify/src/lib.rs`): the configured issuer is trimmed (`:65`
`Ok(trimmed.trim_end_matches('/').to_string())`), the token's issuer is compared raw (`:215`
`if claims.iss != expected_issuer`). Rauthy's issuer ends in `/auth/v1/`, so both spellings fail (#413).

**agentgateway never asks for more scope** (`agentgateway` `4689b2f`,
`crates/agentgateway/src/proxy/mod.rs:838-856`): `bearer_challenge` emits `resource_metadata` and
`error="invalid_token"` only; there is no `insufficient_scope` or `scope` (agentgateway#47). Clients
cannot step up.

**Apollo forwards the user token by default** (`apollo-mcp-server` `ba435da`,
`crates/apollo-mcp-server/src/headers.rs:31`):

```rust
if !disable_auth_token_passthrough && let Some(token) = extensions.get::<ValidToken>() {
    headers.typed_insert(token.deref().clone());
}
```

This is the token passthrough MCP forbids; `qureddy-mcp` adopts Apollo's patterns but not this default.

**Read next:** authorization ADR §5 (evidence and scorecard), §8 (CX-01 to CX-12).

**Check.** Which finding blocks the on-behalf-of flow end to end, and in which repository is it fixed?
*(CX-01, the issuer trailing slash, in Mint STS: #413.)*

## M8. Reference implementations

| Source | What we take | What we refuse | Evidence |
| --- | --- | --- | --- |
| Apollo MCP Server (Rust, rmcp) | Auth layer (PRM, 401, 403 step-up, `aud` required, `iss` bound to the verifying key, `alg` from JWK), Tasks, lifecycle state machine, clippy rules denying `unwrap`, `panic`, indexing | Token passthrough default; header-based skip of token validation; `allow_any_audience` | `auth/valid_token.rs:133-205`, `headers.rs:31`, `Cargo.toml:73-78` |
| GitHub MCP Server (Go) | 403 that names exactly the scopes this call needs (computed from the arguments), 5 MiB body cap, read-only ceiling, build fails without `readOnlyHint`, schema snapshots, output sanitizing, trust labels | No local token check; `Allow-Origin: *`; session ids | `scope_challenge.go:77-152`, `sanitize.go:150` |
| agentgateway | Rate limits keyed on any expression (user, tool, arguments), shared counters | Rate limit after JWT check | `localratelimit.rs:56`, `httpproxy.rs:267-337` |
| Atlassian Rovo | `discover` plus execute by risk tier, for a gateway that fronts many servers | - | Atlassian supported-tools page |

Our 28 requirements against Apollo: 13 adopt, 5 adapt, 7 build, 2 reject, 1 at Mint STS.

**Read next:** authorization ADR §6 and §7 (all subsections).

**Check.** Apollo has `skip_token_validation.headers`. Why refuse it? *(Any request carrying the named
header skips validation for every method and tool; it moves authentication to a component the server
cannot see.)*

## M9. The Rust gateway pipeline

Why build it: agentgateway is 325,098 lines of Rust with 831 locked crates, covers LLM, A2A, xDS and a UI,
and still lacks DPoP, step-up and a pre-auth limit. The target is MCP only, about 15-25k lines, reusing
Mint STS's `sts-verify`, `sts-jose`, `sts-dpop`, `sts-replay`.

| Stage | Check | Reject | Cost it protects |
| --- | --- | --- | --- |
| 1 | Connection limit, 5 MiB body | 413 | Memory |
| 2 | Host / Origin allowlist | 403 | DNS rebinding |
| 3 | Rate limit per credential and IP, before parsing | 429 | JWT verification CPU |
| 4 | `Mcp-Method` / `Mcp-Name` = body | 400 | Policy evasion |
| 5 | Token: `alg` from JWK, `iss` bound to key, `aud`, `exp` | 401 + `resource_metadata` | Forged or foreign tokens |
| 6 | DPoP proof, `cnf.jkt`, `jti` | 401 `invalid_dpop_proof` | Stolen tokens |
| 7 | Scopes for this tool and these arguments | 403 `insufficient_scope` + `scope` | Over-broad tokens |
| 8 | Rate limit per `sub`, tool, target | JSON-RPC error | Scan cost, third-party abuse |
| 9 | RFC 8693 exchange, gateway as actor | JSON-RPC error, fail closed | Confused deputy |
| 10 | Forward the scoped token only | - | Token passthrough |
| 11 | Sanitize, label untrusted, audit `sub` + `act` | - | Prompt injection, repudiation |

**A rejected step-up**, as the client sees it:

```http
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer error="insufficient_scope", scope="qureddy:scan qureddy:batch", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/qureddy/mcp", error_description="qureddy_scan_batch needs qureddy:batch"
```

**Failure modes** (gateway ADR §8.1): Mint STS down, fail closed; JWKS unreachable, serve cached keys until
their TTL, then 401; replay store down, fail closed for DPoP clients; audit sink full, fail closed for scan
tools.

**Read next:** gateway ADR, all of it; §6 pipeline and §8 threat model first.

**Check.** Threat T5 is SSRF through the scanner. Why is checking the target once not enough? *(DNS can
change between the check and the connect; the scanner must re-resolve and re-check at connect time.)*

## M10. Tools, results, and untrusted output

**The NIST release (server ADR §4.2, rows 1-7):** `qureddy_scan_tls` (with STARTTLS), the verdict in
`scan.json` (#1193), IR 8547 dates on every finding (#1194), `qureddy_get_cbom`, `qureddy_scan_batch`
(#1195), `qureddy_scan_ike`, `qureddy_scan_ssh`.

**A gap found by reading the code.** The verdict is computed in `posture.py:358` but written only to the CBOM
(`output/cbom_interpretation.py:17`) and the console. `ScanResult` (`core/models.py:424-431`) has
`schema_version`, `scan`, `target`, `dependencies`, `assets`, `evidence`, `findings`, `summary`, with no
`interpretation`. A server that reads `scan.json` cannot produce the summary until #1193 lands.

**A finding with its NIST status** (#1194):

```json
{"id": "f_...", "severity": "low", "algorithm": "RSA", "negotiated_group": "X25519MLKEM768",
 "nist_ir_8547": {"status": "quantum_vulnerable", "deprecated_after": 2030, "disallowed_after": 2035,
                  "replacement": "ML-DSA"}}
```

**Scan output is attacker-written.** A target controls its certificate subject, SAN entries and SSH banner.
A subject such as `CN=example.com` followed by invisible Unicode tag characters can carry instructions
the user never sees but the model reads. The server strips tag characters (U+E0000 block), BiDi controls
and zero-width characters from target-supplied strings, keeps the raw value only in the evidence bundle,
and labels every result `untrusted_target_data` (#1178, GitHub pattern `sanitize.go:150`).

**Read next:** server ADR §4.2-4.4, §5-6.

**Check.** Why return `resource_link` for the CBOM instead of the CBOM itself? *(Size and context: the
model needs the verdict; the full inventory goes to whoever asks for it.)*

## M11. Delivery: milestones, lanes, blockers

| Milestone | Holds |
| --- | --- |
| #74 MCP Server | #1169 Rust server, #1170 auth epic, #1176-#1178, #1193-#1199, #1204, #1211, Python-era #1108-#1128 |
| #75 NIST Submission Readiness | #1123 (SSH `sntrup761x25519` classed as classical), #1124 (STARTTLS missing from projections): blockers for NIST rows 1 and 7 |
| #77 Rust MCP Gateway | Epic #1191, stages #1180-#1190, auth #1200-#1203, #1205-#1210, #1212 |

**Blockers before agents start:** PR #1175 unmerged; no repository chosen for the Rust server or the
gateway; Mint STS fix branches for #410-#412 never pushed; the repository rule of one PR at a time.

**OpenSSL:** the code accepts 3.5.7 or later (`openssl_probe/_constants.py:10`), the image ships 3.5.8
(`Dockerfile:38`), 3.5.9 fixed a High-severity CVE, and 3.5.10 (1 December 2026) is current. The legacy
1.0.2u binaries live in `openssl-legacy/`; the source package on `main` omits them, which breaks the wheel
build (fixed in open PRs #1161 and #1213).

**Agent lanes:** A engine (Python), B MCP server (Rust), C Mint STS, D gateway, E lab and conformance,
F PM. Prompts: `claude-qureddy-mcp-agent-prompts.md` in the BreachSAFE QuReddy project.

**Read next:** authorization ADR §10-12; gateway ADR §15-17.

**Check.** Lanes B and D both need a repository decision. Which lanes can start today? *(A and C, then E's
lab work; B, D and the OBO part of E wait.)*

## Final exam

1. Write the three headers a `tools/call` needs besides `Content-Type`, and say what each protects.
2. Decode this claim set and say what is wrong: `{"iss": "https://mint.internal", "sub": "u_123",
   "aud": "https://mcp.example.com/qureddy/mcp", "scope": "qureddy:scan"}` arriving at `qureddy-mcp`.
3. A client gets 403 with `scope="qureddy:scan qureddy:batch"`. What does it do next?
4. Rauthy is configured with issuer `https://rauthy.lab/auth/v1/`. Why does Mint STS reject its tokens, and
   what is the fix?
5. Name the stage that rejects a replayed DPoP proof and the behavior when its store is down.
6. Which single CLI change unblocks the MCP scan summary, and why?
7. Why is scan output labeled untrusted when the scanner itself is ours?

Answers:

1. `Authorization` (who), `Mcp-Method` and `Mcp-Name` (routing and policy before body parsing, must match the
   body).
2. `aud` names the gateway URL, not `qureddy-mcp`, and there is no `act`: `qureddy-mcp` must reject it.
3. Restart authorization asking for both scopes, then retry the call with the new token.
4. Mint trims the configured issuer and compares the token's `iss` raw (`sts-verify/src/lib.rs:65`, `:215`);
   normalize both sides (#413).
5. Stage 6; fail closed.
6. #1193, adding `interpretation` to `scan.json`: the verdict exists only in the CBOM and console today.
7. The data in it comes from the target: certificate fields and banners are written by whoever runs the
   scanned server.
