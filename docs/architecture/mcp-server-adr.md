<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# ADR: Rust MCP server for QuReddy

[![Architecture decision](https://img.shields.io/badge/QuReddy-architecture%20decision-8250df?style=flat-square)](https://github.com/BreachSAFE/qureddy/blob/main/docs/architecture/mcp-server-adr.md)

**Status:** Proposed
**Scope:** The QuReddy MCP server: language, SDK, scan-engine boundary, transports, authorization, and release gates
**Supersedes:** the Python `qureddy.mcp` module added in `2a5d7ff` and `865d415`

**Learning path:** [mcp-masterclass.md](mcp-masterclass.md) walks through these ADRs with wire payloads and code evidence.

## Contents

1. [Decision summary](#1-decision-summary)
2. [Context](#2-context)
3. [Architecture](#3-architecture)
4. [Capabilities](#4-capabilities)
5. [Functional requirements](#5-functional-requirements)
6. [Security and authorization requirements](#6-security-and-authorization-requirements)
7. [NIST alignment](#7-nist-alignment)
8. [Quality gates](#8-quality-gates)
9. [Roadmap](#9-roadmap)
10. [Alternatives considered](#10-alternatives-considered)
11. [Consequences](#11-consequences)
12. [References](#12-references)

## 1. Decision summary

`qureddy-mcp` is a Rust binary built on the official `rmcp` SDK. It calls `quctl` (§4.10), which runs the `qureddy` CLI;
serves MCP over stdio and Streamable HTTP, and acts as an OAuth resource server that calls
downstream services only with RFC 8693 delegated tokens issued by Mint STS.

| Decision | Choice | Reason |
| --- | --- | --- |
| Language and SDK | Rust, `rmcp` 3.13 | Tier 1 SDK; ships the Tasks extension (SEP-2663) that long scans need; same `axum` / `tokio` / `aws-lc-rs` stack as Mint STS |
| Implementation standard | Apollo MCP Server (`ba435da`, v2.4.0) | Production `rmcp` server with Host and Origin validation, Tasks, OpenTelemetry, JWT auth, and a conformance suite on both spec revisions. Requirement-by-requirement audit: [authorization ADR §7.3](mcp-authorization-adr.md#73-apollo-as-the-baseline-our-requirements-against-apollo) (13 adopt, 5 adapt, 7 build, 2 reject, 1 Mint STS). Apollo's token passthrough default is rejected |
| Scan engine boundary | Call `quctl`, which runs the `qureddy` CLI (§4.10, 2026-12-13; supersedes the direct child process in §4.5) | One scan wrapper; results land in Postgres, the graph and evidence; MCP servers stay stateless |
| Local auth | stdio, credentials from the environment | MCP authorization spec rule for stdio |
| Remote auth | OAuth resource server, RFC 8693 delegation, ID-JAG | NIST agent identity tenets 01 to 04; the MCP spec forbids token passthrough |
| Token service | Mint STS | Reuse `sts-verify`, `sts-jose`, and `sts-dpop` crates |
| Python `qureddy.mcp` | Retire | One MCP server and one auth model |

## 2. Context

The Python MCP server in `src/qureddy/mcp/_server.py` has these gaps:

- `scan_tls` hardcodes `/opt/homebrew/opt/openssl@3.5/bin/openssl`, bypassing the OpenSSL
  resolver, so TLS scans fail outside Apple Silicon Homebrew hosts.
- It has no tests.
- It exposes an unauthenticated HTTP endpoint on `127.0.0.1:8000` that scans arbitrary hosts.
- It omits the IKE tool its own instructions advertise, and ignores the CLI's legacy, STARTTLS,
  and retry options.

QuReddy is also preparing a submission to the NCCoE Migration to Post-Quantum Cryptography
project, whose collaborators demonstrate cryptographic discovery and inventory tools. The MCP
server is how agents and operators will manage QuReddy, so it has to meet the same bar NIST
applies to the scanner.

## 3. Architecture

```mermaid
flowchart TB
    okta[IdP: Rauthy lab, Okta or Entra<br/>user token, ID-JAG] -->|user signs in| client[MCP client<br/>Claude, Cursor, CI agent]
    client --> gw[Rust MCP gateway<br/>interim: agentgateway]
    gw --> transport
    subgraph mcp[qureddy-mcp: Rust, rmcp 3.13]
        transport[Transport<br/>stdio or Streamable HTTP<br/>Host + Origin allowlist] --> auth[Auth layer<br/>sts-verify: iss, aud, exp]
        auth --> tools[Toolsets + Tasks]
        tools --> runner[Scan runner<br/>one qureddy process per scan]
    end
    auth <-->|RFC 8693| sts[Mint STS]
    runner --> cli[qureddy CLI<br/>Python engines, OpenSSL 3.5]
    cli --> targets[Scan targets<br/>receive no user token]
    mcp -->|scoped token| api[BreachSAFE API<br/>sub=user, act=qureddy-mcp]
```

Rendered: [diagrams/server-architecture.svg](diagrams/server-architecture.svg)

ASCII fallback:

```text
IdP --sign-in--> MCP client --> Gateway (optional)
                                          |
          +------------- qureddy-mcp (Rust) -------------+
          | Transport -> Auth layer -> Toolsets -> Runner |<--RFC 8693--> Mint STS
          +-----------------------------------------------+
                 | scoped token                  |
          BreachSAFE API                   qureddy CLI --> scan targets (no user token)
```

| Component | Owns |
| --- | --- |
| Transport | stdio and Streamable HTTP; Host and Origin validation; MCP 2026-07-28 and 2025-11-25 |
| Auth layer | Bearer validation (`iss`, `aud`, `exp`, `nbf`); RFC 9728 metadata; `WWW-Authenticate` challenges; RFC 8693 exchange for downstream calls |
| Toolsets and Tasks | Tool registry, operator allowlists, Tasks extension, progress, cancellation, structured output |
| Scan runner | One `qureddy` child process per scan; timeout and concurrency caps; SSRF guard; exit-code mapping |
| Mint STS | RFC 8693 delegation; ID-JAG `jwt-bearer` grant (to add); signing keys and JWKS |

### 3.1 Gateway-first deployment

Gateway choice:

- **Target:** the lightweight Rust MCP gateway ([mcp-gateway-adr.md](mcp-gateway-adr.md), milestone #77, epic #1191).
- **Interim:** agentgateway (Linux Foundation, Apache-2.0, Rust, built on rmcp) until the Rust gateway passes the live conformance probe (#1173).
- **Enterprise alternative:** Kong AI Gateway (licensed; token exchange with an actor token since AI Gateway 2.3.0).
- **Out:** LiteLLM; its MCP gateway has no token exchange.

The gateway is the policy enforcement point:

- serves RFC 9728 metadata for the public MCP URL;
- validates the caller's access token and applies per-tool policy;
- calls Mint STS (RFC 8693) for a token with `aud` = `qureddy-mcp` and an `act` chain before it forwards the request.

`qureddy-mcp` validates every token itself, so it stays safe with no gateway in front. Authorization
details: [mcp-authorization-adr.md](mcp-authorization-adr.md).

| ID | Requirement | Priority |
| --- | --- | --- |
| GI-01 | Trusted-proxy list for `X-Forwarded-*`; client address taken only from listed proxies | P0 |
| GI-02 | `--public-url` so RFC 9728 metadata and `WWW-Authenticate` name the gateway's URL | P0 |
| GI-03 | Host and Origin allowlists configurable to the gateway's hostnames | P0 |
| GI-04 | Accept gateway-exchanged tokens (`aud` = `qureddy-mcp`); no second inbound exchange | P0 |
| GI-05 | Stateless 2026-07-28 mode with `Mcp-Method` and `Mcp-Name` headers for gateway routing | P1 |
| GI-06 | Reference configs: Rust MCP gateway first; agentgateway (`mcpAuthentication`, `mcpAuthorization`, `backendAuth.oauthTokenExchange` to Mint STS) as interim; Kong last | P1 |
| GI-07 | Long scans run as Tasks, never as one held-open request through the gateway | P0 |

GI-xx are what `qureddy-mcp` needs from any gateway; GW-xx in [mcp-gateway-adr.md](mcp-gateway-adr.md) are the gateway's own requirements.

## 4. Capabilities

Tools are grouped into toolsets. Each scan tool maps to one `qureddy` subcommand.

| Toolset | Tool or surface | Backed by | Default |
| --- | --- | --- | --- |
| network | `scan_tls`, `scan_ssh`, `scan_ike` | `qureddy scan tls` / `ssh` / `ike` | on |
| wallet | `scan_wallet` | `qureddy scan wallet` | off |
| artifact | `scan_dir`, `scan_image` | `qureddy scan dir` / `image` | off, path allowlist required |
| runs | `list_runs`, `get_run` | `--output-dir` manifests | on |
| evidence | Resources `qureddy://runs/{id}/scan.json`, `scan.cdx.json`, `scan.md` | `--output-dir` files | on |
| prompts | `assess_endpoint`, `explain_finding`, `plan_migration` | Server prompts | on |
| ui | Posture viewer | MCP Apps | later |

Every tool returns `qureddy.scan.v1` as `structuredContent` with a generated output schema plus a
short text summary, and carries `readOnlyHint=true`, `openWorldHint=true`,
`destructiveHint=false`.

### 4.1 Tool surface compared

| | QuReddy today (Python, `main`) | QuReddy planned (this ADR, #1109) | Apollo MCP Server `ba435da` | GitHub MCP Server `4a307cb` | Atlassian Rovo MCP |
| --- | --- | --- | --- | --- | --- |
| Tool count | 2: `scan_tls`, `scan_ssh` (`_server.py:51,101`) | 6 scan tools + `list_runs`, `get_run`; resources; 3 prompts | 5 built-in (`execute`, `introspect`, `search`, `validate`, `explorer`) + one per configured GraphQL operation | 166 (`pkg/github/__toolsnaps__/`) | 22 always listed, about 250 more by discovery (Atlassian docs) |
| Selection | Fixed | Toolsets with defaults; artifact tools need a path allowlist | Operation sources and built-in toggles | Toolsets; `default` = context, repos, issues, pull_requests, users, copilot | `discover`, then `executeRead` / `executeWrite` / `executeDestructive` |
| Annotations | None | `readOnlyHint=true`, `openWorldHint=true`, `destructiveHint=false` | Per tool | 74 read-only, 92 write; build fails without `readOnlyHint` | Risk tier in the execute tool name |
| Output | Inlined `asdict`, no schema | `qureddy.scan.v1` structured + text summary + resources | Text + `structuredContent` | Typed output, CSV variants | Product-specific |
| Scopes | None | `qureddy:scan` per tool (authorization ADR) | Per-operation scope groups | Per-tool scope challenge | One OAuth scope per permission group; delete / manage off by default |

Takeaways for QuReddy:

| Pattern | Source | Decision |
| --- | --- | --- |
| One typed tool per backend operation | Apollo | Adopt: one tool per `qureddy` subcommand |
| Toolsets, deliberate annotations, schema snapshots | GitHub | Adopt (#1109, #1113, #1114) |
| Discover plus risk-tiered execute | Atlassian | Not for 8 tools; candidate for the Rust gateway when it fronts many servers, with each tier gated by scope |

### 4.2 Tool catalog, ranked for NIST

Ranking basis, from the primary sources:

| Source | What it sets |
| --- | --- |
| NIST IR 8547 (final, October 2026) §4.1.1, §4.1.2 | Quantum-vulnerable signature and key-establishment algorithms deprecated after 2030, disallowed after 2035 |
| NIST IR 8547 §1, §4 (EO 14412, OMB M-26-15) | High-value assets and high-impact systems: PQC key establishment by 2030-12-31, PQC signatures by 2031-12-31 |
| NIST SP 1800-38B (preliminary draft, December 2023) | Discovery tools detect and report quantum-vulnerable cryptography and feed risk prioritization; a functional test plan sets baseline capabilities |
| CISA, Strategy for Migrating to Automated PQC Discovery and Inventory Tools (August 2024) | Automated discovery and inventory (ACDI) to measure PQC adoption |

Key establishment is the first deadline and the "harvest now, decrypt later" exposure, so tools that find it rank first.

| # | Tool or change | Anchor | Backed by (`0f1b7e8`) | Work | Issue |
| --- | --- | --- | --- | --- | --- |
| 1 | `qureddy_scan_tls` (incl. 14 STARTTLS modes, `core/vocabulary.py` `StartTLSMode`) | IR 8547 key establishment, 2030 | `qureddy scan tls` | MCP wrapper | #1109 |
| 2 | `interpretation` in `scan.json` | SP 1800-38B risk analysis | `posture.py:358` (CBOM and console only) | Small CLI change | #1193 |
| 3 | IR 8547 status on every finding | IR 8547 timeline | `core/crypto_catalog/` | Catalog + output | #1194 |
| 4 | `qureddy_export` format `cbom` (CycloneDX 1.7) | SP 1800-38B inventory; CISA ACDI | `--output-dir` `scan.cdx.json` | Read bundle | #1219 |
| 5 | `qureddy_scan_batch` | CISA ACDI | none | New, as a Task | #1195 |
| 6 | `qureddy_scan_ike` | IR 8547 key establishment (VPN bulk traffic) | `qureddy scan ike` | MCP wrapper | #1109 |
| 7 | `qureddy_scan_ssh` | IR 8547 key establishment and signatures | `qureddy scan ssh` | MCP wrapper | #1109 |
| 8 | `qureddy_compare_runs` | SP 1800-38B roadmap tracking | `core/finding_identity.py` | New | #1196 |
| 9 | `qureddy_get_run`, `qureddy_get_findings`, `qureddy_list_runs` | Evidence retrieval | `--output-dir` bundle, `--min-severity` | Read bundle | #1111 |
| 10 | `qureddy_lookup_algorithm` | IR 8547 replacement table | `core/crypto_catalog/` | Small | #1197 |
| 11 | `qureddy_check_target` | Authorized scope | `core/targets.py` | Small + #1115 | #1198 |
| 12 | `qureddy_capabilities` | SP 1800-38B baseline capabilities | `ScanResult.dependencies` | Small | #1199 |
| 13 | `qureddy_explain_finding` | Remediation guidance | `core/policy.py`, `core/cwe.py` | Small | #1109 |
| 14 | `qureddy_scan_dir`, `qureddy_scan_image` | SP 1800-38B software discovery | `qureddy scan dir` / `image` | Wrapper + #1112 | #1109 |
| 15 | `qureddy_scan_wallet` | Niche for NIST | `qureddy scan wallet` | Wrapper, off by default | #1109 |

NIST submission release: rows 1-7.

```mermaid
flowchart LR
    A(["Agent"]) --> SCAN & FLEET & RUNS & KNOW & SETUP
    subgraph SCAN["Scan: network probes, run as Tasks"]
        s1["#1 scan_tls"]
        s6["#6 scan_ike"]
        s7["#7 scan_ssh"]
        s14["#14 scan_dir / scan_image"]
        s15["#15 scan_wallet"]
    end
    subgraph FLEET["Fleet: new"]
        f5["#5 scan_batch"]
        f8["#8 compare_runs"]
    end
    subgraph RUNS["Runs: read only"]
        r4["#4 get_cbom"]
        r9["#9 get_run, get_findings, list_runs"]
    end
    subgraph KNOW["Knowledge: local"]
        k10["#10 lookup_algorithm"]
        k13["#13 explain_finding"]
    end
    subgraph SETUP["Setup: local"]
        u11["#11 check_target"]
        u12["#12 capabilities"]
    end
```

Rendered: [diagrams/server-tool-catalog.svg](diagrams/server-tool-catalog.svg)

```text
scan (network, Tasks): #1 scan_tls, #6 scan_ike, #7 scan_ssh, #14 scan_dir / scan_image, #15 scan_wallet
fleet (new):           #5 scan_batch, #8 compare_runs
runs (read only):      #4 get_cbom, #9 get_run / get_findings / list_runs
knowledge (local):     #10 lookup_algorithm, #13 explain_finding
setup (local):         #11 check_target, #12 capabilities
```

### 4.3 What a tool returns

JSON, in three layers, plus Tasks and typed errors.

| Layer | Holds | Reason |
| --- | --- | --- |
| `content` (text) | One line: target, readiness, headline, finding count | The model has the answer without parsing |
| `structuredContent` + declared `outputSchema` | Compact summary (below) | Typed for agents, small |
| `resource_link` | Full `scan.json`, `scan.cdx.json`, `scan.md` | The full result is 6 KB for the 2-finding golden (`tests/golden/json.golden`) and grows with findings and evidence; it stays out of the context window unless asked for |
| Task handle | Scans over about 1 s | FR-05 |
| `isError: true` + code | CLI exit 2 (target failed), 3 (local dependency), 4 (usage), 70 (internal) | FR-04; no internal text |

Summary schema (field names from `core/vocabulary.py` and `core/models.py`; values illustrative):

```json
{
  "schema": "qureddy.mcp.scan_summary.v1",
  "run_id": "r_2026-12-12T22-10-04Z_7f3a",
  "target": "tls://example.com:443",
  "readiness": "transitional_hybrid",
  "headline": "Hybrid ML-KEM key exchange negotiated; certificate is classical RSA",
  "recommended_action": "Plan ML-DSA certificate migration",
  "hndl_exposure": "protected",
  "axes": {
    "pqc_support": "hybrid_observed",
    "key_exchange": "hybrid",
    "downgrade_resistance": "acceptable",
    "authentication": "classical",
    "protocol_hygiene": "acceptable"
  },
  "summary": { "finding_count": 2, "highest_severity": "low" },
  "top_findings": [
    {
      "id": "f_...",
      "rule_id": "...",
      "severity": "low",
      "title": "...",
      "algorithm": "RSA",
      "negotiated_group": "X25519MLKEM768",
      "nist_ir_8547": { "status": "quantum_vulnerable", "deprecated_after": 2030, "disallowed_after": 2035, "replacement": "ML-DSA" }
    }
  ],
  "artifacts": {
    "scan_json": "qureddy://runs/r_.../scan.json",
    "cbom": "qureddy://runs/r_.../scan.cdx.json",
    "report_md": "qureddy://runs/r_.../scan.md"
  },
  "trust": "untrusted_target_data"
}
```

Enum values: `readiness` is one of `quantum_vulnerable`, `classically_weak`, `transitional_hybrid`, `quantum_safe`, `unknown`, `not_applicable`; `hndl_exposure` is `protected`, `protected_defeasible`, `at_risk`, `unknown`; `pqc_support` is `hybrid_observed`, `pure_pq_observed`, `classical_only_observed`, `unknown`, `not_testable` (`core/vocabulary.py:32-81`).

### 4.4 Gap: interpretation is not in scan.json

- **Computed:** `ScanInterpretation` (readiness, headline, recommended action, HNDL exposure, hygiene, five axes) in `scanners/common/posture.py:358`.
- **Written:** only to the CBOM (`output/cbom_interpretation.py:17`) and the console.
- **Missing from:** `ScanResult` (`core/models.py:424-431`), which has `schema_version`, `scan`, `target`, `dependencies`, `assets`, `evidence`, `findings`, `summary`.
- **Effect:** a server that runs the CLI cannot build the §4.3 summary until #1193 adds an optional `interpretation` field to `qureddy.scan.v1`.

### 4.5 Execution model: how a tool call runs

> **Superseded 2026-12-13 by [§4.10](#410-scan-path-mcp-calls-quctl-not-qureddy).** `qureddy-mcp` no longer spawns `qureddy`; the child-process rules below now apply to `quctl`'s scan runner.

Decision: `qureddy-mcp` runs the `qureddy` CLI as a child process. It never embeds Python.

| Option | How | Isolation | Verdict |
| --- | --- | --- | --- |
| A. Child process | Rust spawns `qureddy scan … --output-dir <run>` from an argument list | Own process, resource limits, process-tree kill on cancel | v1 |
| B. Embedded Python (PyO3) | Python functions inside the Rust process | A Python crash or hang takes the server down; the interpreter lock serializes scans | Rejected |
| C. Warm Python workers | Long-lived workers over stdio JSON-RPC | Per worker | Only if A's start-up cost breaks the §4.5 budget |
| D. Rust engines | Rewrite scanners | - | Rejected: two engines to keep in step |

Reasons for A:

- The CLI is already the tested contract: exit codes 0/2/3/4/70, the output bundle, and `scripts/validate_output_bundle.py`.
- Scans are already process trees: the Python engine runs `openssl` (`scanners/tls/openssl_probe/executor.py`), `ike-scan` and `cbomkit-theia` through `scanners/common/process.py` (bounded output, tree kill at `:91`, `run_bounded` at `:171`).
- The model never picks an executable or a path (#1110).

Start-up cost is not measured yet (no Python 3.14 in the review environment). Budget: under 500 ms
from spawn to first probe; measure with `time qureddy --version` on the release image.

```mermaid
sequenceDiagram
    participant G as gateway
    participant Q as qureddy-mcp (Rust)
    participant S as scan files
    participant P as qureddy CLI (Python)
    participant O as openssl / ike-scan / theia
    G->>Q: tools/call qureddy_scan_tls {target, sni, starttls}
    Q->>Q: validate arguments, check_target, budget, reuse window
    Q->>S: create scan dir scans/scan_id (TTL, encrypted at rest)
    Q->>P: spawn argv qureddy scan tls host:443 --sni ... --output-dir scans/scan_id (no token, rlimits)
    P->>O: child processes, bounded, killed as a tree
    P->>S: scan.json, scan.jsonl, scan.cdx.json, scan.md, cbom.md, scan.rich.txt, manifest.json
    P-->>Q: exit code
    Q->>S: verify manifest hashes, mark complete
    Q-->>Q: optional publish: CBOM to CBOMkit, nuclei JSONL to DefectDojo
    Q-->>G: summary + resource_link to run files
```

Rendered: [diagrams/server-execution-model.svg](diagrams/server-execution-model.svg)

```text
tools/call -> validate + guard -> create run dir -> spawn qureddy CLI (argv, no token) -> CLI writes 7 files
-> server verifies manifest hashes -> optional publish (CBOMkit, DefectDojo) -> summary + links returned
read tools -> this scan's files (until TTL), CBOMkit for inventory and history
```

Where logic lives:

| Layer | Owns |
| --- | --- |
| Rust `qureddy-mcp` | Transport, auth, argument validation, target guard, budgets, runner, manifest check, sanitizing, serving run files |
| Python CLI | Scanning, verdicts, IR 8547 status, inventory, prioritization, comparison, policy evaluation (one implementation for CLI users and agents, #1218) |
| Scan files | `scans/<scan_id>/` with the seven bundle files, encrypted at rest, deleted after a TTL; a scan counts only after its `manifest.json` hashes verify. QuReddy keeps no database and no run history |

### 4.6 Full tool catalog and CLI parameter mapping

| Family | Tool | Backed by | Scope | Status | Issue |
| --- | --- | --- | --- | --- | --- |
| Discover | `qureddy_scan_tls` | `qureddy scan tls` | `qureddy:scan` | CLI exists | #1109 |
| Discover | `qureddy_scan_ssh` | `qureddy scan ssh` | `qureddy:scan` | CLI exists | #1109 |
| Discover | `qureddy_scan_ike` | `qureddy scan ike` | `qureddy:scan` | CLI exists | #1109 |
| Discover | `qureddy_scan_wallet` | `qureddy scan wallet` | `qureddy:scan` | CLI exists, off by default | #1109 |
| Discover | `qureddy_scan_dir`, `qureddy_scan_image` | `qureddy scan dir` / `image` (cbomkit-theia) | `qureddy:local` | CLI exists, allowlisted paths | #1112 |
| Discover | `qureddy_scan_batch` | fan-out of the above | `qureddy:batch` | Planned | #1195 |
| Discover | `qureddy_scan_certificate`, `qureddy_scan_ssh_keys`, `qureddy_import_inventory` | `SourceKind` `CERTIFICATE`, `SSH_PUBLIC_KEY`, `SSH_CONFIG`, `STATIC_INVENTORY` (`core/contracts.py`) | `qureddy:scan` | New | #1222 |
| Inventory | `qureddy_get_inventory` | CBOMkit `GET /api/v1/cbom/{project}`, `/last/{n}` | `qureddy:read` | New | #1225 |
| Inventory | `qureddy_get_run` | this scan's files until TTL (also the polling target for slow scans) | `qureddy:read` | Planned | #1111 |
| Inventory | `qureddy_get_findings` | this scan's files, paged, `min_severity` | `qureddy:read` | Planned | #1111 |
| Inventory | `qureddy_compare_runs` | two CBOMs (local or from CBOMkit), `qureddy compare` | `qureddy:read` | Later | #1196, #1218 |
| Publish | `qureddy_publish_cbom` | optional export to the CBOMkit fork, `POST /api/v1/cbom/{project}` (BQP Postgres is the store, §4.11) | `qureddy:publish` | New | #1225 |
| Publish | `qureddy_publish_findings` | optional export to DefectDojo, `POST /api/v2/import-scan/` (`scan_type=Nuclei Scan`) | `qureddy:publish` | New | #1226 |
| Export | `qureddy_export` | bundle files: `json`, `nuclei_jsonl` (`output/jsonl.py:3`), `cbom`, `markdown`; `sarif` later | `qureddy:read` | New | #1219 |
| Export | `qureddy_export_evidence` | signed bundle | `qureddy:evidence` | New | #1220 |
| Decide | `qureddy_prioritize` | `qureddy prioritize` | `qureddy:read` | New | #1218 |
| Decide | `qureddy_explain_finding` | `core/policy.py`, `core/cwe.py` | `qureddy:read` | Planned | #1109 |
| Decide | `qureddy_lookup_algorithm` | `core/crypto_catalog/` | none | Planned | #1197 |
| Decide | `qureddy_evaluate_policy` | CBOMkit compliance API (`POST /api/v1/compliance/check`, OPA) first; own packs if needed | `qureddy:read` | New | #1221 |
| Remediate | `qureddy_list_packs`, `qureddy_get_remediation`, `qureddy_plan_migration`, `qureddy_verify_remediation` | remediation packs (§4.7) | `qureddy:read`; verify needs `qureddy:scan` | New | #1223 |
| Guard | `qureddy_check_target` | `core/targets.py` + allowlist | none | Planned | #1198 |
| Guard | `qureddy_capabilities` | dependency checks, `--version` | none | Planned | #1199 |

`get_cbom` and `get_nuclei` are `qureddy_export` formats, not separate tools. `list_runs` is dropped for v1: QuReddy keeps no run history.

Tool groups (toolsets). Names follow `qureddy_<verb>_<object>`; the verb names the group, so an agent and
a gateway policy can tell a tool's group and risk from its name.

| Toolset | Verb prefix | Tools | Default | Network | Scope |
| --- | --- | --- | --- | --- | --- |
| `scan` | `qureddy_scan_` | `scan_tls`, `scan_ssh`, `scan_ike`, `scan_batch`, `scan_certificate`, `scan_ssh_keys` | On | Probes targets | `qureddy:scan`, `qureddy:batch` |
| `scan_local` | `qureddy_scan_` | `scan_dir`, `scan_image`, `scan_wallet` | Off | Local files, registry, chain data | `qureddy:local` |
| `read` | `qureddy_get_` | `get_run`, `get_findings`, `get_inventory` | On | No (CBOMkit for inventory) | `qureddy:read` |
| `analyze` | various | `prioritize`, `compare_runs`, `explain_finding`, `lookup_algorithm`, `evaluate_policy` | On | No | `qureddy:read` |
| `publish` | `qureddy_publish_`, `qureddy_export` | `export`, `export_evidence`, `publish_cbom`, `publish_findings` | Off | Internal sinks only | `qureddy:publish`, `qureddy:evidence` |
| `remediate` | various | `list_packs`, `get_remediation`, `plan_migration`, `verify_remediation` | Off | Verify re-scans | `qureddy:read`, `qureddy:scan` |
| `guard` | various | `check_target`, `capabilities`, `import_inventory` | On | DNS lookup only | none / `qureddy:scan` |

The operator enables toolsets; `tools/list` returns only enabled ones. The NIST release enables `scan`,
`read`, `analyze` and `guard`.

CLI parameter mapping (`cli/_options.py`, `cli/wallet.py`, `cli/artifact.py` at `0f1b7e8`):

| CLI option | Commands | MCP parameter | Exposed | Reason |
| --- | --- | --- | --- | --- |
| target argument | all | `target` | Yes | |
| `--sni` | tls | `sni` | Yes | Name-based virtual hosts |
| `--starttls` (14 `StartTLSMode` values) | tls | `starttls` | Yes | Mail, directory and database ports |
| `--timeout` (max 300 s) | tls, ssh, ike, dir, image | `timeout_seconds` | Yes, max 60 | Long work runs as a Task |
| `--retries` (max 3), `--retry-delay` (max 10 s), `--retry-on` | tls | `retry {attempts, delay_seconds, on}` | Yes | `on`: the four `RETRYABLE_CATEGORIES` in `core/retry.py` |
| `--skip-legacy-openssl` | tls | `legacy_ciphers` (default true) | Yes | OpenSSL 1.0.2u weak-cipher lane |
| `--nat-t` | ike | `nat_t` | Yes | |
| `--source-port` | ike | - | No | Binding UDP 500 needs privilege; operator setting |
| `--openssl`, `--ike-scan` | tls, ike | - | No | The model never selects an executable (#1110) |
| `--type` (bitcoin, litecoin, ethereum) | wallet | `chain` | Yes | |
| directory or OCI reference | dir, image | `reference` | Yes, allowlisted | #1112 |
| `--format`, `--output`, `--output-dir`, `--compact` | all | - | No | The server always writes the full bundle; `qureddy_export` chooses formats |
| `--deterministic` | cbom | `deterministic` on `qureddy_export` | Yes | Stable CBOM digest for evidence |
| `--min-severity` | rich | `min_severity` on `qureddy_get_findings` | Yes | |
| `-v`, `--json-logs`, `--log`, `-q` | all | - | No | Server logging |
| `--version` | all | `qureddy_capabilities` | Yes | |

### 4.7 Remediation extension packs

Remediation depends on the platform: one finding (classical-only key exchange) has a different fix in
nginx, AWS ALB, OpenSSH or strongSwan. Fixes ship as signed, versioned data packs, outside the engine.

```text
packs/remediation-nginx/
  pack.yaml        name, version, signer, platforms, rule_ids covered
  rules/*.yaml     per rule_id: change, preconditions, verification, rollback, references
  tests/           fixture finding -> expected output
```

| Tool | Does | Network |
| --- | --- | --- |
| `qureddy_list_packs` | Installed packs, versions, signers, platforms | No |
| `qureddy_get_remediation` | Change, preconditions, verification, rollback, references for one finding and platform | No |
| `qureddy_plan_migration` | Change plan ordered by `qureddy_prioritize`, grouped by platform and owner | No |
| `qureddy_verify_remediation` | Re-scan and compare: did the fix land, did anything regress | Yes |

Rules:

- QuReddy never changes customer systems. It produces the plan and the proof; other MCP servers (ticketing, source control, configuration management) carry out changes under the customer's controls.
- Packs are signed and pinned by version; an unsigned or unknown pack does not load.
- The pack format is open: BreachSAFE ships nginx, Apache, HAProxy, OpenSSH, strongSwan, AWS ALB, Cloudflare, Azure Front Door; customers add their own.
- Loop: discover, inventory, prioritize, plan, verify, evidence.

Tracking: #1223.

### 4.8 Storage: CBOMkit, DefectDojo, OpenBao (no QuReddy database)

> **Superseded 2026-12-13 by [§4.11](#411-platform-roles-and-storage).** BQP Postgres holds runs, findings and the graph; evidence goes to encrypted object storage; OpenBao holds keys and credentials; DefectDojo and CBOMkit are optional.

QuReddy keeps no database. Each scan writes files; history and inventory live in systems built for them.

| Data | Lives in | How it gets there | Evidence |
| --- | --- | --- | --- |
| Scan files (seven-file bundle) | Local `scans/<scan_id>/`, encrypted at rest, deleted after a TTL | CLI `--output-dir` | §4.5 |
| CBOMs: inventory, history, search, dashboard | BreachSAFE CBOMkit fork (`breachsafe-cbom-kit-viewer`) PostgreSQL: raw CBOMs append-only (`cbom` schema) plus derived `portfolio` tables | `qureddy_publish_cbom`: `POST /api/v1/cbom/{projectIdentifier}`, `projectIdentifier` = IT asset key | Fork `4b98de2` `StoreCBOMCommandHandler.java:69-72` deletes the previous CBOM today; append-only change required |
| Evidence: last N runs per IT asset | OpenBao KV v2: namespace = tenant, mount = project, key = IT asset, version = run, `runs/<id>` = run manifest | epack per run, CAS write | [How to run the OpenBao evidence store](../how-to/openbao-evidence-store.md) |
| Findings: defects, dedup, SLAs, tickets | DefectDojo | `qureddy_publish_findings`: `POST /api/v2/import-scan/`, `scan_type=Nuclei Scan`, from `scan.jsonl` | `output/jsonl.py:3`; DefectDojo Nuclei parser reads JSON array or JSON Lines |
| Keys, signing, credentials | OpenBao | Transit `encrypt` / `datakey` for files at rest, transit `sign` for evidence, KV for CBOMkit and DefectDojo credentials | OpenBao transit docs |

Output formats and where each goes:

| Format | File | Role | Consumer |
| --- | --- | --- | --- |
| JSON | `scan.json` | Canonical structure (`qureddy.scan.v1`); every other format is projected from it | Agents (`structuredContent` is built from it), `qureddy_export` |
| JSONL | `scan.jsonl` | Nuclei/Osmedeus-compatible finding records plus a summary line | DefectDojo (`Nuclei Scan`), Osmedeus |
| CycloneDX 1.7 | `scan.cdx.json` | Crypto inventory (CBOM) | CBOMkit, auditors |
| Markdown | `scan.md`, `cbom.md` | Human and retrieval-friendly views | People, RAG |
| Rich text | `scan.rich.txt` | Terminal report | People |

Rules:

- OpenBao holds keys and small signed evidence packs, not the dashboard. One pack per IT asset per run (about 5 KB gzipped for TLS); packs over 900 KB go to object storage and KV keeps a pointer (Raft `max_entry_size` is 1 MiB). Dashboards, search and trends read the fork's PostgreSQL.
- OpenBao limits for this role (no FIPS-validated upstream release found, no cross-cluster DR replication, not write-once, epack CLI cannot sign with a transit-held key): see [Limitations and blockers](../how-to/openbao-evidence-store.md#limitations-and-blockers). Federal CUI is blocked until FIPS and in-OpenBao signing are resolved.
- Evidence store options compared in [Evidence store: OpenBao KV vs Postgres](../explanation/openbao-vs-postgres-evidence.md): the Postgres design is tested (13 of 13 checks) and recommended for production and federal; the OpenBao design is not yet tested. Decision pending.
- The IT asset key is one string everywhere: the KV path, the fork's `projectIdentifier`, and `portfolio.asset`. It is built only by `asset_key()` in `core/targets.py`.
- Fork history follows CycloneDX 1.7: a new `serialNumber` appends; the same `serialNumber` with a higher `version` replaces; a stale version is rejected.
- CBOMkit's API has no authentication (no OIDC or security dependency; `application.properties` sets CORS only). It runs on the internal network, mTLS, reachable only from `qureddy-mcp`.
- Publishing is per call (`publish: true`) or an operator default; a failed publish is reported in the result, never silent.
- A QuReddy-owned database (Postgres, row-level security per tenant) is reconsidered only if CBOMkit and DefectDojo cannot meet tenancy (#1210) or retention (#1211). Decision record: #1224.

### 4.9 How sensitive scan output is

What the bundle holds (fields from `tests/golden/json.golden`):

| Field | Example content | Sensitivity |
| --- | --- | --- |
| `target.host` | Hostname or IP | Low for internet-facing targets; confidential for internal names and addresses (network map) |
| `findings[]`, `assets[]` (protocol, cipher, key size, readiness) | "TLS 1.0 enabled", "RSA-2048 certificate" | Moderate: a list of weak points, like a vulnerability scan |
| `evidence[].public_key`, `server_version`, `cipher_suite` | Public key, server banner | Low for public endpoints (anyone can collect it); moderate for internal |
| `evidence[].probe_result.stdout_excerpt`, `command.args` | Raw OpenSSL output, the command line (`command.redacted` flag) | Moderate: may carry internal names |
| `dependencies[].path`, `command.executable` | Scanner host paths | Low: scanner environment details |
| Directory and image scans (cbomkit-theia) | Paths to key and certificate files | Confidential: where private keys sit |
| Aggregated inventory (CBOMkit, DefectDojo) | Every asset's crypto posture | Confidential: an organization-wide map of quantum-vulnerable systems |

No secrets by design: no credentials, no private keys, no tokens enter the bundle (SR-08).

Handling, matching the default in cloud security posture tools (AWS Inspector, Google Security Command
Center and Microsoft Defender for Cloud encrypt findings at rest by default, with customer-managed keys as
an option):

- encrypted at rest with an OpenBao transit key by default;
- customer-managed key in the customer's own OpenBao as the option;
- access per tenant;
- TTL on local scan files;
- retention set in CBOMkit and DefectDojo (#1211).

### 4.10 Scan path: MCP calls quctl, not qureddy

Decision (2026-12-13): `qureddy-mcp` never runs `qureddy` and never touches Postgres. Scans go through `quctl`, which already wraps the CLI (`BreachSAFE/quctl` `internal/scan/runner.go:93`: timeout, 4 MiB output cap, saved stdout and stderr).

```text
A  agent ─► mcp-1..n ─► quctl-1..n ─► qureddy ─► bundle ─► Postgres / graph / evidence
                                                   any instance can read any run
B  agent ─► mcp-1..n ─► qureddy ─► bundle on that MCP host's disk (TTL)
                                     only that instance has the run
```

| Criterion | Weight | A: MCP → quctl → qureddy | B: MCP → qureddy |
| --- | ---: | --- | --- |
| Many MCP instances behind a load balancer | 20 | 5: run state in Postgres, any instance answers `get_run` | 1: run on one host's disk; sticky sessions or shared disk (#1118) |
| Results feed graph, console and evidence | 20 | 5: ingest, graph derive and signing in one path | 1: second write path |
| One scan wrapper | 15 | 5: `quctl` runner exists | 2: second wrapper in Rust (#1110) |
| Tenancy and authorization | 15 | 5: RLS, scope and allowlist in the core | 3: re-implemented in MCP |
| Latency of one answer | 10 | 4: one DB write against a scan of seconds | 5 |
| Works with no platform (OSS, laptop, stdio) | 10 | 3: needs `quctl scan --no-ingest` | 5 |
| Moving parts per MCP host | 10 | 3 | 3 |
| **Weighted total** | 100 | **91** | **48** |

Steelman for B: one user, one laptop, no database, wants an answer now. A covers that with an ingest-optional `quctl` mode, so B adds a second code path for no unique outcome.

Deployments:

| Mode | Path |
| --- | --- |
| Hosted, many MCP and many quctl | `mcp-n` → `quctld serve` API (on-behalf-of token) → job queue → `quctld worker` → `qureddy` → Postgres |
| Single node, on-prem | `mcp` → `quctl scan` + `quctl ingest` (subprocess) |
| Laptop, OSS, no database | `mcp` → `quctl scan --no-ingest` → bundle returned inline |

Consequences: #1110 (argv builder) and #1112 (resource resolver) move out of the MCP server; #1118 (async lifecycle) uses the job queue and Postgres run state; #1249 becomes MCP → BFF → worker; `quctl` #93 gains `--no-ingest`.

### 4.11 Platform roles and storage

Everything runs in the `quctl` module, kubectl style (BreachSAFE/quctl#112, decision 0006 in BreachSAFE/quctl#123): `quctld serve` (API server for the console and MCP servers), `quctld worker` (jobs and providers) and the `quctl` client CLI, all over one internal core. `qureddy-mcp` calls `quctld serve` or, on a laptop, `quctl --direct`. Core language: BreachSAFE/quctl#113.

```text
people ─► console ─► quctld serve (ConnectRPC) ──┐
agents ─► qureddy-mcp ─► quctld serve API ────────┤
ops/CI ─► quctl (client CLI, or --direct) ─────────┼─► shared core (internal/):
schedules ─► quctld worker ───────────────────────┘     ingest · reporting · graph · evidence · ports · tenancy
                                                          │
                     Postgres (qureddy, qureddy_graph) · OpenBao (transit, credentials) · object storage (evidence)
```

| Role | Owns | Does not own |
| --- | --- | --- |
| `qureddy` CLI | scanning, verdicts, the output bundle | storage |
| `quctl` | client CLI (kubectl style) and `--direct` mode for CI and laptops | serving HTTP |
| `quctld worker` | long jobs: scan → ingest → graph derive → metrics refresh → evidence write and sign | user sessions |
| `quctld serve` | reads for the console, API for agents, auth, tenant per request | scanning |
| `qureddy-mcp` | MCP transport, tool schemas, OAuth resource server, sanitizing results | scans, SQL, files |

Storage: BQP Postgres (`database/qureddy_platform.sql`) holds runs, observations, findings and the graph; evidence packs live in encrypted object storage with metadata in `evidence_pack`; OpenBao holds transit keys and service credentials; DefectDojo and the CBOMkit fork are optional exports. Tracking: `BreachSAFE/quctl` milestone 7 (graph, evidence, identity) and milestone 4 (`quctld` server + `quctl` client); gap analysis #1261.

## 5. Functional requirements

| ID | Requirement | Priority | Acceptance |
| --- | --- | --- | --- |
| FR-01 | Serve MCP over stdio and Streamable HTTP from one binary | P0 | Same tool list on both transports |
| FR-02 | Speak MCP 2026-07-28 (stateless) and 2025-11-25 | P0 | Official conformance suite passes both revisions, failures baselined |
| FR-03 | Each scan tool runs its `qureddy` subcommand with `--format json --compact` | P0 | Output parses as `qureddy.scan.v1` |
| FR-04 | Map CLI exit codes 0, 2, 3, 4, 70 to distinct tool errors | P0 | One test per code with a stub CLI |
| FR-05 | Run scans longer than 1 s as Tasks, with progress and cancellation | P0 | Cancel kills the child process within 1 s |
| FR-06 | Cap timeout and concurrency per server | P0 | Requests over the cap are clamped or queued |
| FR-07 | Toolset and tool allowlists from flags and environment | P1 | Disabled tools are absent from `tools/list` |
| FR-08 | Keep every run under `--output-dir` and expose it as resources | P1 | `get_run` returns the manifest; resources resolve |
| FR-09 | Return a text summary beside structured output | P1 | Summary names target, posture verdict, finding count |
| FR-10 | Deterministic tool ordering and stable schemas | P1 | Schema snapshot tests unchanged across builds |
| FR-11 | Health and readiness endpoints in HTTP mode | P2 | `/healthz`, `/readyz` |
| FR-12 | Posture viewer as an MCP App | P2 | Renders one run's scan JSON and CBOM |

## 6. Security and authorization requirements

The user's broad token stops at `qureddy-mcp`. Downstream calls carry a token scoped to one
audience that names both the user (`sub`) and this server (`act`).

| ID | Requirement | Priority | Basis |
| --- | --- | --- | --- |
| SR-01 | stdio mode reads credentials only from the environment | P0 | MCP authorization spec, stdio rule |
| SR-02 | HTTP mode publishes RFC 9728 protected-resource metadata and answers `401` with `WWW-Authenticate` | P0 | MCP authorization spec |
| SR-03 | Reject tokens whose `aud` is not this server; check `iss`, `exp`, `nbf` | P0 | MCP spec forbids token passthrough |
| SR-04 | Call downstream APIs only with RFC 8693 delegated tokens: `sub` = user, `act` = `qureddy-mcp`, one `aud` | P0 | NIST agent identity tenets 01 to 04 |
| SR-05 | Mint STS accepts ID-JAG assertions through the `jwt-bearer` grant with audience, `jti` replay, and injection checks | P1 | IETF ID-JAG draft-06; NIST SP 800-63C-4 FAL2 |
| SR-06 | Validate `Host` and `Origin` on every HTTP request; loopback allowlist by default | P0 | MCP transport spec; rmcp GHSA-89vp-x53w-74fx |
| SR-07 | Run every scan with `QUREDDY_BLOCK_INTERNAL_TARGETS=1` unless `--allow-internal` is set | P0 | SSRF guard |
| SR-08 | Scan targets receive no user token | P0 | Least privilege |
| SR-09 | Log `sub`, `act`, tool, target, and verdict for every call; tokens are never logged | P0 | NIST tenet 10, immutable evidence |
| SR-10 | Support DPoP-bound tokens for HTTP clients that send them | P2 | RFC 9449 via `sts-dpop` |
| SR-11 | API keys exist only behind a dev feature flag and are absent from release builds | P1 | NIST tenet 04: no static reusable secrets |

| Option | Hop | Verdict |
| --- | --- | --- |
| ID-JAG | Client to `qureddy-mcp` | Add for enterprise SSO |
| Authorization code + PKCE | Client to `qureddy-mcp` | Use |
| RFC 8693 delegation | `qureddy-mcp` to API | Use |
| RFC 8693 impersonation | `qureddy-mcp` to API | Avoid: hides the agent |
| Client credentials | CI to `qureddy-mcp` | Use |
| stdio, environment credentials | Local | Use |
| API key | Any | Dev builds only |
| Token passthrough | `qureddy-mcp` to API | Never |

## 7. NIST alignment

| NIST source | Requirement | Where it lands | Status |
| --- | --- | --- | --- |
| NCCoE agent identity design tenets | Distinct agent identity; delegation only narrows; JIT audience-specific grants; no static reusable secrets | SR-04, SR-09, SR-11 | Mint STS emits `act`; server side to add |
| SP 800-63C-4 | Assertions audience-restricted, replay- and injection-protected | SR-05 | To add |
| SP 800-207 | Per-session access, least privilege, no carry-over between resources | SR-03, SR-04 | To add |
| IR 8547 (final, Oct 27 2026) | Quantum-vulnerable public-key crypto deprecated after 2030, disallowed after 2035; ML-KEM-768 default | Hybrid X25519MLKEM768 on HTTP; ML-DSA token signing | Mint STS has ML-DSA paths; RS256 and ES256 remain |
| FIPS 140-3 | Validated crypto module | `aws-lc-rs` `fips` feature | Flag off today |
| SP 800-218 SSDF | Provenance and SBOM per release | CycloneDX SBOM in CI | To add |

## 8. Quality gates

| Gate | Tool | When |
| --- | --- | --- |
| MCP conformance, both revisions | `@modelcontextprotocol/conformance` | PRs touching transport or handlers; release |
| stdout purity | Integration test spawning the binary | PR |
| Tool schema snapshots | `insta` | PR |
| Exit-code matrix | Stub `qureddy` on `PATH` | PR |
| Auth negative tests | Wrong `aud`, expired token, replayed `jti`, bad `Origin` | PR |
| Dependency policy | `cargo-deny`, `cargo-audit` | PR and nightly |
| SBOM | `cargo-cyclonedx` | Release |
| FIPS build | `aws-lc-rs` with `fips` | Release |
| Dogfood scan | `qureddy scan tls` against the HTTP endpoint | Release |
| Signed artifacts | Signed binaries and container per target | Release |

Release targets: Linux x86_64 and arm64 (gnu and musl), macOS arm64 and x86_64, Windows x86_64 and
arm64 (MSVC).

## 9. Roadmap

| Phase | Scope | Gate |
| --- | --- | --- |
| 0 Foundation | Retire the Python server; stdio with `scan_tls`, `scan_ssh`, `scan_ike`; stdout, exit-code, and schema tests | Conformance green |
| 1 Server | Tasks, toolsets, runs as resources, HTTP with Host and Origin checks, auth layer | Auth negative tests green |
| 2 Trust | RFC 8693 downstream calls, ID-JAG in Mint STS, FIPS build, SBOM, hybrid PQ TLS | Dogfood scan clean |
| 3 NIST | License decision for a CRADA build, letter of interest, MCP App viewer | Submission |

## 10. Alternatives considered

| Alternative | Outcome | Reason |
| --- | --- | --- |
| Keep the Python server | Rejected | Gaps listed in section 2; second auth model to maintain |
| Go with the official `go-sdk` | Rejected | Leaner dependency graph and native FIPS module, but no Tasks extension in the official SDK and no code reuse with Mint STS |
| Port the scanners to Rust | Deferred | Duplicates classification logic; scanners already depend on external OpenSSL and `ike-scan` processes |
| Embed Python in the Rust binary | Rejected | Keeps Python packaging problems and loses process isolation per scan |
| API-key auth for remote use | Rejected | Conflicts with NIST tenet 04 |

## 11. Consequences

- The minimal server profile pulls about 134 crates; OpenTelemetry and JWT auth sit behind Cargo
  features (about 178 and 223 crates). `cargo-deny`, `cargo-audit`, and a per-release SBOM are
  required gates.
- Mint STS needs a `jwt-bearer` grant handler for ID-JAG.
- `jsonwebtoken` versions must be aligned across Mint STS (10.x) and the server.
- The PolyForm-Noncommercial-1.0.0 license needs review for an NCCoE CRADA build before the
  letter of interest.

## 12. References

- [NIST IR 8547 (final, October 2026)](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- [NIST SP 1800-38B preliminary draft](https://www.nccoe.nist.gov/sites/default/files/2023-12/pqc-migration-nist-sp-1800-38b-preliminary-draft.pdf)
- [CISA ACDI strategy (August 2024)](https://cisa.gov/sites/default/files/2024-09/Strategy-for-Migrating-to-Automated-PQC-Discovery-and-Inventory-Tools.pdf)
- [Gateway ADR](mcp-gateway-adr.md): lightweight Rust MCP gateway, best-of-breed sources, 11-stage pipeline, rollout from agentgateway (milestone #77, epic #1191)
- [Authorization ADR](mcp-authorization-adr.md): every leg with diagrams (§3), requirements SR/AS (§4), audit of the current Python `qureddy.mcp` (§6), Apollo and GitHub MCP Server audits and the patterns we copy (§7), gaps CX-01 to CX-12 (§8)
- [MCP authorization security considerations (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)
- [MCP security best practices: token passthrough](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices)
- [modelcontextprotocol/rust-sdk](https://github.com/modelcontextprotocol/rust-sdk)
- [apollographql/apollo-mcp-server](https://github.com/apollographql/apollo-mcp-server)
- [github/github-mcp-server](https://github.com/github/github-mcp-server)
- [rmcp DNS rebinding advisory GHSA-89vp-x53w-74fx](https://osv.dev/vulnerability/GHSA-89vp-x53w-74fx)
- [RFC 8693 OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693)
- [IETF ID-JAG draft-06](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.txt)
- [NCCoE agent identity design tenets](https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems)
- [NIST SP 800-63C-4 federation assurance levels](https://pages.nist.gov/800-63-4/sp800-63c/fal)
- [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- [NCCoE Migration to Post-Quantum Cryptography](https://www.nccoe.nist.gov/pqc)

Diagram check: every `mermaid` block here parses with `@mermaid-js/mermaid-cli` 11; rendered copies live in [`diagrams/`](diagrams/) for viewers without mermaid. Regenerate with `npx -y @mermaid-js/mermaid-cli@11 -i <block>.mmd -o diagrams/<name>.svg`.
