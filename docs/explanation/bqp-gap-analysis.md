<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# BQP gap analysis: what exists vs the crypto posture console design

The [crypto posture console](crypto-posture-console.md) design (2026-12-13) was drawn before checking the BreachSAFE Quantum Platform. BQP already holds most of the data model. This page maps each capability to keep, add, or swap, so the console builds on BQP instead of beside it.

Evidence read on 2026-12-13:

- `BreachSAFE/quantum-safe-platform` `main` `42de356`: `database/qureddy_platform.sql` (31 tables in `qureddy`, views and functions in `qureddy_api` and `qureddy_private`); open PR #138 (`codex/frontend-architecture-p0-snapshots`); `docs/decisions/0003-frontend-dependency-set.md`.
- `BreachSAFE/quctl` `3302951`: Go CLI with `scan`, `ingest`, `query`, `version` (`cmd/quctl/commands/root.go:23-29`), no HTTP server.

## Contents

1. [Architecture after the swap](#architecture-after-the-swap)
2. [Capability map](#capability-map)
3. [Evidence storage decision](#evidence-storage-decision)
4. [Changes to filed issues](#changes-to-filed-issues)
5. [Build order](#build-order)

## Architecture after the swap

```text
 qureddy scan ──► bundle (scan.json, scan.cdx.json, scan.jsonl, certificate.pem)
                     │
 qureddy-mcp ────────┤  scan tool calls quctl ingest (one ingest path)
 quctl CLI ──────────┤
                     ▼
        quctl internal/ingest  ──►  Postgres qureddy.*  (tenant RLS, append-only runs)
                                       │      └─ qureddy_graph (new: nodes, edges, views)
                                       │
        object storage (encrypted) ◄───┘ evidence_pack.storage_uri
        OpenBao transit ─────────────── key_version (keys only)

 Browser (React) ──HTTPS──► Go BFF (new; reuses internal/reporting + internal/query) ──► Postgres
 Metabase (Reports tab) ──► qureddy_api views
 DefectDojo (optional) ◄── scan.jsonl export
```

Boundaries kept from `quctl/CLAUDE.md`: the browser never calls `quctl` or Postgres; a BFF reuses the typed Go packages and does not shell out to `quctl`.

## Capability map

| # | Capability | BQP today | Console design | Verdict |
| --- | --- | --- | --- | --- |
| 1 | Tenancy, roles, RLS | `tenant`, `project`, `principal`, `role`, `role_binding`; `qureddy_private.current_tenant_id` | RLS, OpenBao namespaces | Keep BQP |
| 2 | Ingest | `quctl ingest` on `scan.json`; `RunCBOM` reads CycloneDX crypto and vulnerabilities (`internal/ingest/ingest.go:95`, `:193`) | new ingest inside MCP (#1249) | Swap: MCP calls `quctl ingest` |
| 3 | CBOM history | `scan_run`, `artifact_content`, `artifact_link`, `crypto_observation` per run | CBOMkit fork made append-only (#1260) | Swap: BQP is the store; the fork is a viewer |
| 4 | IT asset identity | `asset.canonical_key`, `asset_alias` | `asset_key()` | Keep; align the key format |
| 5 | Crypto inventory | `crypto_observation` (protocol, algorithm, primitive, NIST level, `crypto_json`) | `kg.node` | Keep; node source |
| 6 | Graph edges | none (flat rows) | `kg.edge`, `kg.v1_*` | Add `qureddy_graph`, derived from observations; port `scripts/kg_prototype.py` to Go in `quctl` |
| 7 | Findings, dedup, state | `finding_identity`, `finding_observation`, `finding_current` | DefectDojo | Swap: BQP is the findings core; DefectDojo is an optional export |
| 8 | Owners, assignment | `asset_owner`, `finding_assignment` | `qureddy:owner` (#1252) | Already built |
| 9 | Migration plans | `migration_plan`, `migration_item` | remediation packs, plans | Keep; packs feed these rows |
| 10 | Framework progress | `control`, `finding_control_mapping` | posture framework bars | Keep |
| 11 | Evidence packs | `evidence_pack` (`storage_uri`, `signature`), `evidence_pack_item`; schema line 9: raw evidence in encrypted object storage | OpenBao KV per asset | Conflict; see below |
| 12 | Retention | `retention_policy`, `legal_hold` | OpenBao `max_versions=10` | Keep BQP (covers #1211) |
| 13 | Audit | `audit_event`, `qureddy_private.reject_mutation` | none | Keep |
| 14 | Read API | build-time snapshots via `quctl query` (`frontend/scripts/refresh-*.mjs`); decision 0003 records zero network calls | PostgREST (dropped) | Swap: Go BFF (BreachSAFE/quctl milestone 4) |
| 15 | Front end | React 19, ECharts 6; decision 0003 picks TanStack Table/Virtual/Query, zod, react-hook-form | same plus Sigma.js | Keep; amend 0003 for Sigma.js and graphology |
| 16 | AI | `llm_interaction`, Qu pane | none | Keep |

## Evidence storage decision

Recommendation: keep BQP's design.

| | BQP: object storage + Postgres metadata | Console design: OpenBao KV |
| --- | --- | --- |
| Pack size | unbounded | 1 MiB Raft entry; spill needed above ~900 KB |
| Versions per asset | rows per run, retention policy and legal hold | `max_versions=10` |
| Keys | OpenBao transit, `key_version` rows | OpenBao |
| Auditor download | BFF verifies signature and hash, then streams | backend reads KV, verifies, streams |
| Already in schema | yes | no |

OpenBao stays the key service. The OpenBao KV runbook on PR #1175 becomes the record of the rejected option.

## Changes to filed issues

Done 2026-12-13:

- [x] #1249 rescoped: MCP → BFF service API → job queue → `quctl` worker (ADR §4.10)
- [x] #1252 closed: covered by `asset_owner`
- [x] #1253 closed: Go BFF tracked in BreachSAFE/quctl milestone 4 and BreachSAFE/quantum-safe-platform milestone 16
- [x] #1260 closed: BQP holds history
- [x] #1226, #1259 marked optional exports
- [x] #1224 updated: BQP Postgres + encrypted object storage + OpenBao keys
- [x] #1251 rescoped to the CBOM side; graph derivation is BreachSAFE/quctl#98
- [x] Milestone 79 renamed "CBOM signals for the graph + demo data"; graph code in BreachSAFE/quctl milestone 7
- [x] Sigma.js amendment to decision 0003 filed as BreachSAFE/quantum-safe-platform#325

## Build order

1. Review and merge `quantum-safe-platform` PR #138 (real snapshots in CI).
2. Amend decision 0003 for the graph library.
3. Go BFF with posture, crypto, findings reads (reuse `internal/reporting`).
4. `qureddy_graph` derivation in `quctl` with conformance tests from `docs/reference/translation-layer.md`.
5. Console screens: posture, asset + certificate tab, then graph drill-down, run diff, QuCert pane.
