<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# Crypto security posture console

BreachSAFE's product direction is a crypto security posture management platform: scan every IT asset, keep its cryptographic inventory as a graph, prove each result with signed evidence, and drive remediation. This page records the stack, the tool surface, and the drill-down screens agreed on 2026-12-13. All numbers in the screens are simulated.

Mock-ups: [crypto-posture-console-mockups.html](../architecture/diagrams/crypto-posture-console-mockups.html) (open in a browser; five screens, no external dependencies).

> **Updated 2026-12-13.** Choices revised in this page: The CBOM tab is rendered natively in React and the CBOMkit fork stays a standalone linked tool (no iframe). Reads come from a Go BFF over the shared quctl core, not PostgREST. Storage and the scan path follow the [MCP server ADR §4.10-4.11](../architecture/mcp-server-adr.md#410-scan-path-mcp-calls-quctl-not-qureddy) and the [BQP gap analysis](bqp-gap-analysis.md).

## Contents

1. [Naming](#naming)
2. [Data flow](#data-flow)
3. [Who owns what](#who-owns-what)
4. [What DefectDojo already covers](#what-defectdojo-already-covers)
5. [MCP tool surface](#mcp-tool-surface)
6. [The graph lives in Postgres](#the-graph-lives-in-postgres)
7. [Front-end stack](#front-end-stack)
8. [Drill-down screens](#drill-down-screens)
9. [Gaps found by the mock-ups](#gaps-found-by-the-mock-ups)
10. [Sources](#sources)

## Naming

- Working name: **BreachSAFE CryptoSPM** (crypto security posture management).
- Buyers read "CSPM" as cloud security posture management. Spell out "crypto security posture management" on first use, or use "CryptoSPM", so the two are not confused.

## Data flow

Agents and people never run scans or touch stores directly. The scan path is MCP → BFF service API → job queue → `quctl` worker → `qureddy`, then ingest, graph derivation and evidence writing in the shared Go core ([MCP server ADR §4.10-4.11](../architecture/mcp-server-adr.md#410-scan-path-mcp-calls-quctl-not-qureddy)).

```mermaid
flowchart LR
  A[MCP client / agent] --> M[qureddy-mcp]
  H[Person] --> U[Console: React + ECharts + Sigma.js]
  M -->|service API| F[qureddy-bff]
  U --> F
  F -->|enqueue| W[worker / quctl]
  W -->|runs| C[QuReddy CLI]
  C --> B[bundle: scan.json, scan.cdx.json, scan.jsonl, certificate.pem]
  W -->|ingest + graph derive| P[(BQP Postgres: qureddy, qureddy_graph)]
  W -->|epack, transit-signed| O[(Encrypted object storage)]
  W -.->|optional export| D[(DefectDojo)]
  F -->|reads| P
  P --> R[Metabase: Reports tab]
```

ASCII fallback:

```text
agent ─► qureddy-mcp ─► BFF service API ─┐
person ─► console ────► BFF ─────────────┼─► job ─► quctl worker ─► qureddy scan ─► bundle
                                          │                 ├─ ingest ─► Postgres qureddy.* ─► graph derive ─► qureddy_graph
                                          │                 ├─ epack  ─► object storage (OpenBao transit signs, keys only)
                                          │                 └─ JSONL  ─► DefectDojo (optional export)
                                          └─ reads ◄── Postgres
```

`qureddy_publish_cbom` and `qureddy_publish_findings` are optional exports for customers who run the CBOMkit fork or DefectDojo.

## Who owns what

Each OSS component in the stack is one column. ⭐ marks the owner of a capability; every row has one owner.

| Capability | QuReddy CLI | qureddy-mcp | Postgres (CBOM + `kg.*`) | CBOMkit fork | OpenBao | DefectDojo 3.6.1 | Metabase OSS | Console |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Scan TLS / SSH / IKE | ⭐ | wraps CLI | - | - | - | - | - | "Run scan" button |
| Emit CBOM / JSONL / epack | ⭐ | yes | - | - | - | - | - | - |
| Agent access (tools) | - | ⭐ | - | - | - | REST API | MCP server | - |
| Ingest fan-out on scan | - | ⭐ | - | - | - | - | - | - |
| CBOM history, append-only | - | - | ⭐ | latest only (fix planned) | - | - | - | - |
| Crypto inventory, "where is RC4" | - | via tool | ⭐ SQL | per project | - | drops crypto | queries | search |
| Graph: blast radius, key reuse, CA share | - | `get_graph` | ⭐ views | - | - | - | tables only | Sigma.js |
| PQC policy check (OPA) | own policy | `evaluate_policy` | - | ⭐ rego | - | - | - | - |
| Evidence vault, signed, 10 versions | - | `export_evidence` | alternative design | - | ⭐ | file upload | - | download |
| Tenant isolation | - | token scopes | RLS | no auth | ⭐ namespaces | RBAC | paid tiers | yes |
| Findings dedup across runs | finding ID | - | - | - | - | ⭐ reimport | - | - |
| SLA, risk acceptance, tickets | - | - | - | - | - | ⭐ + Jira | - | links out |
| Organization → system → run | - | - | yes | - | paths | ⭐ Org / Asset / Engagement | - | yes |
| Framework progress (IR 8547, CNSA 2.0) | - | - | control table | - | - | ASVS benchmark | yes | ⭐ |
| Ad-hoc reports, BI, CSV | - | - | - | - | - | PDF | ⭐ | - |
| Enterprise look, double-click drill-down | - | - | - | Carbon UI | - | - | click-through | ⭐ |
| License | PolyForm-NC | PolyForm-NC | PostgreSQL | Apache-2.0 | MPL-2.0 | BSD-3-Clause | AGPL-3.0 | BreachSAFE |

## What DefectDojo already covers

Checked against `DefectDojo/django-DefectDojo` `master` at `13c5f00` (release 3.6.1, merged 2026-12-11). DefectDojo covers the findings and project-management third of the console.

| Console panel | DefectDojo 3.6.1 | Evidence |
| --- | --- | --- |
| Organization → system → runs | Yes. Product Type and Product are now Organization and Asset; repeat runs are reimports with dedup | `dojo/organization/`, `dojo/asset/`, `dojo/engagement`, `dojo/test` |
| Host / port inventory | Yes. `Location` model with finding and asset references | `dojo/location/models.py:55`, `:631`, `:712` |
| RC4 and weak-protocol findings | Yes, from testssl, sslyze, sslscan, ssh_audit, Nuclei, SARIF | `dojo/tools/` (369 parsers) |
| SLA timers, risk acceptance, PDF reports | Yes | `dojo/sla_config/`, `dojo/risk_acceptance/`, `dojo/reports/` |
| Findings trend | Partial: counts by severity, not PQC coverage | `templates/dojo/metrics.html`, `dashboard.html` |
| Framework progress | Partial: `benchmark` is built for OWASP ASVS; `regulations` tags assets | `dojo/benchmark/`, `dojo/regulations/` |
| Fix-first by root cause | Partial: findings per asset, no "re-key CA 1 clears 611" | - |
| PQC coverage, key reuse, CA concentration | No | - |
| Knowledge graph, blast radius | No | - |
| Signed evidence | No (file uploads) | `dojo/file_uploads` |
| CBOM import | No: the CycloneDX parser reads only `vulnerabilities` and drops the crypto inventory | `dojo/tools/cyclonedx/json_parser.py:42-44` |

Decision (revised 2026-12-13): BQP owns findings, state and SLAs (`finding_identity`, `finding_current`, `finding_assignment`). DefectDojo is an optional export for customers who already run it; Jira carries tickets.

## MCP tool surface

35 tools in 9 groups. Rows 1-15 and 21-35 are in [the MCP server ADR](../architecture/mcp-server-adr.md); rows marked "proposed" are new from this design.

| # | Group | Tool | Reads / writes | Scope | Status | Issue |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Discover | `qureddy_scan_tls` | target → bundle → ingest | `qureddy:scan` | CLI exists | #1109 |
| 2 | Discover | `qureddy_scan_ssh` | target → bundle → ingest | `qureddy:scan` | CLI exists | #1109 |
| 3 | Discover | `qureddy_scan_ike` | target → bundle → ingest | `qureddy:scan` | CLI exists | #1109 |
| 4 | Discover | `qureddy_scan_batch` | fan-out of 1-3, long-running task | `qureddy:batch` | Planned | #1195 |
| 5 | Discover | `qureddy_scan_certificate` | certificate file → bundle | `qureddy:scan` | New | #1222 |
| 6 | Discover | `qureddy_scan_ssh_keys` | SSH keys and config → bundle | `qureddy:scan` | New | #1222 |
| 7 | Discover | `qureddy_import_inventory` | static inventory → bundle | `qureddy:scan` | New | #1222 |
| 8 | Local | `qureddy_scan_dir` | allowlisted paths (cbomkit-theia) | `qureddy:local` | CLI exists, off by default | #1112 |
| 9 | Local | `qureddy_scan_image` | registry image | `qureddy:local` | CLI exists, off by default | #1112 |
| 10 | Local | `qureddy_scan_wallet` | chain data | `qureddy:local` | CLI exists, off by default | #1109 |
| 11 | Inventory | `qureddy_get_inventory` | Postgres CBOM store | `qureddy:read` | New | #1225 |
| 12 | Inventory | `qureddy_get_run` | run bundle; polling target | `qureddy:read` | Planned | #1111 |
| 13 | Inventory | `qureddy_get_findings` | bundle, paged, `min_severity` | `qureddy:read` | Planned | #1111 |
| 14 | Inventory | `qureddy_list_runs` | runs per project | `qureddy:read` | Planned | #1111 |
| 15 | Inventory | `qureddy_compare_runs` | two CBOMs, `core/finding_identity.py` | `qureddy:read` | New | #1196 |
| 16 | Posture | `qureddy_get_dashboard` | `kg.v1_*` views | `qureddy:read` | Proposed | - |
| 17 | Posture | `qureddy_get_graph` | `kg.node` / `kg.edge` → `{nodes, edges}`, 200-node cap | `qureddy:read` | Proposed | - |
| 18 | Posture | `qureddy_get_blast_radius` | `kg.v1_blast_radius` for one node | `qureddy:read` | Proposed | - |
| 19 | Posture | `qureddy_search_inventory` | "all RC4 assets" over `kg.*` | `qureddy:read` | Proposed | - |
| 20 | Posture | `qureddy_get_history` | one asset's CBOM versions over time | `qureddy:read` | Proposed | - |
| 21 | Publish | `qureddy_publish_cbom` | → Postgres CBOM store; re-send only | `qureddy:publish` | New | #1225 |
| 22 | Publish | `qureddy_publish_findings` | → DefectDojo `import-scan`; re-send only | `qureddy:publish` | New | #1226 |
| 23 | Publish | `qureddy_publish_run` | re-send CBOM, epack, findings | `qureddy:publish` | Proposed | - |
| 24 | Export | `qureddy_export` | `json`, `nuclei_jsonl`, `cbom`, `markdown`; `sarif` later | `qureddy:read` | New | #1219 |
| 25 | Export | `qureddy_export_evidence` | OpenBao → verify → epack download | `qureddy:evidence` | New | #1220 |
| 26 | Decide | `qureddy_prioritize` | findings → ranked list | `qureddy:read` | New | #1218 |
| 27 | Decide | `qureddy_explain_finding` | `core/policy.py`, `core/cwe.py` | `qureddy:read` | Planned | #1109 |
| 28 | Decide | `qureddy_lookup_algorithm` | `core/crypto_catalog/` | none | Planned | #1197 |
| 29 | Decide | `qureddy_evaluate_policy` | CBOMkit compliance API (OPA) | `qureddy:read` | New | #1221 |
| 30 | Remediate | `qureddy_list_packs` | installed remediation packs | `qureddy:read` | New | #1223 |
| 31 | Remediate | `qureddy_get_remediation` | one finding × platform | `qureddy:read` | New | #1223 |
| 32 | Remediate | `qureddy_plan_migration` | prioritized plan by owner | `qureddy:read` | New | #1223 |
| 33 | Remediate | `qureddy_verify_remediation` | re-scan and compare | `qureddy:scan` | New | #1223 |
| 34 | Guard | `qureddy_check_target` | `core/targets.py` + allowlist | none | Planned | #1198 |
| 35 | Guard | `qureddy_capabilities` | dependency checks, `--version` | none | Planned | #1199 |

## The graph lives in Postgres

The graph is two relational tables in the same Postgres database as the CBOM history. A dedicated graph database is not needed at this scale.

```text
CBOM (raw, append-only) ──► translation layer ──► kg.node  (3,933 rows in the prototype)
                                                  kg.edge  (13,188 rows)
                                                     │
                                  SQL views ◄────────┘  kg.v1_reach is materialized
```

| View | Shape | Plain SQL on raw CBOM | Needs graph edges | Prototype |
| --- | --- | --- | --- | --- |
| Assets negotiating RC4 | 1 hop | yes | no | - |
| RC4 grouped by system | 2 hops | awkward | yes | - |
| Blast radius of a CA | CA → certs → assets → systems | no | yes, reach table | 21 ms |
| Key reuse | key ← certs ← hosts | no | yes | - |
| "Fix X, clear N" leverage | reach over the whole graph | no | yes | 21 ms (6.8 s without the materialized reach) |

- The translation layer is what makes drill-down possible: it turns each CBOM into nodes and edges ([spec](../reference/translation-layer.md), [how-to](../how-to/knowledge-graph.md)).
- Apache AGE adds Cypher syntax inside Postgres. It is optional and the prototype did not use it.
- A native graph database earns its place for ad-hoc paths deeper than about four hops over millions of edges. No screen here needs that.
- The raw RC4 search on 10,000 CBOMs (58 of 58 found in 12 ms) came from the earlier CBOM-store test, not from `kg.*`.

## Front-end stack

The mock-ups are hand-written HTML, CSS, and SVG. The product builds on `quantum-safe-platform`.

| Element | Product library | In `quantum-safe-platform` today |
| --- | --- | --- |
| App shell, sidebar, tabs, breadcrumbs | React 19 + Vite + TypeScript | yes |
| Charts: readiness ring, trend, run history, by-system bars | ECharts 6 (`PostureECharts`, `NistECharts`, `FindingsECharts`) | yes |
| KPI tiles | `MetricCard.tsx` | yes |
| Asset tables | `DataTable.tsx`, moving to TanStack Table for sort, filter, paging | partial |
| Graph with double-click, zoom, expand | Sigma.js (`@react-sigma/core` + graphology), WebGL | to add |
| Data | Go BFF reads over the shared quctl core (node detail, neighbours, blast radius, search) | to add |
| Reports tab | Metabase OSS guest embed, tenant parameter locked | to add |
| CBOM tab on the asset screen | CBOMkit fork viewer in an iframe, fed one CBOM by `postMessage` | the fork supports it today |

### CBOM view (superseded: render natively, link to the fork)

The CBOMkit fork already renders a single CBOM well (Carbon UI, algorithm table, compliance). The console embeds it for one asset's CBOM instead of duplicating it.

- `breachsafe-cbom-kit-viewer` `4b98de2` `frontend/src/main.js:18-29` listens for a `bqp-load-cbom` message from its parent window and renders the pushed CBOM like an upload.
- `frontend/src/main.js:31-42` also loads `?cbom=<same-origin-url>`, which the print path uses.
- The listener accepts messages only from `window.parent` and does not check `e.origin`. Serve the viewer with `Content-Security-Policy: frame-ancestors <console origin>` so only the console can embed it and push data.
- The console keeps what the fork cannot do: fleet views, the graph, history across runs, evidence, and finding state.

```text
Asset screen ── tab "Crypto (CBOM)" ──► <iframe src="cbomkit-viewer/">
                                          ▲
console backend ── GET CBOM v10 ──────────┘ postMessage({type: "bqp-load-cbom", cbom})
```

## Drill-down screens

Each screen is one double-click deeper than the last. Every panel names its source so the screen can be built from the stores above.

```text
1 Posture ──click "58 RC4"──► 3 Algorithm: RC4
    │
    └─click graph node──► 2 Node: Agency CA 1 ──click asset──► 4 Asset ──click run v7──► 5 Run diff + remediation
```

| # | Screen | Panels | Sources | Tools |
| --- | --- | --- | --- | --- |
| 1 | Posture | PQC coverage ring, framework progress, KPI tiles, trend to 2030, graph preview, tests, fix-first | `kg.v1_pqc_path_coverage`, `v1_key_reuse`, `v1_ca_concentration`, `v1_velocity`, `v1_leverage`; OpenBao counts | `get_dashboard`, `get_graph` |
| 2 | Node: Agency CA 1 | blast radius 611, systems 14, leaf certs, evidence 611/611, 2-hop graph, affected assets | `kg.v1_blast_radius`, `v1_reach`; OpenBao; DefectDojo | `get_blast_radius`, `get_graph` |
| 3 | Algorithm: RC4 | 58 assets, 6 systems, 4 negotiated, 30-day change, by system, graph path, asset table | `kg.edge` `NEGOTIATES` (+ `OFFERS`, `MEMBER_OF` to add) | `search_inventory` |
| 4 | Asset: `tls/pay.agency.gov/443` | handshake, offered suites, certificate chain, key reuse, findings with SLA, 10-run history, evidence v10 | CBOM; `kg.*`; DefectDojo; OpenBao KV versions | `get_inventory`, `get_findings`, `get_history`, `export_evidence` |
| 5 | Run v7 vs v6 + remediation | CBOM diff, epack contents and signature, impact, remediation pack steps | two CBOM versions; OpenBao v7; remediation pack | `compare_runs`, `export_evidence`, `get_remediation`, `verify_remediation` |

## Gaps found by the mock-ups

| Gap | Needed for | Change |
| --- | --- | --- |
| `OFFERS` edge (all offered suites, not only negotiated) | "offered vs negotiated" on screens 3 and 4 | CBOM lists every offered suite; translation layer adds `OFFERS` |
| `MEMBER_OF` edge (asset → system) | "by system" on screens 2 and 3 | `qureddy:system.*` properties (conformance brief #5) → edge |
| Append-only CBOM history in the fork | screens 4 and 5 (history, diff) | `StoreCBOMCommandHandler.java:69-72` deletes the previous CBOM today |
| Owner property on assets | screen 4 header, migration plan | new `qureddy:owner` property |
| Remediation packs | screen 5 | ADR §4.7, issue #1223 |
| Framework control mapping | screen 1 framework bars | control table keyed to IR 8547 and CNSA 2.0; no compliance claim from scan data alone |

## Sources

- DefectDojo `master` `13c5f00`, version `3.6.1` (`dojo/__init__.py`), paths cited in the table above.
- [MCP server ADR](../architecture/mcp-server-adr.md) tool tables, §4.6-§4.8.
- [Translation layer spec](../reference/translation-layer.md) and `scripts/kg_prototype.py` (edge labels `CONTAINS`, `HAS_KEY`, `ISSUED_BY`, `NEGOTIATES`, `PRESENTS`, `RESOLVES_TO`).
- [OpenBao vs Postgres evidence](openbao-vs-postgres-evidence.md).
