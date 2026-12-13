<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# How to build the crypto knowledge graph

Status: design, not yet prototyped (2026-12-13). The exact CBOM-to-graph rules are specified in [Translation layer](../reference/translation-layer.md). The graph is derived from CBOMs, which stay the source of truth; evidence packs stay in OpenBao ([OpenBao evidence store](openbao-evidence-store.md)). Decision record: [MCP server ADR §4.8](../architecture/mcp-server-adr.md#48-storage-cbomkit-defectdojo-openbao-no-qureddy-database).

> **Implementation home (2026-12-13).** The production graph is built in `quctl` (Go) into the BQP schema `qureddy_graph`, deriving from `crypto_observation.crypto_json` (BreachSAFE/quctl#97-#100). Table names `kg.*` here are the prototype's. Evidence packs live in encrypted object storage, not OpenBao KV.

## Contents

1. [Purpose and scope](#purpose-and-scope)
2. [Pipeline](#pipeline)
3. [Graph model](#graph-model)
4. [Node identity](#node-identity)
5. [Provenance and history](#provenance-and-history)
6. [Setup](#setup)
7. [Loading](#loading)
8. [Queries](#queries)
9. [Operations](#operations)
10. [Gaps](#gaps)
11. [Verification](#verification)

## Purpose and scope

The graph answers blast-radius questions that a per-scan CBOM cannot: which systems trust this CA, which IT assets share this key, what breaks if RSA-2048 on this certificate falls. It lives in the CBOMkit fork's PostgreSQL with the Apache AGE extension (openCypher), next to the raw CBOMs.

| Layer | Holds | Rebuildable |
| --- | --- | --- |
| `cbom.history` | Raw CBOMs, append-only | Source of truth |
| Graph `qureddy` (AGE) | Nodes and edges derived from CBOMs | Yes, from `cbom.history` |
| `portfolio` tables | Human-entered fields: owner, business impact, system, HVA | No: entered by people |
| Object storage (encrypted) | Signed evidence packs; metadata in `evidence_pack` | Source of evidence |

## Pipeline

```
scan → CBOM ──► cbom.history (append-only)
                    │  new rows, in insert order
                    ▼
              graph loader (idempotent, keyed by serialNumber)
                    │  MERGE nodes, open/close edges
                    ▼
              AGE graph "qureddy" ──► MCP qureddy_get_graph ──► MCP client
                                  └─► CBOM viewer fork graph page (Cytoscape.js)
```

Step 0 runs the loader as SQL after each upload. When volume requires it, the loader becomes a worker that reads `cbom.history` by insert order. Readers do not change.

## Graph model

| Edge | From | To | CBOM source |
| --- | --- | --- | --- |
| `CONTAINS` | System | ITAsset | `qureddy:system.id` (gap 5) |
| `OFFERS` | ITAsset | Protocol | protocol component |
| `SUITE` | Protocol | CipherSuite | `protocolProperties.cipherSuites[]` |
| `USES` | CipherSuite | Algorithm | `cipherSuites[].algorithms` |
| `NEGOTIATES` | ITAsset | Group | `cipherSuites[].tlsGroups` |
| `PRESENTS` | ITAsset | Certificate | certificate component |
| `ISSUED_BY` | Certificate | CA | `certificateProperties.issuerName` (gap 3) |
| `SIGNED_WITH` | Certificate | Algorithm | `certificateProperties.signatureAlgorithmRef` |
| `HAS_KEY` | Certificate | Key | `certificateProperties.subjectPublicKeyRef` |
| `RESOLVES_TO` | ITAsset | IP | `qureddy:target.resolved_ip` (gap 6) |
| `BUNDLES` | Image | Library | image CBOMs from cbomkit-theia (gap 9) |
| `IMPLEMENTS` | Library | Algorithm | image CBOMs (gap 9) |
| `RUNS_ON` | Image | ITAsset | deployment inventory import (gap 10) |

Node properties carry what the dashboard and the policies need: `nistQuantumSecurityLevel`, `classicalSecurityLevel`, `primitive`, IR 8547 status (gap 7), `notValidAfter` on certificates.

## Node identity

Duplicate nodes break every blast-radius query, so each node type has one ID rule.

| Node | ID | Today |
| --- | --- | --- |
| ITAsset | `asset_key()` from `core/targets.py` | Planned function |
| Certificate | SHA-256 of the DER certificate | Gap 2 |
| Key | SHA-256 of the SubjectPublicKeyInfo | Gap 1 |
| CA | Issuer key ID (SHA-256 of the issuer's public key) | Gap 3: name only today |
| Algorithm | name + parameter set (`ML-KEM-768`, `X25519`) | Present; `algorithmFamily` and OIDs missing (gap 8) |
| Protocol | `tls/1.3`, `ssh/2.0` | Present |
| System | `qureddy:system.id` | Gap 5 |

## Provenance and history

- Every edge carries `cbom_serial` (the CBOM's `serialNumber`) and `scanned_at`, so any edge traces back to its CBOM and its evidence pack.
- Every edge carries `valid_from` and `valid_to`. The loader opens an edge the first time a CBOM for that asset shows it and closes it when a newer CBOM for the same asset lacks it.
- "Current graph" = edges with `valid_to IS NULL`. "When did this endpoint stop offering RSA?" = the `valid_to` of that edge.
- Loading the same `serialNumber` twice changes nothing.

## Setup

**Step 1.** Install Apache AGE in the fork's PostgreSQL (matching the PostgreSQL major version) and create the graph.

```sql
CREATE EXTENSION IF NOT EXISTS age;
LOAD 'age';
SET search_path = ag_catalog, "$user", public;
SELECT create_graph('qureddy');
```

**Step 2.** Create a loader bookmark so the loader knows which CBOMs it has processed.

```sql
CREATE TABLE portfolio.graph_load (
  cbom_serial text PRIMARY KEY,
  loaded_at   timestamptz NOT NULL DEFAULT now());
```

**Step 3.** Grant roles.

| Role | Gets |
| --- | --- |
| `graph_loader` | Read `cbom.history`; write graph `qureddy`; write `portfolio.graph_load` |
| `graph_reader` (qureddy-mcp, viewer) | Read graph `qureddy` and `portfolio` |
| analysts | Read only |

## Loading

For each CBOM in `cbom.history` whose `serialNumber` is not in `portfolio.graph_load`, oldest first:

1. Parse the CBOM; build node IDs with the rules above.
2. `MERGE` every node (create if absent, update properties if present).
3. For each edge in this CBOM: open it if no open edge with the same endpoints exists for this asset.
4. Close every open edge of this asset that this CBOM no longer shows (`valid_to = scanned_at`).
5. Insert the `serialNumber` into `portfolio.graph_load`, in the same transaction.

Example `MERGE` (AGE openCypher):

```sql
SELECT * FROM cypher('qureddy', $$
  MERGE (a:ITAsset {id: 'endpoint/tls/example.com/443/example.com'})
  MERGE (g:Group {id: 'X25519MLKEM768'})
  MERGE (a)-[e:NEGOTIATES {cbom_serial: 'urn:uuid:…'}]->(g)
  SET e.valid_from = '2026-12-13T00:00:00Z'
  RETURN e
$$) AS (e agtype);
```

## Queries

| Question | openCypher |
| --- | --- |
| IT assets that share a key | `MATCH (a1:ITAsset)-[:PRESENTS]->(:Certificate)-[:HAS_KEY]->(k:Key)<-[:HAS_KEY]-(:Certificate)<-[:PRESENTS]-(a2:ITAsset) WHERE a1 <> a2 RETURN k.id, collect(DISTINCT a1.id)` |
| Everything behind one CA | `MATCH (c:CA {id: $ca})<-[:ISSUED_BY]-(:Certificate)<-[:PRESENTS]-(a:ITAsset) RETURN a.id` |
| Assets with no PQC group offered | `MATCH (a:ITAsset) WHERE NOT (a)-[:NEGOTIATES]->(:Group {pqc: true}) RETURN a.id` |
| Systems exposed to one algorithm | `MATCH (s:System)-[:CONTAINS]->(a:ITAsset)-[*1..3]->(x:Algorithm {id: $alg}) RETURN DISTINCT s.id` |

`qureddy_get_graph` returns results as `{nodes, edges}` with the column names Grafana's Node Graph panel uses (`id`, `title`, `subtitle`, `mainstat`; `id`, `source`, `target`), capped at 200 nodes per response. The same shape feeds Cytoscape.js in the viewer fork.

## Operations

| Task | How |
| --- | --- |
| Rebuild the graph | `SELECT drop_graph('qureddy', true); SELECT create_graph('qureddy'); TRUNCATE portfolio.graph_load;` then rerun the loader |
| Change a node ID rule | Rebuild; IDs are derived, never edited by hand |
| Load lag | `SELECT count(*) FROM cbom.history h WHERE NOT EXISTS (SELECT 1 FROM portfolio.graph_load g WHERE g.cbom_serial = h.serial)` |
| Backup | Covered by the PostgreSQL backup; the graph is rebuildable, so its loss costs only load time |

## Gaps

| # | Gap | Blocks |
| --- | --- | --- |
| 1 | No public key fingerprint (key `value` is optional) | Shared-key detection |
| 2 | No certificate SHA-256 fingerprint | Stable certificate IDs |
| 3 | CA identified by `issuerName` only | Correct CA nodes |
| 4 | Intermediate certificates not confirmed in the CBOM with `--chain` | Chain paths |
| 5 | No `system.id` | System grouping |
| 6 | No `resolved_ip` | Asset to IP edges |
| 7 | No IR 8547 status | Algorithm risk on nodes |
| 8 | No `algorithmFamily` or OIDs | Merging the same algorithm across names |
| 9 | Image CBOMs not linked to endpoints | Image to endpoint paths |
| 10 | No deployment inventory import | `RUNS_ON` edges |
| 11 | The fork deletes the previous CBOM on upload | Edge history |
| 12 | Loader prototyped on relational tables; AGE itself not prototyped | Cypher queries |

Gaps 1 to 4 are new CBOM fields; 5 to 8 are in the CBOM conformance brief; 9 to 12 are pipeline work.

## Verification

Prototype run 2026-12-13: 7 of 7 conformance tests pass on 10,000 synthetic CBOMs (`scripts/kg_prototype.py`; details in [Translation layer](../reference/translation-layer.md#conformance-tests)). The checks below are what it covers; AGE itself is not yet exercised.

| Check | Pass when |
| --- | --- |
| Idempotent load | Loading every CBOM twice leaves node and edge counts unchanged |
| History | A CBOM that drops the hybrid group closes the `NEGOTIATES` edge with `valid_to` set |
| Shared key | Two synthetic assets given one key fingerprint return together |
| Rebuild | Drop and reload gives identical counts |
| Query time | Each query in Queries returns in under 1 s at 10,000 CBOMs |
