<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# Translation layer: CBOM to knowledge graph and metrics

Status: specification, 2026-12-13, prototyped in `scripts/kg_prototype.py` (results in [Conformance tests](#conformance-tests)). It assumes the CBOM gaps listed in [How to build the crypto knowledge graph](../how-to/knowledge-graph.md#gaps) are closed; fields that do not exist yet are marked "new". Nothing here is implemented.

> **Implementation home (2026-12-13).** The production graph is built in `quctl` (Go) into the BQP schema `qureddy_graph`, deriving from `crypto_observation.crypto_json` (BreachSAFE/quctl#97-#100). Table names `kg.*` here are the prototype's. Evidence packs live in encrypted object storage, not OpenBao KV.

## Contents

1. [Contract](#contract)
2. [Input: CBOM fields read](#input-cbom-fields-read)
3. [Node rules](#node-rules)
4. [Edge rules](#edge-rules)
5. [Algorithm](#algorithm)
6. [Output: tables](#output-tables)
7. [Output: metric views](#output-metric-views)
8. [Errors and versioning](#errors-and-versioning)
9. [Conformance tests](#conformance-tests)

## Contract

| Property | Rule |
| --- | --- |
| Input | One CycloneDX 1.7 CBOM per run of one IT asset, read from `cbom.history` in insert order |
| Output | Rows in `kg.node`, `kg.edge`, `kg.load`; metric views over them |
| Source of truth | The CBOM. The layer never edits a CBOM and never invents a value it cannot read |
| Determinism | Same CBOM in, same rows out. Node IDs are pure functions of CBOM fields |
| Idempotence | A CBOM whose `serialNumber` is in `kg.load` is skipped |
| History | Edges open and close; nothing is deleted |
| Isolation | Every row carries `tenant`; readers filter on it (row-level security) |
| Provenance | Every edge carries the CBOM `serialNumber` that opened it and the one that closed it |

The relational tables are the canonical output. An Apache AGE graph, when used, is loaded from them for Cypher queries; dashboards and MCP tools read the tables and views.

## Input: CBOM fields read

JSON paths are relative to the CBOM root. "Present" means QuReddy emits it today (`tests/golden/cbom.golden`, `src/qureddy/output/cbom_*.py`); "new" means it is one of the closed gaps.

| Field | Path | Status |
| --- | --- | --- |
| BOM identity | `serialNumber`, `version`, `metadata.timestamp` | Present |
| IT asset key | `metadata.component.name` + `qureddy:target.locator` → `asset_key()` | Present (key function new) |
| System | `metadata.properties[qureddy:system.id]`, `qureddy:system.id_scheme`, `qureddy:system.impact`, `qureddy:system.hva` | New |
| Resolved IP | `metadata.properties[qureddy:target.resolved_ip]` | New |
| Run and batch | `qureddy:scan.id`, `qureddy:batch.id` | `scan.id` present; `batch.id` new |
| Protocol | `components[assetType=protocol].cryptoProperties.protocolProperties.{type,version}` | Present |
| Cipher suites | `protocolProperties.cipherSuites[].{name,identifiers,algorithms[],tlsGroups[]}` | Present (`identifiers` new) |
| Algorithm | `components[assetType=algorithm].cryptoProperties.algorithmProperties.{primitive,parameterSetIdentifier,nistQuantumSecurityLevel,classicalSecurityLevel,algorithmFamily}`, `cryptoProperties.oid` | Present (`algorithmFamily`, `oid` new) |
| IR 8547 status | algorithm `properties[qureddy:nist.ir8547.status]` | New |
| Certificate | `components[assetType=certificate].cryptoProperties.certificateProperties.{subjectName,issuerName,notValidAfter,signatureAlgorithmRef,subjectPublicKeyRef,serialNumber}` | Present |
| Certificate fingerprint | certificate `properties[qureddy:certificate.sha256]` | New |
| Issuer key | certificate `properties[qureddy:certificate.issuer_key_id]` | New |
| Chain position | certificate `properties[qureddy:certificate.chain_index]` (0 = leaf) | New |
| Public key | `components[assetType=related-crypto-material, type=public-key].cryptoProperties.relatedCryptoMaterialProperties.{algorithmRef,size}` | Present |
| Key fingerprint | key `properties[qureddy:key.spki_sha256]` | New |
| Readiness | `metadata.properties[qureddy:scan.readiness]` | Present |
| Image contents | image CBOMs (cbomkit-theia): library components with crypto `dependencies` | Separate CBOMs |

## Node rules

One rule per node type. `id` is the primary key within a tenant.

| Label | `id` | Properties copied | Created from |
| --- | --- | --- | --- |
| `System` | `system:{qureddy:system.id}` | `id_scheme`, `impact`, `hva` | metadata properties |
| `ITAsset` | `asset:{asset_key()}` | `locator`, `host`, `port`, `sni`, `scheme` | metadata component + target properties |
| `IP` | `ip:{resolved_ip}` | none | `qureddy:target.resolved_ip` |
| `Protocol` | `protocol:{type}/{version}` | `type`, `version` | protocol component |
| `CipherSuite` | `suite:{name}` | `name`, `identifiers` | `cipherSuites[]` |
| `Group` | `group:{tlsGroup}` | `pqc` = any referenced algorithm with `nistQuantumSecurityLevel ≥ 1` | `cipherSuites[].tlsGroups[]` |
| `Algorithm` | `alg:{algorithmFamily or name}/{parameterSetIdentifier or classicalSecurityLevel}/{primitive}` | `primitive`, `oid`, `nist_q_level`, `classical_level`, `ir8547_status` | algorithm components |
| `Certificate` | `cert:{qureddy:certificate.sha256}` | `subject`, `issuer_name`, `not_valid_after`, `serial`, `chain_index` | certificate components |
| `CA` | `ca:{qureddy:certificate.issuer_key_id}` | `name` = `issuerName` | certificate components |
| `Key` | `key:{qureddy:key.spki_sha256}` | `algorithm`, `size` | related-crypto-material, type public-key |
| `Image` | `image:{digest}` | `name` | image CBOMs |
| `Library` | `lib:{purl}` | `name`, `version` | image CBOMs |

Node properties are overwritten by the newest CBOM that mentions the node (`updated_from` records its `serialNumber`). A node is never deleted; one with no open edges is inactive.

## Edge rules

An edge is identified by `(tenant, label, src, dst, scope)`, where `scope` is the IT asset whose CBOM produced it. Two assets that both present the same certificate each own their own `PRESENTS` edge.

| Label | From → To | Emitted when the CBOM has |
| --- | --- | --- |
| `CONTAINS` | System → ITAsset | `qureddy:system.id` |
| `RESOLVES_TO` | ITAsset → IP | `qureddy:target.resolved_ip` |
| `OFFERS` | ITAsset → Protocol | a protocol component |
| `SUITE` | Protocol → CipherSuite | `cipherSuites[]` entry |
| `USES` | CipherSuite → Algorithm | `cipherSuites[].algorithms[]` ref |
| `NEGOTIATES` | ITAsset → Group | `cipherSuites[].tlsGroups[]` entry |
| `GROUP_ALG` | Group → Algorithm | an algorithm component whose `name` equals the group name |
| `PRESENTS` | ITAsset → Certificate | certificate with `chain_index = 0` |
| `CHAINS_TO` | Certificate → Certificate | consecutive `chain_index` values |
| `ISSUED_BY` | Certificate → CA | `issuer_key_id` |
| `SIGNED_WITH` | Certificate → Algorithm | `signatureAlgorithmRef` |
| `HAS_KEY` | Certificate → Key | `subjectPublicKeyRef` |
| `KEY_ALG` | Key → Algorithm | `relatedCryptoMaterialProperties.algorithmRef` |
| `BUNDLES` | Image → Library | image CBOM component |
| `IMPLEMENTS` | Library → Algorithm | image CBOM `dependencies` |

## Algorithm

For each CBOM `b` in `cbom.history` not in `kg.load`, ordered by insert time, in one transaction:

1. **Validate.** `specVersion = 1.7`, `serialNumber` present, `asset_key()` computable. Failure → write `kg.reject` (serial, reason), skip.
2. **Order check.** If `b.metadata.timestamp` is older than the newest CBOM already loaded for this asset, load its nodes but open and close nothing (late arrival); record it in `kg.load` with `late = true`.
3. **Nodes.** Compute every node in [Node rules](#node-rules); upsert each.
4. **Edges seen.** Compute the set `S` of edge keys this CBOM implies, scoped to its asset.
5. **Open.** For each key in `S` with no open edge: insert with `valid_from = b.metadata.timestamp`, `opened_by = b.serialNumber`.
6. **Close.** For each open edge scoped to this asset whose key is not in `S`: set `valid_to = b.metadata.timestamp`, `closed_by = b.serialNumber`.
7. **Bookmark.** Insert `b.serialNumber` into `kg.load`.

A `version` > 1 with an already-loaded `serialNumber` (CycloneDX "same BOM, newer version") replays steps 3 to 6 for that asset with the new content.

## Output: tables

```sql
CREATE SCHEMA kg;
CREATE TABLE kg.node (
  tenant text, id text, label text, props jsonb NOT NULL,
  updated_from text NOT NULL, updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant, id));
CREATE TABLE kg.edge (
  tenant text, label text, src text, dst text, scope text,
  valid_from timestamptz NOT NULL, valid_to timestamptz,
  opened_by text NOT NULL, closed_by text,
  PRIMARY KEY (tenant, label, src, dst, scope, valid_from));
CREATE UNIQUE INDEX edge_open ON kg.edge (tenant, label, src, dst, scope) WHERE valid_to IS NULL;
CREATE INDEX ON kg.edge (tenant, dst) WHERE valid_to IS NULL;
CREATE TABLE kg.load   (tenant text, serial text, loaded_at timestamptz DEFAULT now(), late boolean DEFAULT false, PRIMARY KEY (tenant, serial));
CREATE TABLE kg.reject (tenant text, serial text, reason text, at timestamptz DEFAULT now());
```

The partial unique index `edge_open` enforces "at most one open edge per key", which makes step 5 safe under retries.

## Output: metric views

Every view reads open edges only (`valid_to IS NULL`), except trend views, which read validity intervals. Each view is versioned in its name.

| View | Metric | Definition |
| --- | --- | --- |
| `kg.v1_pqc_path_coverage` | PQC path coverage | Share of ITAssets with at least one open `NEGOTIATES` edge to a `Group` with `pqc = true` |
| `kg.v1_key_reuse` | Key reuse rate | Share of ITAssets whose leaf certificate's `Key` is also reached from another ITAsset |
| `kg.v1_ca_concentration` | CA concentration | Share of ITAssets behind each `CA`, top 3 |
| `kg.v1_reach` | Reachability (materialized) | Every node reachable from each ITAsset over open edges, depth ≤ 4; refreshed and analysed after each load batch |
| `kg.v1_blast_radius` | Blast radius | For each `CA`, `Key`, `Algorithm`: count of ITAssets and Systems that reach it |
| `kg.v1_leverage` | Fix-first leverage | Blast radius limited to quantum-vulnerable nodes (`nist_q_level = 0` or `ir8547_status` set), ranked by ITAssets then Systems |
| `kg.v1_weakest_link` | Weakest link per system | Worst `ir8547_status` reachable from each `System` |
| `kg.v1_rotation_windows` | Free rotation windows | Quantum-vulnerable leaf certificates with `not_valid_after` before 2030-12-31 |
| `kg.v1_orphans` | Orphan crypto | Certificates and Keys with no path from any `System` |
| `kg.v1_velocity` | Migration velocity | Quantum-vulnerable edges closed per week, from `valid_to` |
| `kg.v1_deadline_gap` | Deadline gap per system | Projected date when `v1_pqc_path_coverage` reaches 100% for the system, from `v1_velocity`, minus the IR 8547 deadline |

Example, PQC path coverage per system:

```sql
CREATE VIEW kg.v1_pqc_path_coverage AS
SELECT c.tenant, c.src AS system,
       count(DISTINCT c.dst) AS assets,
       count(DISTINCT n.src) FILTER (WHERE (g.props->>'pqc')::boolean) AS assets_with_pqc
FROM kg.edge c
LEFT JOIN kg.edge n ON n.tenant = c.tenant AND n.src = c.dst AND n.label = 'NEGOTIATES' AND n.valid_to IS NULL
LEFT JOIN kg.node g ON g.tenant = n.tenant AND g.id = n.dst
WHERE c.label = 'CONTAINS' AND c.valid_to IS NULL
GROUP BY c.tenant, c.src;
```

Readers: `qureddy_get_dashboard` and `qureddy_get_graph` (MCP), the CBOM viewer fork's portfolio and graph pages, and Superset or Grafana when used. All read these views, so their numbers match.

## Errors and versioning

| Case | Behaviour |
| --- | --- |
| CBOM fails validation | Row in `kg.reject`; nothing else written |
| Unknown component type or property | Ignored; counted in `kg.load` stats |
| Missing optional field (for example no `resolved_ip`) | That node and edge are not emitted; nothing is guessed |
| Late CBOM | Nodes upserted; edges untouched; `late = true` |
| Node ID rule changes | New layer version; rebuild from `cbom.history` into a fresh `kg` schema, then switch readers |
| Metric definition changes | New view (`v2_…`) beside the old one; dashboards move explicitly |

## Conformance tests

| Test | Pass when |
| --- | --- |
| Determinism | Loading the golden CBOM into two empty schemas gives identical rows |
| Idempotence | Loading every CBOM twice leaves row counts unchanged |
| Open and close | A CBOM that drops `X25519MLKEM768` closes that `NEGOTIATES` edge with `closed_by` = its serial |
| Late arrival | A CBOM older than the newest for its asset changes no edge |
| Shared key | Two CBOMs with the same `qureddy:key.spki_sha256` produce one `Key` node reached from two ITAssets |
| No invention | A CBOM without `qureddy:system.id` emits no `System` node and no `CONTAINS` edge |
| Rebuild | Drop `kg`, reload from `cbom.history`: identical counts and identical metric view results |

Prototype results (`scripts/kg_prototype.py`, PostgreSQL 16.15, synthetic CBOMs with every "new" field, 1,000 assets × 10 daily runs):

| Measure | Result |
| --- | --- |
| Load 10,000 CBOMs | 15.2 s; 3,933 nodes, 13,188 edges |
| Refresh reachability | 674 ms |
| Leverage query | 22 ms after `ANALYZE` (6.8 s without fresh statistics) |
| Coverage query | 6 ms |
| Conformance tests | 7 of 7 pass |

The prototype found two rule defects, both fixed above: the Algorithm ID collided for `RSA-2048` (key) and `sha256WithRSAEncryption` (signature) until the primitive was added to the ID, and groups such as `X25519` were unreachable from algorithms until the `GROUP_ALG` edge was added. Not covered by the prototype: CycloneDX version replays, image CBOMs, `CHAINS_TO`, and the deadline-gap view.
