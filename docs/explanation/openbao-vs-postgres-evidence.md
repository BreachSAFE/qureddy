<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# Evidence store: OpenBao KV vs Postgres

QuReddy needs a home for signed evidence packs (one per run of each IT asset). Two designs are on the table; OpenBao holds the keys in both, and the CBOMkit fork's PostgreSQL holds the dashboard data in both. As of 2026-12-13 the Postgres design is tested and the OpenBao design is not.

> **Decision 2026-12-13: neither design as written.** Evidence bytes go to encrypted object storage; metadata, hashes and signatures live in BQP Postgres (`evidence_pack`, `key_version`, `retention_policy`, `legal_hold`); OpenBao holds transit keys and credentials only. See [BQP gap analysis](bqp-gap-analysis.md#evidence-storage-decision) and #1224. The comparison below is kept as the record of the options.

## Contents

1. [The two designs](#the-two-designs)
2. [Comparison](#comparison)
3. [Test results](#test-results)
4. [Recommendation](#recommendation)
5. [What both still need](#what-both-still-need)

## The two designs

| | A: OpenBao KV | B: Postgres `evidence` schema |
| --- | --- | --- |
| Where packs live | KV v2: namespace = tenant, mount = project, key = IT asset, version = run | Table `evidence.pack`, one row per run, ciphertext only |
| Encryption | OpenBao storage encryption | Per-pack data key from transit, wrapped by a tenant key |
| Runbook | [How to run the OpenBao evidence store](../how-to/openbao-evidence-store.md) | [How to run the Postgres evidence store](../how-to/postgres-evidence-store.md) |

## Comparison

| Concern | A: OpenBao KV | B: Postgres |
| --- | --- | --- |
| Tested | No (`scripts/openbao_governance_test.sh` not run) | Yes, 13 of 13 checks |
| Pack size limit | 1 MiB Raft entry; larger packs spill to object storage | None in practice; 3 MiB pack tested |
| Disaster recovery | Raft snapshots by cron; no cross-cluster replication | Streaming replication and point-in-time recovery (pgBackRest) |
| Joins with CBOMs and dashboard | None | Same database |
| Load on the key store | Evidence writes share Raft with the keys | Keys and evidence on separate systems |
| Encryption at rest | Built in | Envelope encryption, tested; database holds no plaintext |
| Read audit | Built in (audit device) | `pgaudit`, to install |
| Tenant isolation | Namespaces with separate auth | Row-level security plus a key per tenant, tested |
| History and duplicate protection | KV versions and CAS | Rows plus a unique key, tested |
| Append-only for routine roles | Policy denials | Grants plus a trigger, tested |
| Write-once against an administrator | No | No |
| FIPS for CUI | No upstream validated OpenBao release found | Database side: FIPS-mode OS. Key custody still depends on OpenBao or a KMS |
| Signing with a transit-held key | epack CLI gap | Same epack CLI gap |
| Download UX | Base64 string in the OpenBao UI | Needs `qureddy_export_evidence` |
| New infrastructure | None beyond OpenBao | A schema in the PostgreSQL the fork already needs |

## Test results

| Measure | A: OpenBao KV | B: Postgres 16.15 |
| --- | --- | --- |
| Load 10,000 packs | Not run | 2.6 s, including per-pack encryption |
| Storage for 10,000 packs | Not run | 25 MB including indexes |
| Read latest pack and verify digest | Not run | 0.6 ms |
| Retention of 5,000 old runs | Not run | 39 ms |
| Cross-tenant read | Not run | Refused (row-level security and key) |
| Update or delete by the scanner | Not run | Refused (grants and trigger) |

Test data: packs built from QuReddy's golden CBOM (`tests/golden/cbom.golden`), 1,000 synthetic assets × 10 runs. The tenant key in test B is a local AES key standing in for transit.

## Recommendation

- **Production and federal: B.** It removes four of the OpenBao design's limits (entry size, disaster recovery, load on the key store, no joins) and adds no server, because the fork's PostgreSQL is already required.
- **Lab and NIST demo: either.** A needs no schema; B is already tested.
- **Correction to earlier notes:** B does not by itself solve FIPS for CUI. The database side can run on a FIPS-mode OS, but the tenant keys still live in OpenBao, so key custody needs a FIPS-validated holder (vendor FIPS OpenBao image, HSM, or a cloud KMS FIPS endpoint) in both designs.

Decision: recorded in [MCP server ADR §4.8](../architecture/mcp-server-adr.md#48-storage-cbomkit-defectdojo-openbao-no-qureddy-database) once Paul approves.

## What both still need

| Need | Why |
| --- | --- |
| Object Lock archive | Neither store is write-once against an administrator |
| A transit-backed signer for epack | The epack CLI signs only with a PEM file (`cmd/epack/cmd/sign.go:33`, epack `08371bb`) |
| A FIPS-validated key holder | Required for CUI in both designs |
| `qureddy_export_evidence` | One verified download path for auditors |
