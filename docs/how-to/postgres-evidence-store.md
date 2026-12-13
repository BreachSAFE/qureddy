<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# How to run the Postgres evidence store

Status: candidate design, tested on PostgreSQL 16.15 with `scripts/postgres_evidence_test.py` (13 of 13 checks pass, 2026-12-13). Compared with the OpenBao design in [Evidence store: OpenBao KV vs Postgres](../explanation/openbao-vs-postgres-evidence.md). Decision record: [MCP server ADR §4.8](../architecture/mcp-server-adr.md#48-storage-cbomkit-defectdojo-openbao-no-qureddy-database).

> **Superseded in part (2026-12-13).** Pack ciphertext moves to encrypted object storage; Postgres keeps the metadata, RLS, roles, retention and audit model shown here (BQP `evidence_pack`). See #1224.

## Contents

1. [Purpose and scope](#purpose-and-scope)
2. [Layout](#layout)
3. [Encryption flow](#encryption-flow)
4. [Setup](#setup)
5. [Daily operations](#daily-operations)
6. [Retention](#retention)
7. [Backup and disaster recovery](#backup-and-disaster-recovery)
8. [Security controls](#security-controls)
9. [Limitations](#limitations)
10. [Troubleshooting](#troubleshooting)
11. [Verification](#verification)

## Purpose and scope

Evidence packs live in an `evidence` schema of the same PostgreSQL that serves the CBOMkit fork; OpenBao holds only the keys. The database stores ciphertext: each pack is sealed with its own data key, and that key is wrapped by a tenant key in OpenBao transit.

| Job | Store |
| --- | --- |
| Evidence packs (every run of every IT asset) | PostgreSQL `evidence.pack`, ciphertext only |
| Tenant key encryption keys, signing key | OpenBao transit |
| CBOMs, portfolio tables, dashboard metrics | PostgreSQL `cbom` and `portfolio` schemas (CBOMkit fork) |
| Findings workflow | DefectDojo |
| Write-once archive for multi-year retention | Object storage with Object Lock |

## Layout

One row per run of one IT asset. The IT asset key is the same string as the CBOMkit fork's `projectIdentifier` and `portfolio.asset`, built only by `asset_key()` in `core/targets.py`.

```
PostgreSQL
├─ schema evidence
│   └─ pack            append-only, row-level security on tenant
├─ schema cbom         raw CBOMs, append-only (CBOMkit fork)
└─ schema portfolio    assets, systems, algorithm use, metrics (derived)
```

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `uuid` | Row id |
| `tenant` | `text` | Tenant; row-level security filters on it |
| `project` | `text` | System or engagement |
| `asset_key` | `text` | IT asset key, for example `endpoint/tls/example.com/443/example.com` |
| `run_id` | `text` | Run that produced the pack; unique per asset |
| `scanned_at` | `timestamptz` | Scan time |
| `pack_sha256` | `text` | SHA-256 of the plaintext pack |
| `pack_bytes` | `int` | Plaintext size |
| `nonce` | `bytea` | AES-GCM nonce for the pack |
| `ciphertext` | `bytea` | AES-256-GCM of the pack |
| `wrapped_dek` | `bytea` | Data key, wrapped by the tenant key in transit |
| `key_version` | `int` | Transit key version used to wrap |

Unique key: `(tenant, project, asset_key, run_id)`. Index: `(tenant, project, asset_key, scanned_at DESC)`.

## Encryption flow

The database never sees a plaintext pack or a plaintext data key.

1. qureddy-mcp asks transit for a data key: `bao write -f transit/datakey/plaintext/tenant-a-evidence` returns `plaintext` and `ciphertext`.
2. qureddy-mcp seals the pack with AES-256-GCM using `plaintext`, then drops `plaintext` from memory.
3. qureddy-mcp inserts `nonce`, `ciphertext` and the transit `ciphertext` (as `wrapped_dek`).
4. To read, qureddy-mcp sends `wrapped_dek` to `transit/decrypt/tenant-a-evidence`, gets the data key back, and opens the pack.

One transit key per tenant (`<tenant>-evidence`, type `aes256-gcm96`). Rotating it (`bao write -f transit/keys/<tenant>-evidence/rotate`) affects new packs only; `transit/rewrap` re-wraps old data keys without touching the packs.

## Setup

Run as the database owner. Replace `tenant-a` per tenant where shown.

**Step 1.** Create the schema and table.

```sql
CREATE SCHEMA evidence;
CREATE TABLE evidence.pack (
  id uuid PRIMARY KEY,
  tenant text NOT NULL, project text NOT NULL, asset_key text NOT NULL, run_id text NOT NULL,
  scanned_at timestamptz NOT NULL,
  pack_sha256 text NOT NULL, pack_bytes int NOT NULL,
  nonce bytea NOT NULL, ciphertext bytea NOT NULL, wrapped_dek bytea NOT NULL, key_version int NOT NULL,
  UNIQUE (tenant, project, asset_key, run_id));
CREATE INDEX ON evidence.pack (tenant, project, asset_key, scanned_at DESC);
```

**Step 2.** Turn on row-level security per tenant.

```sql
ALTER TABLE evidence.pack ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence.pack FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_rows ON evidence.pack
  USING (tenant = current_setting('qureddy.tenant', true))
  WITH CHECK (tenant = current_setting('qureddy.tenant', true));
```

Each connection sets its tenant first: `SELECT set_config('qureddy.tenant', 'tenant-a', false);`.

**Step 3.** Block updates and deletes, except deletes by the retention role.

```sql
CREATE FUNCTION evidence.block_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND current_user = 'qureddy_retention' THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'evidence.pack is append-only (% by %)', TG_OP, current_user;
END $$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON evidence.pack
  FOR EACH ROW EXECUTE FUNCTION evidence.block_change();
```

**Step 4.** Create the roles.

```sql
CREATE ROLE qureddy_writer LOGIN;    GRANT USAGE ON SCHEMA evidence TO qureddy_writer;
GRANT INSERT, SELECT ON evidence.pack TO qureddy_writer;
CREATE ROLE qureddy_retention LOGIN; GRANT USAGE ON SCHEMA evidence TO qureddy_retention;
GRANT SELECT, DELETE ON evidence.pack TO qureddy_retention;
CREATE ROLE evidence_auditor LOGIN;  GRANT USAGE ON SCHEMA evidence TO evidence_auditor;
GRANT SELECT ON evidence.pack TO evidence_auditor;
```

| Role | Gets | Never gets |
| --- | --- | --- |
| `qureddy_writer` | INSERT, SELECT on its tenant's rows | UPDATE, DELETE |
| `qureddy_retention` | SELECT, DELETE (old runs only, by job) | INSERT, UPDATE |
| `evidence_auditor` | SELECT on its tenant's rows | any write |
| owner / superuser | break-glass only | routine use |

**Step 5.** Create one transit key per tenant in OpenBao.

```bash
bao secrets enable transit
bao write -f transit/keys/tenant-a-evidence type=aes256-gcm96
```

**Step 6.** Harden the server.

- TLS on every connection (`ssl = on`); client certificates for `qureddy_writer` (`hostssl … cert` in `pg_hba.conf`).
- `pgaudit` with `pgaudit.log = 'read, write, role'` on the `evidence` schema, so every read of evidence is logged.
- Run on an operating system in FIPS mode when the deployment handles CUI.
- Volume encryption on the data directory. `pg_tde` is optional here because packs are already ciphertext.

## Daily operations

| Task | SQL or command |
| --- | --- |
| Write a run | `INSERT INTO evidence.pack VALUES (…)` with the sealed pack (Encryption flow) |
| Latest run of an asset | `SELECT … FROM evidence.pack WHERE tenant=$1 AND project=$2 AND asset_key=$3 ORDER BY scanned_at DESC LIMIT 1` |
| History of an asset | `SELECT run_id, scanned_at, pack_sha256, pack_bytes FROM evidence.pack WHERE asset_key=$1 ORDER BY scanned_at DESC` |
| One run of a whole job | `SELECT asset_key, pack_sha256 FROM evidence.pack WHERE run_id=$1` |
| Export a pack | `qureddy_export_evidence(asset, run_id)` (planned): decrypt, check `pack_sha256`, `epack verify`, return the file |
| Drift between two runs | export both, then `epack diff run-a.epack run-b.epack` |

A duplicate `(tenant, project, asset_key, run_id)` is refused by the unique key, so a retried write cannot create a second copy.

## Retention

The retention job runs daily as `qureddy_retention` and keeps the newest N runs per asset (N per project, from its data classification).

```sql
DELETE FROM evidence.pack p USING (
  SELECT id, row_number() OVER (PARTITION BY tenant, project, asset_key
                                ORDER BY scanned_at DESC, run_id DESC) AS rn
  FROM evidence.pack) k
WHERE p.id = k.id AND k.rn > $1;
```

Before a run ages out, copy its pack to Object Lock storage when the project's retention requires it. Tested: 5,000 rows removed in 39 ms, leaving 5 runs per asset.

## Backup and disaster recovery

| Need | How |
| --- | --- |
| Point-in-time recovery | pgBackRest: full weekly, differential daily, continuous WAL archive to object storage |
| Warm standby | Streaming replication to a second site; promote on failure |
| Restore test | Monthly: restore to a scratch instance, decrypt one pack per tenant, check `pack_sha256` |
| Key loss | Packs are unreadable without the tenant transit key: back up OpenBao (Raft snapshots) on the same schedule and store the unseal or recovery keys separately |

## Security controls

| Control | How | Tested |
| --- | --- | --- |
| No plaintext in the database | Pack sealed before insert; CBOM text absent from `ciphertext` | Yes |
| Tenant isolation, rows | Row-level security, forced for the owner too | Yes |
| Tenant isolation, keys | One transit key per tenant; tenant B's key cannot unwrap tenant A's data key | Yes |
| Append-only | Grants (INSERT, SELECT) plus a trigger that also stops the owner | Yes |
| No duplicate runs | Unique key | Yes |
| Read audit | `pgaudit` | Not in the test (extension not installed there) |
| Transport | TLS with client certificates | Not in the test |
| Tamper evidence | epack signature plus `pack_sha256` | Digest yes; signature not in the test |

A superuser can still `ALTER TABLE … DISABLE TRIGGER`. The database is append-only for every routine role, not write-once: Object Lock is the write-once copy.

## Limitations

| # | Limitation | Severity | Mitigation |
| --- | --- | --- | --- |
| 1 | Not write-once against a superuser | Medium | Object Lock archive; superuser access break-glass only and audited |
| 2 | Key custody still in OpenBao, so FIPS for the data keys depends on OpenBao or a KMS | High for CUI | Use a FIPS-validated key holder (vendor FIPS OpenBao image, HSM, or a cloud KMS FIPS endpoint) for the tenant keys |
| 3 | epack CLI cannot sign with a transit-held key | Medium | Same transit signer as the OpenBao design |
| 4 | Read audit needs `pgaudit`, which must be installed and tuned | Medium | Ship it in the database image; alert on evidence reads outside qureddy-mcp |
| 5 | No built-in download UI | Low | `qureddy_export_evidence` |
| 6 | Reverses "no QuReddy database" (#1224) | Low | The PostgreSQL already exists for the CBOMkit fork; this adds a schema, not a server |

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `permission denied for table pack` on UPDATE or DELETE | Working as designed | Write a new run instead |
| `evidence.pack is append-only` | Trigger stopped a change | Same; use the retention role for deletes |
| `new row violates row-level security policy` | Session tenant differs from the row's tenant | Set `qureddy.tenant` on the connection first |
| `duplicate key value violates unique constraint` | Same run written twice | Safe to ignore on retry |
| Decrypt fails with an authentication error | Wrong tenant key, or a changed row | Check the tenant; compare `pack_sha256`; read the `pgaudit` log |
| Reads return zero rows | `qureddy.tenant` not set | Set it; row-level security hides every row otherwise |

## Verification

`scripts/postgres_evidence_test.py` builds the schema on a scratch PostgreSQL, loads 1,000 assets × 10 runs of sealed packs made from QuReddy's golden CBOM, and checks the controls above. Results on PostgreSQL 16.15, 2026-12-13:

| Check | Result |
| --- | --- |
| Load 10,000 sealed packs, including per-pack encryption | 2.6 s |
| Table size, including indexes | 25 MB for 10,000 packs (plain pack about 1.9 KB in the test) |
| Read latest pack, decrypt, digest matches | Pass, 0.6 ms |
| History of one asset | Pass, 10 runs |
| Duplicate run refused | Pass |
| Writer cannot UPDATE or DELETE | Pass |
| Owner UPDATE stopped by trigger | Pass |
| Tenant B sees no tenant A rows; cannot insert one | Pass |
| Tenant B key cannot unwrap a tenant A data key | Pass |
| No plaintext in the database | Pass |
| 3 MiB pack stored and read back | Pass |
| Retention keeps the newest 5 runs per asset | Pass, 5,000 rows in 39 ms |
| Auditor reads, cannot insert | Pass |

The tenant key in the test is a local AES key standing in for OpenBao transit; the transit calls themselves are not exercised. Packs in the test hold the CBOM only, so production packs (all bundle files) will be larger, about 5 KB.

```bash
python3 scripts/postgres_evidence_test.py tests/golden/cbom.golden
```

It needs a scratch PostgreSQL on `/tmp:5499` and the `psycopg` and `cryptography` packages.
