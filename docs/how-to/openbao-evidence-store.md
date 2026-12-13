<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
-->

# How to run the OpenBao evidence store

Status: design, verified by `scripts/openbao_governance_test.sh` (not yet run). Decision record: [MCP server ADR §4.8](../architecture/mcp-server-adr.md#48-storage-cbomkit-defectdojo-openbao-no-qureddy-database). As of 2026-12-13.

> **Rejected option, kept as a record (2026-12-13).** Evidence packs are not stored in OpenBao KV. OpenBao keeps the key and secret roles described here (transit signing, credentials); packs go to encrypted object storage with metadata in BQP Postgres. See [OpenBao vs Postgres for evidence](../explanation/openbao-vs-postgres-evidence.md) and #1224.

## Contents

1. [Purpose and scope](#purpose-and-scope)
2. [Layout](#layout)
3. [Setup](#setup)
4. [Daily operations](#daily-operations)
5. [Limits and retention](#limits-and-retention)
6. [Limitations and blockers](#limitations-and-blockers)
7. [Security controls](#security-controls)
8. [Troubleshooting](#troubleshooting)
9. [Evidence packs and auditor access](#evidence-packs-and-auditor-access)
10. [Verification](#verification)

## Purpose and scope

OpenBao holds two things for QuReddy: the keys, and the last N signed evidence packs (epacks) for each IT asset. Dashboards, fleet search and trends read the CBOMkit fork's Postgres instead, because OpenBao looks up by exact key only.

| Job | Store |
| --- | --- |
| Signing and encryption keys (packs, temporary files, the `pg_tde` key) | OpenBao transit |
| Last 10 runs per IT asset, as epacks | OpenBao KV v2 |
| Run manifests (which asset versions a run wrote) | OpenBao KV v2 |
| Current inventory, search, trends, dashboard metrics | CBOMkit fork Postgres |
| Findings workflow | DefectDojo |
| Packs over 900 KB; multi-year retention | Object storage with Object Lock; KV keeps a pointer |

Audience: whoever operates the QuReddy stack. Status: design, pending the 20-check test in the last section.

## Layout

Each tenant gets a namespace, each project gets a KV v2 mount, each IT asset gets one key, and each run of that asset is one version of its key.

```
namespace  <tenant>/                      customer or org: own auth, policies, tokens
├─ transit/                               this tenant's signing and encryption keys
└─ scans-<project>/      (kv-v2)          project = system (FISMA ID or CMDB ID)
   ├─ assets/endpoint/tls/example.com/443/example.com
   │     v2 … v11   = the last 10 runs (one epack each)
   ├─ runs/<run_id>                       run manifest
   └─ rollups/<date>                      optional dashboard counts
```

| Level | OpenBao construct | Example |
| --- | --- | --- |
| Tenant | Namespace | `tenant-a/` |
| Project (system) | KV v2 mount | `scans-proj1/` |
| IT asset | Key under `assets/` | `assets/endpoint/tls/example.com/443/example.com` |
| Run of one asset | KV version | v11 |
| Run of a whole job | Key under `runs/` | `runs/run-2026-12-12-001` |

**IT asset key rules** (built only by `asset_key()` in `core/targets.py`):

- Type first: `endpoint/`, `certificate/`, `image/`.
- Endpoints: `<scheme>/<host>/<port>/<sni>`, lowercase host, IPv6 in brackets, `-` when there is no SNI.
- Certificates: SHA-256 fingerprint. Images: digest.
- The same key is the CBOMkit fork's `projectIdentifier` and the `portfolio.asset` primary key.

**Value stored per run:** `epack_b64` (the pack), `pack_sha256`, `scan_id`, `scanned_at`, `resolved_ip`, `verdict`. Keep `verdict` in the data, not in `custom_metadata` (see Security controls).

## Setup

Run as an operator token in the root namespace. Repeat steps 2 to 5 for each project.

**Step 1.** Create the tenant namespace and its transit engine.

```bash
bao namespace create tenant-a
BAO_NAMESPACE=tenant-a bao secrets enable transit
BAO_NAMESPACE=tenant-a bao write -f transit/keys/qureddy-pack-sign type=ecdsa-p256
BAO_NAMESPACE=tenant-a bao write -f transit/keys/qureddy-tmp type=aes256-gcm96
```

**Step 2.** Create the project mount.

```bash
BAO_NAMESPACE=tenant-a bao secrets enable -path=scans-proj1 -version=2 kv
```

**Step 3.** Require CAS on every write and keep 10 runs per asset.

```bash
BAO_NAMESPACE=tenant-a bao write scans-proj1/config max_versions=10 cas_required=true
```

**Step 4.** Write the server role's policy.

```hcl
path "scans-proj1/data/assets/*"     { capabilities = ["create", "update", "read"] }
path "scans-proj1/metadata/assets/*" { capabilities = ["read"] }
path "scans-proj1/data/runs/*"       { capabilities = ["create", "update", "read"] }
path "scans-proj1/metadata/runs"     { capabilities = ["list"] }
path "scans-proj1/metadata/runs/"    { capabilities = ["list"] }
path "scans-proj1/delete/*"          { capabilities = ["deny"] }
path "scans-proj1/destroy/*"         { capabilities = ["deny"] }
```

```bash
BAO_NAMESPACE=tenant-a bao policy write qureddy-server qureddy-server.hcl
```

**Step 5.** Issue the qureddy-mcp token from an auth method in the tenant namespace (AppRole or JWT from the workload's identity). For a lab only:

```bash
BAO_NAMESPACE=tenant-a bao token create -policy=qureddy-server -ttl=1h
```

Separate roles for other readers:

| Role | Gets | Never gets |
| --- | --- | --- |
| qureddy-server | write and read assets and runs, read metadata, list runs | list assets, delete, destroy, metadata writes |
| auditor | read `data/assets/*` and `metadata/assets/*` | any write |
| retention-job | delete on `runs/*` older than the retention window | assets |
| operator | everything, in break-glass only |  |

## Daily operations

Every write is a check-and-set: read the current version, then write with `cas` equal to it. A second scan of the same asset at the same moment fails instead of overwriting.

**Write one asset's run** (qureddy-mcp does this after each scan):

```bash
K=assets/endpoint/tls/example.com/443/example.com
CUR=$(bao kv metadata get -mount=scans-proj1 -format=json "$K" 2>/dev/null | jq -r '.data.current_version // 0')
bao kv put -mount=scans-proj1 -cas="$CUR" "$K" \
  epack_b64=@run.b64 pack_sha256="$SHA" scan_id="$SCAN_ID" \
  scanned_at="$TS" resolved_ip="$IP" verdict=transitional_hybrid
```

**Write the run manifest** after all assets in the job are written:

```bash
bao kv put -mount=scans-proj1 -cas=0 runs/$RUN_ID \
  written='[{"asset":"assets/endpoint/tls/example.com/443/example.com","version":11}]' \
  ready=41 not_ready=9
```

| Task | Command | Calls |
| --- | --- | --- |
| One asset's history (versions and times) | `bao kv metadata get -mount=scans-proj1 <key>` | 1 |
| Latest run | `bao kv get -mount=scans-proj1 <key>` | 1 |
| A past run | `bao kv get -mount=scans-proj1 -version=7 <key>` | 1 |
| Unpack a run | `bao kv get -field=epack_b64 … \| base64 -d > run.epack` | 1 |
| Verify a run | `epack verify run.epack`, then compare `shasum -a 256` with `pack_sha256` | 0 |
| Drift between two runs | `epack diff run10.epack run11.epack` | 2 reads |
| List runs of the project | `bao kv list -mount=scans-proj1 runs/` | 1 |
| One job's assets | `bao kv get -mount=scans-proj1 runs/<run_id>` | 1 |

**CAS conflict** (`check-and-set parameter did not match the current version`): another writer got there first. Read the current version again and retry once. A second conflict means two jobs are scanning the same asset; stop one.

## Limits and retention

Raft storage refuses any single entry over 1 MiB by default, and one KV version is one entry. A TLS pack is about 5 KB gzipped, so endpoints never come close; image and filesystem packs can.

| Limit | Value | Rule |
| --- | --- | --- |
| Raft `max_entry_size` | 1 MiB default | Spill any pack over 900 KB (after base64) to object storage; store `pack_uri` and `pack_sha256` in KV instead of `epack_b64` |
| Runs kept per asset | 10 (`max_versions`) | Raise per project when an auditor needs more, or export to Object Lock storage |
| Run manifests | Unlimited keys | Retention job deletes `runs/*` older than the window |
| Version age | `delete_version_after` (unset) | Set per project to match the data classification, e.g. 365 days for Confidential |
| Storage growth | about 5 to 7 KB per run, estimate | 1,000 assets × 10 runs is about 70 MB in Raft; snapshots grow with it |

**Retention job** (daily, retention-job role):

1. List `runs/`, read each manifest's `scanned_at`.
2. Delete manifests older than the window.
3. Leave `assets/*` alone: their window is `max_versions` and `delete_version_after`.

**Long-term evidence:** before a version drops out of the window, copy the pack to Object Lock storage if the project's retention says so. KV is the working set; Object Lock is the archive.

## Limitations and blockers

OpenBao fits the lab, the NIST demo and commercial deployments once the test passes. Federal CUI is blocked on FIPS and on in-OpenBao signing; multi-year retention and cross-site DR need object storage beside it.

| # | Limitation | Evidence | Severity | Mitigation |
| --- | --- | --- | --- | --- |
| 1 | Design not yet tested | `scripts/openbao_governance_test.sh` not run | High | Run it; it is the go/no-go |
| 2 | No FIPS-validated upstream OpenBao release found | Upstream lists none; a third-party image claims FIPS 140-3 ([Minimus](https://images.minimus.io/images/openbao-k8s-fips)); Go has a FIPS 140-3 mode ([go.dev](https://go.dev/doc/security/fips140)), which is not a product validation | High for CUI | Vendor FIPS image, or a Go FIPS-mode build with an attestation |
| 3 | No cross-cluster DR replication; no built-in automated snapshots | Cross-cluster replication is a non-goal of the standby-reads RFC ([RFC](https://openbao.org/docs/rfcs/standby-nodes-handle-read-requests)); [storage docs](https://openbao.org/docs/concepts/storage/) | Medium | Cron Raft snapshots to object storage; tested restores; RPO = snapshot interval |
| 4 | Not write-once | 10-version rolling window; operator or root can destroy versions | Medium | Deny for routine roles; Object Lock copy for audit retention |
| 5 | epack cannot sign with a transit-held key | CLI takes a PEM path only (`cmd/epack/cmd/sign.go:33`); the library accepts a `crypto.Signer` (`sign/sigstore/signer.go:45`), epack `08371bb` | Medium | Build a transit signer; until then a short-lived key copy and `--no-tlog` |
| 6 | Evidence writes share Raft with the keys | Large batches load the same storage other services' keys depend on | Medium | A separate OpenBao cluster or mount for scans |
| 7 | 1 MiB entry limit | Raft `max_entry_size` default | Low | Spill rule: object storage plus `pack_uri` |
| 8 | Key names reveal the target list | Paths appear in metadata, audit logs and the UI | Low | No `list` for the scanner role; confirm whether audit logs hash paths |
| 9 | Web UI download is a base64 string | KV values are strings | Low | `qureddy_export_evidence` as the normal path |
| 10 | Backups grow with evidence | Snapshots carry every pack; large snapshots can exceed default timeouts ([raft API](https://openbao.org/api-docs/system/storage/raft)) | Low | Retention window; separate scans cluster |
| 11 | Namespaces need a recent OpenBao | Read in the 2.7.x docs; the first version with namespaces is not confirmed | Low | Pin the version; the test fails early without namespaces |

| Use case | Status | Blocked by |
| --- | --- | --- |
| Lab, NIST demo, commercial single tenant | Ready once the test passes | 1 |
| Multi-tenant SaaS | Ready, if the pinned version has namespaces | 11 |
| Federal CUI//ISVI | Blocked | 2, 5 |
| Records retention of years | Needs Object Lock beside OpenBao | 4 |
| Image and filesystem scans | Pointer to object storage | 7 |
| High availability across sites | Not available in OpenBao today | 3 |
| Fleet search and dashboards | Out of scope: fork Postgres | none |
| Auditor self-service download | Needs the export tool | 9 |

## Security controls

The key list is the target inventory, so it is treated as sensitive: no role that runs scans can list it.

| Control | How | Why |
| --- | --- | --- |
| Asset keys unlistable | No `list` on `metadata/assets/*` for any routine role | Listing would reveal every scanned target |
| History cannot be erased by the scanner | `deny` on `delete/*` and `destroy/*` | A compromised scanner cannot remove evidence |
| History window cannot be shortened by the scanner | No `update` on `metadata/*` | Metadata writes could set `max_versions=1` and drop history |
| No lost writes | `cas_required=true` on the mount | Two scans of one asset cannot overwrite each other |
| Tenant isolation | One namespace per tenant, own auth and tokens | A tenant-B token cannot reach tenant-A paths |
| Tamper evidence | epack signature + `pack_sha256` in the same version | A changed pack fails `epack verify` and the digest |
| CUI signing | Sign with the transit key `qureddy-pack-sign`, never keyless Sigstore | Keyless signing writes to the public Rekor log |
| Audit | Enable a file audit device in the root namespace | Every read of evidence is logged |

Keep secrets out of `custom_metadata` and out of key names: both are readable by anyone with metadata read.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `check-and-set parameter did not match` | Another writer updated the asset first | Re-read `current_version`, retry once; a second conflict means two jobs overlap |
| `check-and-set parameter required` | Write sent without `-cas` | Always pass `-cas`; the mount requires it |
| Write fails on a large pack (entry too large) | Pack over the Raft entry limit | Use the spill rule: object storage + `pack_uri` |
| `permission denied` on `bao kv list assets/` | Working as designed | Use the run manifest or the CBOMkit fork to find assets |
| A past run is gone | It fell out of the 10-version window | Raise `max_versions` or archive to Object Lock before it drops |
| `epack verify` fails on a pack read back | Corruption or tampering | Compare `pack_sha256`; check the audit log for who wrote that version |
| OpenBao sealed or unreachable | Outage | qureddy-mcp keeps the encrypted pack locally with a TTL and retries; scans still run |
| Writes slow down during large batches | Raft heartbeats delayed by write volume | Put scans on their own cluster or mount, away from the keys other services depend on |

## Evidence packs and auditor access

What an auditor downloads is the evidence pack itself: one `.epack` per run of an IT asset, which verifies offline with the tenant's public key.

```
run-11.epack   (zip, about 5 KB)
├─ manifest.json            epack manifest: stream, sources, SHA-256 of every artifact
├─ artifacts/scan.json      canonical result
├─ artifacts/scan.cdx.json  CBOM (CycloneDX 1.7)
├─ artifacts/scan.jsonl     findings (DefectDojo import format)
├─ artifacts/scan.md        human-readable report
├─ artifacts/manifest.json  QuReddy bundle manifest (hashes)
└─ signature bundle         Sigstore bundle over the manifest digest
```

| Path | How | Result |
| --- | --- | --- |
| QuReddy (preferred) | `qureddy_export_evidence(asset, version)`, planned | Decodes, checks `pack_sha256`, runs `epack verify`, returns the file |
| CLI | `bao kv get -mount=scans-proj1 -version=7 -field=epack_b64 <key> \| base64 -d > run7.epack` | The file, unverified |
| OpenBao web UI | Open the key, pick the version, copy `epack_b64` | A base64 string; decode it to get the file |

**Auditor verification:**

1. `epack verify run-11.epack`: nothing changed since signing.
2. `shasum -a 256 run-11.epack` equals `pack_sha256` in OpenBao: it is the pack that was stored.
3. `epack diff run-10.epack run-11.epack`: what changed between scans.
4. Open `artifacts/scan.cdx.json` in the CBOM viewer: the 1:1 view of that scan.

**Auditor role:** read on `data/assets/*` and `metadata/assets/*`, plus `list` on `metadata/assets/*` so the web UI can browse. Auditors are entitled to the inventory; the scanner role still cannot list it. Every download is in the audit log.

**Signing (checked in epack `08371bb`):**

| Mode | epack support | Use |
| --- | --- | --- |
| Keyless (OIDC) | `epack sign` default | Not for CUI: records the signer in the public Rekor log |
| Local PEM key | `epack sign --key key.pem --no-tlog` (`cmd/epack/cmd/sign.go:33,37`) | Works today; the private key has to be on disk at signing time |
| Key held in OpenBao transit | The Go library accepts any `crypto.Signer` (`sign/sigstore/signer.go:45`); the CLI does not | Target: a small signer that calls transit `sign`, so the key never leaves OpenBao |

Until the transit signer exists, sign with `--key` on a short-lived tmpfs copy and `--no-tlog`.

## Verification

`scripts/openbao_governance_test.sh` proves this design on a throwaway OpenBao with Raft storage, then deletes it. It has not been run yet.

```bash
scripts/openbao_governance_test.sh ~/path/to/qureddy/tests/golden/cbom.golden
```

| Area | What it checks |
| --- | --- |
| Writes and runs | 11 CAS writes accepted; oldest version is 2 (v1 dropped); history readable in one call |
| CAS | Stale `cas` rejected; write without `cas` rejected |
| Evidence | Pack read back is byte-identical; v5 readable; v1 gone |
| Policy | Server role cannot list assets, delete, destroy, or change metadata |
| Run manifests | Written and listable |
| Tenants | Tenant-B token cannot read tenant-A; tenant-A token cannot reach tenant-B |
| Size | About 800 KB accepted; about 1.47 MB rejected |
| epack (if installed) | `epack verify` on the read-back pack; `epack diff` between two runs |

Go / no-go: any failure in CAS, the version window or the policy denials stops the design. A size or epack failure changes a rule, not the design.
