#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# openbao_governance_test.sh
# Pressure test of the QuReddy OpenBao design: namespace = tenant, KV mount = project,
# key = IT asset, KV version = run, runs/<id> = run manifest.
#
# Starts a throwaway OpenBao with Raft storage (real 1 MiB entry limit) on 127.0.0.1:8299,
# runs the checks, prints PASS/FAIL per check, then stops the server and removes its data.
#
# Needs: bao, jq, base64. Optional: epack (real evidence packs; otherwise zip is used).
# Usage: ./openbao_governance_test.sh /path/to/qureddy/tests/golden/cbom.golden
set -u
CBOM="${1:?usage: $0 <cbom.json>}"
command -v bao >/dev/null || { echo "bao not found"; exit 2; }
command -v jq  >/dev/null || { echo "jq not found"; exit 2; }

D="$(mktemp -d)"; export BAO_ADDR="http://127.0.0.1:8299"
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  PASS  %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL  %s\n' "$1"; }
expect_ok()   { if "$@" >/dev/null 2>&1; then ok "$LABEL"; else bad "$LABEL"; fi; }
expect_fail() { if "$@" >/dev/null 2>&1; then bad "$LABEL"; else ok "$LABEL"; fi; }
cleanup() { [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null; rm -rf "$D"; }
trap cleanup EXIT

cat > "$D/c.hcl" <<EOF
storage "raft" { path = "$D/raft"  node_id = "n1" }
listener "tcp" { address = "127.0.0.1:8299"  tls_disable = true }
api_addr = "http://127.0.0.1:8299"
cluster_addr = "http://127.0.0.1:8300"
disable_mlock = true
EOF
mkdir -p "$D/raft"
bao server -config="$D/c.hcl" > "$D/server.log" 2>&1 & PID=$!
for i in $(seq 1 30); do bao status >/dev/null 2>&1; [ $? -ne 1 ] && break; sleep 0.5; done
INIT=$(bao operator init -key-shares=1 -key-threshold=1 -format=json)
bao operator unseal "$(echo "$INIT" | jq -r '.unseal_keys_b64[0]')" >/dev/null
export BAO_TOKEN="$(echo "$INIT" | jq -r .root_token)"
for i in $(seq 1 30); do bao status -format=json 2>/dev/null | jq -e '.sealed==false' >/dev/null && break; sleep 0.5; done
echo "OpenBao: $(bao version)"

# ---- setup (root): two tenants, one project mount each, server role per tenant
POLICY='
path "scans-proj1/data/assets/*"     { capabilities = ["create", "update", "read"] }
path "scans-proj1/metadata/assets/*" { capabilities = ["read"] }
path "scans-proj1/data/runs/*"       { capabilities = ["create", "update", "read"] }
path "scans-proj1/metadata/runs"     { capabilities = ["list"] }
path "scans-proj1/metadata/runs/"    { capabilities = ["list"] }
path "scans-proj1/delete/*"          { capabilities = ["deny"] }
path "scans-proj1/destroy/*"         { capabilities = ["deny"] }
'
for T in tenant-a tenant-b; do
  bao namespace create "$T" >/dev/null
  BAO_NAMESPACE=$T bao secrets enable -path=scans-proj1 -version=2 kv >/dev/null
  BAO_NAMESPACE=$T bao write scans-proj1/config max_versions=10 cas_required=true >/dev/null
  echo "$POLICY" | BAO_NAMESPACE=$T bao policy write qureddy-server - >/dev/null
done
TOK_A=$(BAO_NAMESPACE=tenant-a bao token create -policy=qureddy-server -format=json | jq -r .auth.client_token)
TOK_B=$(BAO_NAMESPACE=tenant-b bao token create -policy=qureddy-server -format=json | jq -r .auth.client_token)
A() { BAO_NAMESPACE=tenant-a BAO_TOKEN=$TOK_A bao "$@"; }
B() { BAO_NAMESPACE=tenant-b BAO_TOKEN=$TOK_B bao "$@"; }
KEY="assets/endpoint/tls/example.com/443/example.com"

# ---- build packs
pack() {  # pack <n> -> $D/run<n>.pack
  if command -v epack >/dev/null; then
    epack build "$D/run$1.epack" "$CBOM" --stream "qureddy/tenant-a/proj1" --force >/dev/null 2>&1 \
      && cp "$D/run$1.epack" "$D/run$1.pack" && return 0
  fi
  (cd "$(dirname "$CBOM")" && zip -q -X "$D/run$1.pack" "$(basename "$CBOM")")
}
echo "Packs: $(command -v epack >/dev/null && echo epack || echo 'zip (epack not on PATH: epack checks NOT RUN)')"

echo "== Writes and runs"
for n in $(seq 1 11); do
  pack "$n"; base64 < "$D/run$n.pack" | tr -d '\n' > "$D/run$n.b64"
  SHA=$(shasum -a 256 "$D/run$n.pack" | cut -d' ' -f1)
  A kv put -mount=scans-proj1 -cas=$((n-1)) "$KEY" epack_b64=@"$D/run$n.b64" \
      pack_sha256="$SHA" verdict=transitional_hybrid scanned_at="2026-12-$(printf %02d "$n")T00:00:00Z" >/dev/null 2>"$D/err" \
    || { echo "    write $n failed: $(head -1 "$D/err")"; }
done
META=$(A kv metadata get -format=json -mount=scans-proj1 "$KEY")
CUR=$(echo "$META" | jq -r .data.current_version); OLD=$(echo "$META" | jq -r .data.oldest_version)
LABEL="11 CAS writes accepted (current_version=$CUR)"; [ "$CUR" = 11 ] && ok "$LABEL" || bad "$LABEL"
LABEL="rolling window: oldest_version=$OLD (v1 dropped, 10 kept)"; [ "$OLD" = 2 ] && ok "$LABEL" || bad "$LABEL"
LABEL="version history readable in 1 call ($(echo "$META" | jq '.data.versions|length') versions with created_time)"
echo "$META" | jq -e '.data.versions["11"].created_time' >/dev/null && ok "$LABEL" || bad "$LABEL"

LABEL="stale CAS rejected (cas=5 while current=11)"
expect_fail A kv put -mount=scans-proj1 -cas=5 "$KEY" verdict=x
LABEL="write without cas rejected (cas_required=true)"
expect_fail A kv put -mount=scans-proj1 "$KEY" verdict=x

A kv get -mount=scans-proj1 -version=11 -format=json "$KEY" | jq -r .data.data.epack_b64 | base64 -d > "$D/back.pack"
LABEL="round trip: pack read back byte-identical (sha256)"
[ "$(shasum -a 256 < "$D/back.pack" | cut -d' ' -f1)" = "$(shasum -a 256 < "$D/run11.pack" | cut -d' ' -f1)" ] && ok "$LABEL" || bad "$LABEL"
LABEL="old run readable by version (v5)"
expect_ok A kv get -mount=scans-proj1 -version=5 "$KEY"
LABEL="dropped run gone (v1)"
if A kv get -mount=scans-proj1 -version=1 -format=json "$KEY" 2>/dev/null | jq -e '.data.data' >/dev/null; then bad "$LABEL"; else ok "$LABEL"; fi

echo "== Access policy"
LABEL="server role cannot list assets (inventory stays hidden)"
expect_fail A kv list -mount=scans-proj1 assets/
LABEL="server role cannot delete a run"
expect_fail A kv delete -mount=scans-proj1 "$KEY"
LABEL="server role cannot destroy a run"
expect_fail A kv destroy -mount=scans-proj1 -versions=3 "$KEY"
LABEL="server role cannot change key metadata (e.g. lower max_versions)"
expect_fail A kv metadata put -mount=scans-proj1 -max-versions=1 "$KEY"

echo "== Run manifests"
for r in run-001 run-002; do
  A kv put -mount=scans-proj1 -cas=0 "runs/$r" written="[{\"asset\":\"$KEY\",\"version\":11}]" ready=1 not_ready=0 >/dev/null
done
LABEL="run manifests listable ($(A kv list -mount=scans-proj1 -format=json runs/ 2>/dev/null | jq -c .))"
expect_ok A kv list -mount=scans-proj1 runs/

echo "== Tenant isolation"
LABEL="tenant-b token cannot read tenant-a asset"
expect_fail B kv get -mount=scans-proj1 "$KEY"
LABEL="tenant-a token cannot reach tenant-b by namespace path"
expect_fail env BAO_NAMESPACE=tenant-b BAO_TOKEN=$TOK_A bao kv get -mount=scans-proj1 "$KEY"

echo "== Size limit (Raft max_entry_size)"
head -c 600000  /dev/urandom | base64 | tr -d '\n' > "$D/m.b64"   # ~800 KB
head -c 1100000 /dev/urandom | base64 | tr -d '\n' > "$D/l.b64"   # ~1.47 MB
LABEL="~800 KB pack accepted"
expect_ok A kv put -mount=scans-proj1 -cas=0 assets/image/size-ok epack_b64=@"$D/m.b64"
LABEL="~1.47 MB pack rejected (needs the spill-to-object-store rule)"
expect_fail A kv put -mount=scans-proj1 -cas=0 assets/image/size-big epack_b64=@"$D/l.b64"

if command -v epack >/dev/null; then
  echo "== epack"
  LABEL="epack verify on the pack read back from OpenBao"
  cp "$D/back.pack" "$D/back.epack"; expect_ok epack verify "$D/back.epack"
  LABEL="epack diff between two runs"
  expect_ok epack diff "$D/run10.epack" "$D/run11.epack"
fi

echo; echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
