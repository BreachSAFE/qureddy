# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Pressure test: evidence packs in Postgres 16 (option B), keys held outside the database.

Design under test
- evidence.pack: append-only, one row per (tenant, project, asset, run); ciphertext only.
- Envelope encryption: a fresh AES-256-GCM data key per pack, wrapped by a tenant key
  encryption key. The KEK stands in for OpenBao transit (`transit/datakey`); the database
  never sees a plaintext pack or plaintext data key.
- Row-level security per tenant; the writer role may INSERT and SELECT only.
- A trigger blocks UPDATE and DELETE for every role except the retention role.

Synthetic packs: zip of QuReddy's golden CBOM (real file), varied per run.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import time
import uuid
import zipfile
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

GOLDEN = Path(sys.argv[1]).read_bytes()
ADMIN = "host=/tmp port=5499 user=postgres dbname=postgres"
RUNS = 10
KEEP = 5
KEK = {
    t: AESGCM.generate_key(bit_length=256) for t in ("tenant-a", "tenant-b")
}  # stand-in for transit

SCHEMA = """
DROP SCHEMA IF EXISTS evidence CASCADE;
DROP ROLE IF EXISTS qureddy_writer; DROP ROLE IF EXISTS qureddy_retention; DROP ROLE IF EXISTS auditor_a;
CREATE SCHEMA evidence;
CREATE TABLE evidence.pack (
  id            uuid PRIMARY KEY,
  tenant        text NOT NULL,
  project       text NOT NULL,
  asset_key     text NOT NULL,
  run_id        text NOT NULL,
  scanned_at    timestamptz NOT NULL,
  pack_sha256   text NOT NULL,          -- digest of the plaintext pack
  pack_bytes    int  NOT NULL,
  nonce         bytea NOT NULL,
  ciphertext    bytea NOT NULL,         -- AES-256-GCM(pack)
  wrapped_dek   bytea NOT NULL,         -- data key wrapped by the tenant KEK (transit)
  key_version   int  NOT NULL,
  UNIQUE (tenant, project, asset_key, run_id));
CREATE INDEX ON evidence.pack (tenant, project, asset_key, scanned_at DESC);
ALTER TABLE evidence.pack ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence.pack FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_rows ON evidence.pack
  USING (tenant = current_setting('qureddy.tenant', true))
  WITH CHECK (tenant = current_setting('qureddy.tenant', true));
CREATE FUNCTION evidence.block_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND current_user = 'qureddy_retention' THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'evidence.pack is append-only (% by %)', TG_OP, current_user;
END $$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON evidence.pack
  FOR EACH ROW EXECUTE FUNCTION evidence.block_change();
CREATE ROLE qureddy_writer LOGIN;   GRANT USAGE ON SCHEMA evidence TO qureddy_writer;
GRANT INSERT, SELECT ON evidence.pack TO qureddy_writer;
CREATE ROLE qureddy_retention LOGIN; GRANT USAGE ON SCHEMA evidence TO qureddy_retention;
GRANT SELECT, DELETE ON evidence.pack TO qureddy_retention;
CREATE ROLE auditor_a LOGIN;        GRANT USAGE ON SCHEMA evidence TO auditor_a;
GRANT SELECT ON evidence.pack TO auditor_a;
"""


def make_pack(asset, run):
    """Zip a pack that holds the golden CBOM, renamed for one asset."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps({"asset": asset, "run": run}))
        z.writestr("artifacts/scan.cdx.json", GOLDEN.replace(b"example.com", asset.encode()))
    return buf.getvalue()


def seal(tenant, pack):
    """Encrypt a pack with a fresh data key; wrap the data key with the tenant KEK."""
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, pack, None)
    wn = os.urandom(12)
    wrapped = wn + AESGCM(KEK[tenant]).encrypt(wn, dek, None)
    return nonce, ct, wrapped


def unseal(tenant, nonce, ct, wrapped):
    """Unwrap the data key with the tenant KEK and decrypt the pack."""
    dek = AESGCM(KEK[tenant]).decrypt(bytes(wrapped[:12]), bytes(wrapped[12:]), None)
    return AESGCM(dek).decrypt(bytes(nonce), bytes(ct), None)


def as_role(role, tenant):
    """Open a connection as a database role with the session tenant set."""
    con = psycopg.connect(f"host=/tmp port=5499 user={role} dbname=postgres", autocommit=True)
    con.execute("SELECT set_config('qureddy.tenant', %s, false)", (tenant,))
    return con


def insert(cur, tenant, asset, run, pack):
    """Seal a pack and insert it as one run of one asset."""
    nonce, ct, wrapped = seal(tenant, pack)
    cur.execute(
        "INSERT INTO evidence.pack VALUES (%s,%s,%s,%s,%s,now(),%s,%s,%s,%s,%s,1)",
        (
            uuid.uuid4(),
            tenant,
            "proj1",
            asset,
            run,
            hashlib.sha256(pack).hexdigest(),
            len(pack),
            nonce,
            ct,
            wrapped,
        ),
    )


def check(results, name, fn, expect_error=False):
    """Record PASS/FAIL. With expect_error, the operation must raise to pass."""
    try:
        ok = fn()
        if expect_error:
            ok = "FAIL (operation was allowed)"
    except Exception as e:  # noqa: BLE001 - a test harness reports every failure
        msg = (str(e).splitlines() or [type(e).__name__])[0][:80]
        ok = f"PASS (refused: {msg})" if expect_error else f"FAIL ({msg})"
    results.append((name, ok if ok else "FAIL"))


def main():  # noqa: PLR0915 - one linear test script reads best top to bottom
    """Build the schema, load packs, run every check and print the results."""
    out = []
    with psycopg.connect(ADMIN, autocommit=True) as con:
        con.execute(SCHEMA)
    w = as_role("qureddy_writer", "tenant-a")
    cur = w.cursor()

    # load: 1,000 assets x 10 runs for tenant-a
    t = time.perf_counter()
    for run in range(RUNS):
        for i in range(1000):
            insert(
                cur,
                "tenant-a",
                f"endpoint/tls/host{i:04d}.agency.gov/443/-",
                f"run-{run:02d}",
                make_pack(f"host{i:04d}.agency.gov", run),
            )
    load_s = time.perf_counter() - t
    with psycopg.connect(ADMIN, autocommit=True) as con:
        size, n, avg_plain = con.execute(
            "SELECT pg_size_pretty(pg_total_relation_size('evidence.pack')), count(*), avg(pack_bytes)::int"
            " FROM evidence.pack"
        ).fetchone()
    out.append(("load 10,000 sealed packs (incl. per-pack encryption)", f"{load_s:.1f} s"))
    out.append(("table size incl. indexes", f"{size} for {n} packs (plain pack avg {avg_plain} B)"))

    a = "endpoint/tls/host0007.agency.gov/443/-"
    pick = "SELECT nonce, ciphertext, wrapped_dek FROM evidence.pack"

    def latest_roundtrip():
        t = time.perf_counter()
        row = cur.execute(
            "SELECT nonce, ciphertext, wrapped_dek, pack_sha256 FROM evidence.pack"
            " WHERE tenant='tenant-a' AND project='proj1' AND asset_key=%s"
            " ORDER BY scanned_at DESC LIMIT 1",
            (a,),
        ).fetchone()
        pack = unseal("tenant-a", row[0], row[1], row[2])
        ms = (time.perf_counter() - t) * 1000
        return hashlib.sha256(pack).hexdigest() == row[3] and f"PASS ({ms:.1f} ms, digest matches)"

    def history():
        count = cur.execute(
            "SELECT count(*) FROM evidence.pack WHERE asset_key=%s", (a,)
        ).fetchone()[0]
        return count == RUNS and f"PASS ({count} runs)"

    def owner_update():
        with psycopg.connect(ADMIN, autocommit=True) as admin:
            admin.execute("UPDATE evidence.pack SET pack_bytes=0")

    b = as_role("qureddy_writer", "tenant-b")

    def tenant_b_sees_none():
        return b.execute("SELECT count(*) FROM evidence.pack").fetchone()[0] == 0 and "PASS"

    def no_plaintext():
        ct = bytes(cur.execute("SELECT ciphertext FROM evidence.pack LIMIT 1").fetchone()[0])
        return b"cryptoProperties" not in ct and "PASS"

    big = os.urandom(3 * 1024 * 1024)

    def big_pack():
        insert(cur, "tenant-a", "image/sha256-big", "run-00", big)
        row = cur.execute(pick + " WHERE asset_key='image/sha256-big'").fetchone()
        return unseal("tenant-a", *row) == big and "PASS"

    check(out, "read latest pack, decrypt, digest matches", latest_roundtrip)
    check(out, "history of one asset (10 runs)", history)
    check(
        out,
        "duplicate run rejected (unique key)",
        lambda: insert(cur, "tenant-a", a, "run-09", b"x"),
        expect_error=True,
    )
    check(
        out,
        "writer cannot UPDATE",
        lambda: cur.execute("UPDATE evidence.pack SET pack_bytes=0"),
        expect_error=True,
    )
    check(
        out,
        "writer cannot DELETE",
        lambda: cur.execute("DELETE FROM evidence.pack"),
        expect_error=True,
    )
    check(
        out,
        "table owner (superuser) UPDATE also blocked by trigger",
        owner_update,
        expect_error=True,
    )
    check(out, "tenant-b session sees 0 tenant-a rows (RLS)", tenant_b_sees_none)
    check(
        out,
        "tenant-b cannot insert a tenant-a row (RLS check)",
        lambda: insert(b.cursor(), "tenant-a", "x", "r", b"x"),
        expect_error=True,
    )
    check(
        out,
        "tenant-b KEK cannot unwrap a tenant-a data key",
        lambda: unseal("tenant-b", *cur.execute(pick + " LIMIT 1").fetchone()),
        expect_error=True,
    )
    check(out, "database holds no plaintext (CBOM text absent from ciphertext)", no_plaintext)
    check(out, "3 MiB pack stored and read back (no 1 MiB limit)", big_pack)

    r = as_role("qureddy_retention", "tenant-a")

    def retention():
        t = time.perf_counter()
        n = r.execute(
            """DELETE FROM evidence.pack p USING (
              SELECT id, row_number() OVER (
                PARTITION BY tenant, project, asset_key ORDER BY scanned_at DESC, run_id DESC) rn
              FROM evidence.pack) k WHERE p.id = k.id AND k.rn > %s""",
            (KEEP,),
        ).rowcount
        ms = (time.perf_counter() - t) * 1000
        left = cur.execute(
            "SELECT count(*) FROM evidence.pack WHERE asset_key=%s", (a,)
        ).fetchone()[0]
        return left == KEEP and f"PASS (deleted {n} rows in {ms:.0f} ms, 5 runs kept per asset)"

    check(out, "retention role keeps last 5 runs per asset", retention)

    auditor = as_role("auditor_a", "tenant-a")
    auditor.execute("SELECT count(*) FROM evidence.pack").fetchone()
    check(
        out,
        "auditor can read but not insert",
        lambda: insert(auditor.cursor(), "tenant-a", "x", "r", b"x"),
        expect_error=True,
    )

    for name, res in out:
        print(f"{name:62} {res}")


if __name__ == "__main__":
    main()
