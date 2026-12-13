# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
# ruff: noqa: S311, PLR2004, PLR0915
# S311: random only shapes synthetic test data. PLR*: a linear test script reads best top to bottom.
"""Prototype of the translation layer in docs/reference/translation-layer.md.

Generates synthetic CycloneDX 1.7 CBOMs that carry the fields the specification
marks "new" (system, resolved IP, certificate and key fingerprints, issuer key id,
IR 8547 status), loads them into PostgreSQL with the specified algorithm, builds
the v1 metric views, and runs the seven conformance tests.

The CBOMs are synthetic: they test the translation rules, not scanner output.
Usage: python3 scripts/kg_prototype.py  (needs PostgreSQL on host=/tmp port=5499)
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta

import psycopg
from psycopg import sql


def q(template, s):
    """Compose SQL with the schema name quoted as an identifier."""
    return sql.SQL(template).format(s=sql.Identifier(s))


DSN = "host=/tmp port=5499 user=postgres dbname=postgres"
TENANT = "tenant-a"
ASSETS = 1000
SYSTEMS = 20
DAYS = 10
MIGRATION_DAY = 6
T0 = datetime(2026, 12, 1, tzinfo=UTC)

SCHEMA = """
DROP SCHEMA IF EXISTS {s} CASCADE; CREATE SCHEMA {s};
CREATE TABLE {s}.node (tenant text, id text, label text, props jsonb NOT NULL,
  updated_from text NOT NULL, updated_at timestamptz NOT NULL, PRIMARY KEY (tenant, id));
CREATE TABLE {s}.edge (tenant text, label text, src text, dst text, scope text,
  valid_from timestamptz NOT NULL, valid_to timestamptz, opened_by text NOT NULL, closed_by text,
  PRIMARY KEY (tenant, label, src, dst, scope, valid_from));
CREATE UNIQUE INDEX ON {s}.edge (tenant, label, src, dst, scope) WHERE valid_to IS NULL;
CREATE INDEX ON {s}.edge (tenant, dst) WHERE valid_to IS NULL;
CREATE INDEX ON {s}.edge (tenant, scope) WHERE valid_to IS NULL;
CREATE TABLE {s}.load (tenant text, serial text, asset text, ts timestamptz,
  loaded_at timestamptz DEFAULT now(), late boolean DEFAULT false, PRIMARY KEY (tenant, serial));
CREATE TABLE {s}.reject (tenant text, serial text, reason text, at timestamptz DEFAULT now());
"""

VIEWS = """
CREATE VIEW {s}.v1_pqc_path_coverage AS
SELECT c.tenant, c.src AS system, count(DISTINCT c.dst) AS assets,
       count(DISTINCT n.src) FILTER (WHERE (g.props->>'pqc')::boolean) AS assets_with_pqc
FROM {s}.edge c
LEFT JOIN {s}.edge n ON n.tenant=c.tenant AND n.src=c.dst AND n.label='NEGOTIATES' AND n.valid_to IS NULL
LEFT JOIN {s}.node g ON g.tenant=n.tenant AND g.id=n.dst
WHERE c.label='CONTAINS' AND c.valid_to IS NULL GROUP BY c.tenant, c.src;

CREATE MATERIALIZED VIEW {s}.v1_reach AS
WITH RECURSIVE r(tenant, asset, node, depth) AS (
  SELECT tenant, id, id, 0 FROM {s}.node WHERE label='ITAsset'
  UNION
  SELECT e.tenant, r.asset, e.dst, r.depth+1 FROM r
  JOIN {s}.edge e ON e.tenant=r.tenant AND e.src=r.node AND e.valid_to IS NULL
  WHERE r.depth < 4 AND e.label <> 'RESOLVES_TO')
SELECT DISTINCT tenant, asset, node FROM r WHERE depth > 0;
CREATE INDEX ON {s}.v1_reach (tenant, node);

CREATE VIEW {s}.v1_blast_radius AS
SELECT r.tenant, r.node, n.label, n.props->>'name' AS name,
       count(DISTINCT r.asset) AS assets, count(DISTINCT c.src) AS systems
FROM {s}.v1_reach r JOIN {s}.node n ON n.tenant=r.tenant AND n.id=r.node
LEFT JOIN {s}.edge c ON c.tenant=r.tenant AND c.dst=r.asset AND c.label='CONTAINS' AND c.valid_to IS NULL
WHERE n.label IN ('CA','Key','Algorithm') GROUP BY r.tenant, r.node, n.label, n.props->>'name';

CREATE VIEW {s}.v1_leverage AS
SELECT b.* FROM {s}.v1_blast_radius b JOIN {s}.node n ON n.tenant=b.tenant AND n.id=b.node
WHERE (n.label='Algorithm' AND (n.props->>'nist_q_level')::int = 0)
   OR (n.label IN ('CA','Key') AND (n.props->>'nist_q_level')::int = 0)
ORDER BY b.assets DESC, b.systems DESC;

CREATE VIEW {s}.v1_key_reuse AS
SELECT tenant,
  round(100.0 * count(*) FILTER (WHERE sharers > 1) / count(*), 1) AS pct_assets_sharing_key
FROM (SELECT p.tenant, p.src AS asset,
             count(*) OVER (PARTITION BY p.tenant, k.dst) AS sharers
      FROM {s}.edge p JOIN {s}.edge k ON k.tenant=p.tenant AND k.src=p.dst AND k.label='HAS_KEY' AND k.valid_to IS NULL
      WHERE p.label='PRESENTS' AND p.valid_to IS NULL) x GROUP BY tenant;

CREATE VIEW {s}.v1_ca_concentration AS
SELECT p.tenant, i.dst AS ca, count(DISTINCT p.src) AS assets,
  round(100.0 * count(DISTINCT p.src) / sum(count(DISTINCT p.src)) OVER (PARTITION BY p.tenant), 1) AS pct
FROM {s}.edge p JOIN {s}.edge i ON i.tenant=p.tenant AND i.src=p.dst AND i.label='ISSUED_BY' AND i.valid_to IS NULL
WHERE p.label='PRESENTS' AND p.valid_to IS NULL GROUP BY p.tenant, i.dst;

CREATE VIEW {s}.v1_rotation_windows AS
SELECT p.tenant, p.src AS asset, c.id AS cert, (c.props->>'not_valid_after')::date AS expires
FROM {s}.edge p JOIN {s}.node c ON c.tenant=p.tenant AND c.id=p.dst
JOIN {s}.edge k ON k.tenant=p.tenant AND k.src=c.id AND k.label='HAS_KEY' AND k.valid_to IS NULL
JOIN {s}.node kn ON kn.tenant=k.tenant AND kn.id=k.dst
WHERE p.label='PRESENTS' AND p.valid_to IS NULL AND (kn.props->>'nist_q_level')::int = 0
  AND (c.props->>'not_valid_after')::date < date '2030-12-31';

CREATE VIEW {s}.v1_orphans AS
SELECT n.tenant, n.id, n.label FROM {s}.node n
WHERE n.label IN ('Certificate','Key') AND NOT EXISTS (
  SELECT 1 FROM {s}.v1_reach r JOIN {s}.edge c ON c.tenant=r.tenant AND c.dst=r.asset
    AND c.label='CONTAINS' AND c.valid_to IS NULL
  WHERE r.tenant=n.tenant AND r.node=n.id);

CREATE VIEW {s}.v1_velocity AS
SELECT tenant, date_trunc('day', valid_from)::date AS day, count(*) AS pqc_edges_opened
FROM {s}.edge e WHERE label='NEGOTIATES' AND dst LIKE 'group:%MLKEM%' GROUP BY tenant, 2;
"""


def prop(name, value):
    """Return one CycloneDX name/value property."""
    return {"name": name, "value": str(value)}


def alg(ref, name, primitive, qlevel, family, param, ir8547=None):
    """Return a CycloneDX algorithm component."""
    c = {
        "bom-ref": ref,
        "name": name,
        "type": "cryptographic-asset",
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": primitive,
                "nistQuantumSecurityLevel": qlevel,
                "algorithmFamily": family,
                "parameterSetIdentifier": param,
            },
        },
    }
    if ir8547:
        c["properties"] = [prop("qureddy:nist.ir8547.status", ir8547)]
    return c


def make_cbom(i, day, fleet, serial=None, version=1, drop_hybrid=False, no_system=False):
    """Build one synthetic CBOM for asset i on a given day, with every "new" field present."""
    a = fleet[i]
    hybrid = a["hybrid"] or (a["migrates"] and day >= MIGRATION_DAY)
    if drop_hybrid:
        hybrid = False
    host = f"host{i:04d}.agency.gov"
    meta_props = [
        prop("qureddy:target.locator", f"tls://{host}:443"),
        prop("qureddy:target.resolved_ip", f"10.0.{i // 250}.{i % 250}"),
        prop("qureddy:scan.readiness", "transitional_hybrid" if hybrid else "quantum_vulnerable"),
    ]
    if not no_system:
        meta_props += [
            prop("qureddy:system.id", f"SYS-{a['system']:03d}"),
            prop("qureddy:system.id_scheme", "fisma"),
        ]
    key_alg = (
        ("crypto/algorithm/rsa-2048", "RSA-2048", "pke", 0, "RSA", "2048", "deprecated-after-2030")
        if a["rsa"]
        else (
            "crypto/algorithm/ecdsa-p256",
            "ECDSA P-256",
            "signature",
            0,
            "ECDSA",
            "P-256",
            "deprecated-after-2030",
        )
    )
    groups = ["X25519"] + (["X25519MLKEM768"] if hybrid else [])
    comps = [
        alg("crypto/algorithm/aes-256-gcm", "TLS_AES_256_GCM_SHA384", "ae", 5, "AES", "256"),
        alg(
            "crypto/algorithm/x25519",
            "X25519",
            "key-agree",
            0,
            "ECDH",
            "X25519",
            "deprecated-after-2030",
        ),
        alg(*key_alg),
        alg(
            "crypto/algorithm/sha256-rsa",
            "sha256WithRSAEncryption",
            "signature",
            0,
            "RSA",
            "2048",
            "deprecated-after-2030",
        ),
        {
            "bom-ref": "crypto/protocol/tls-1.3",
            "name": "TLSv1.3",
            "type": "cryptographic-asset",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": "1.3",
                    "cipherSuites": [
                        {
                            "name": "TLS_AES_256_GCM_SHA384",
                            "identifiers": ["0x13", "0x02"],
                            "algorithms": ["crypto/algorithm/aes-256-gcm"],
                            "tlsGroups": groups,
                        }
                    ],
                },
            },
        },
        {
            "bom-ref": "crypto/key/leaf",
            "name": "leaf public key",
            "type": "cryptographic-asset",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {
                    "type": "public-key",
                    "algorithmRef": key_alg[0],
                    "size": 2048,
                },
            },
            "properties": [prop("qureddy:key.spki_sha256", a["key"])],
        },
        {
            "bom-ref": "crypto/certificate/leaf",
            "name": host,
            "type": "cryptographic-asset",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": f"CN={host}",
                    "issuerName": f"CN=Agency CA {a['ca']}",
                    "notValidAfter": a["expires"],
                    "signatureAlgorithmRef": "crypto/algorithm/sha256-rsa",
                    "subjectPublicKeyRef": "crypto/key/leaf",
                },
            },
            "properties": [
                prop(
                    "qureddy:certificate.sha256",
                    hashlib.sha256(f"cert{a['key']}{host}".encode()).hexdigest(),
                ),
                prop("qureddy:certificate.issuer_key_id", f"cakey{a['ca']}"),
                prop("qureddy:certificate.chain_index", 0),
            ],
        },
    ]
    if hybrid:
        comps.append(
            alg(
                "crypto/algorithm/x25519mlkem768",
                "X25519MLKEM768",
                "kem",
                3,
                "ML-KEM",
                "ML-KEM-768",
            )
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial or f"urn:uuid:{uuid.uuid4()}",
        "version": version,
        "metadata": {
            "timestamp": (T0 + timedelta(days=day)).isoformat(),
            "component": {"bom-ref": "endpoint", "name": f"{host}:443", "type": "application"},
            "properties": meta_props,
        },
        "components": comps,
    }


def props_of(obj):
    """Map a component's properties to a dict."""
    return {p["name"]: p["value"] for p in obj.get("properties", [])}


def translate(bom):
    """Apply the node and edge rules: return (asset_id, nodes, edges)."""
    meta = props_of(bom["metadata"])
    loc = meta["qureddy:target.locator"]
    scheme, rest = loc.split("://", 1)
    host, port = rest.rsplit(":", 1)
    asset = f"asset:endpoint/{scheme}/{host.lower()}/{port}/-"
    nodes = {asset: ("ITAsset", {"name": bom["metadata"]["component"]["name"], "locator": loc})}
    edges = set()
    if "qureddy:system.id" in meta:
        sid = f"system:{meta['qureddy:system.id']}"
        nodes[sid] = (
            "System",
            {"name": meta["qureddy:system.id"], "id_scheme": meta.get("qureddy:system.id_scheme")},
        )
        edges.add(("CONTAINS", sid, asset))
    if "qureddy:target.resolved_ip" in meta:
        ip = f"ip:{meta['qureddy:target.resolved_ip']}"
        nodes[ip] = ("IP", {"name": ip})
        edges.add(("RESOLVES_TO", asset, ip))
    by_ref = {c["bom-ref"]: c for c in bom["components"]}
    alg_id = {}
    for c in bom["components"]:
        cp = c["cryptoProperties"]
        if cp["assetType"] == "algorithm":
            ap = cp["algorithmProperties"]
            nid = f"alg:{ap.get('algorithmFamily', c['name'])}/{ap.get('parameterSetIdentifier', '')}/{ap['primitive']}"
            alg_id[c["bom-ref"]] = nid
            nodes[nid] = (
                "Algorithm",
                {
                    "name": c["name"],
                    "primitive": ap["primitive"],
                    "nist_q_level": ap.get("nistQuantumSecurityLevel"),
                    "ir8547_status": props_of(c).get("qureddy:nist.ir8547.status"),
                },
            )
    qlevel_by_name = {by_ref[r]["name"]: nodes[n][1]["nist_q_level"] for r, n in alg_id.items()}
    for c in bom["components"]:
        cp = c["cryptoProperties"]
        if cp["assetType"] == "protocol":
            pp = cp["protocolProperties"]
            pid = f"protocol:{pp['type']}/{pp['version']}"
            nodes[pid] = ("Protocol", {"name": f"{pp['type']} {pp['version']}"})
            edges.add(("OFFERS", asset, pid))
            for s in pp.get("cipherSuites", []):
                sid = f"suite:{s['name']}"
                nodes[sid] = (
                    "CipherSuite",
                    {"name": s["name"], "identifiers": s.get("identifiers")},
                )
                edges.add(("SUITE", pid, sid))
                for r in s.get("algorithms", []):
                    edges.add(("USES", sid, alg_id[r]))
                for g in s.get("tlsGroups", []):
                    gid = f"group:{g}"
                    nodes[gid] = ("Group", {"name": g, "pqc": (qlevel_by_name.get(g) or 0) >= 1})
                    edges.add(("NEGOTIATES", asset, gid))
                    group_alg = [
                        alg_id[r] for r, comp in by_ref.items() if r in alg_id and comp["name"] == g
                    ]
                    for target in group_alg:
                        edges.add(("GROUP_ALG", gid, target))
    for c in bom["components"]:
        cp = c["cryptoProperties"]
        if (
            cp["assetType"] == "certificate"
            and props_of(c).get("qureddy:certificate.chain_index") == "0"
        ):
            cprops, cert = props_of(c), cp["certificateProperties"]
            cid = f"cert:{cprops['qureddy:certificate.sha256']}"
            ca = f"ca:{cprops['qureddy:certificate.issuer_key_id']}"
            sig = alg_id[cert["signatureAlgorithmRef"]]
            nodes[cid] = (
                "Certificate",
                {"name": cert["subjectName"], "not_valid_after": cert["notValidAfter"]},
            )
            nodes[ca] = (
                "CA",
                {"name": cert["issuerName"], "nist_q_level": nodes[sig][1]["nist_q_level"]},
            )
            edges |= {("PRESENTS", asset, cid), ("ISSUED_BY", cid, ca), ("SIGNED_WITH", cid, sig)}
            key_c = by_ref[cert["subjectPublicKeyRef"]]
            kid = f"key:{props_of(key_c)['qureddy:key.spki_sha256']}"
            kalg = alg_id[
                key_c["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]
            ]
            nodes[kid] = (
                "Key",
                {"name": kid[:16] + "…", "nist_q_level": nodes[kalg][1]["nist_q_level"]},
            )
            edges |= {("HAS_KEY", cid, kid), ("KEY_ALG", kid, kalg)}
    return asset, nodes, edges


def load(cur, s, bom):
    """Load one CBOM with the specified algorithm. Return 'loaded', 'skipped', 'late' or 'rejected'."""
    serial, ts = bom.get("serialNumber"), bom["metadata"]["timestamp"]
    if bom.get("specVersion") != "1.7" or not serial:
        cur.execute(
            q("INSERT INTO {s}.reject (tenant, serial, reason) VALUES (%s,%s,%s)", s),
            (TENANT, serial, "invalid"),
        )
        return "rejected"
    if cur.execute(
        q("SELECT 1 FROM {s}.load WHERE tenant=%s AND serial=%s", s), (TENANT, serial)
    ).fetchone():
        return "skipped"
    asset, nodes, edges = translate(bom)
    newest = cur.execute(
        q("SELECT max(ts) FROM {s}.load WHERE tenant=%s AND asset=%s", s), (TENANT, asset)
    ).fetchone()[0]
    late = newest is not None and datetime.fromisoformat(ts) < newest
    cur.executemany(
        q(
            "INSERT INTO {s}.node VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (tenant,id) DO UPDATE"
            " SET props=EXCLUDED.props, updated_from=EXCLUDED.updated_from, updated_at=EXCLUDED.updated_at"
            " WHERE {s}.node.updated_at <= EXCLUDED.updated_at",
            s,
        ),
        [(TENANT, nid, lab, json.dumps(p), serial, ts) for nid, (lab, p) in nodes.items()],
    )
    if not late:
        cur.executemany(
            q(
                "INSERT INTO {s}.edge (tenant,label,src,dst,scope,valid_from,opened_by) VALUES (%s,%s,%s,%s,%s,%s,%s)"
                " ON CONFLICT DO NOTHING",
                s,
            ),
            [(TENANT, lab, a, b, asset, ts, serial) for lab, a, b in edges],
        )
        open_rows = cur.execute(
            q(
                "SELECT label, src, dst FROM {s}.edge WHERE tenant=%s AND scope=%s AND valid_to IS NULL",
                s,
            ),
            (TENANT, asset),
        ).fetchall()
        gone = [r for r in open_rows if tuple(r) not in edges]
        cur.executemany(
            q(
                "UPDATE {s}.edge SET valid_to=%s, closed_by=%s WHERE tenant=%s AND scope=%s"
                " AND label=%s AND src=%s AND dst=%s AND valid_to IS NULL",
                s,
            ),
            [(ts, serial, TENANT, asset, lab, a, b) for lab, a, b in gone],
        )
    cur.execute(
        q("INSERT INTO {s}.load (tenant, serial, asset, ts, late) VALUES (%s,%s,%s,%s,%s)", s),
        (TENANT, serial, asset, ts, late),
    )
    return "late" if late else "loaded"


def fingerprint(cur, s):
    """Return a digest of node and edge content (excluding load timestamps) for equality checks."""
    n = cur.execute(q("SELECT id, label, props::text FROM {s}.node ORDER BY id", s)).fetchall()
    e = cur.execute(
        q(
            "SELECT label, src, dst, scope, valid_from::text, coalesce(valid_to::text,'') FROM {s}.edge ORDER BY 1,2,3,4,5",
            s,
        )
    ).fetchall()
    return hashlib.sha256(repr((n, e)).encode()).hexdigest()[:16], len(n), len(e)


def build_fleet():
    """Create the synthetic fleet description."""
    random.seed(7)
    fleet = []
    for i in range(ASSETS):
        key = hashlib.sha256(f"key{i}".encode()).hexdigest()
        if i % 10 == 1:  # every tenth asset reuses its neighbour's key
            key = fleet[i - 1]["key"]
        fleet.append(
            {
                "system": i % SYSTEMS,
                "ca": random.choice([1, 1, 1, 2, 3]),
                "key": key,
                "rsa": random.random() < 0.6,
                "hybrid": random.random() < 0.4,
                "migrates": random.random() < 0.3,
                "expires": f"{random.choice([2027, 2028, 2029, 2031, 2033])}-06-30T00:00:00Z",
            }
        )
    return fleet


def main():
    """Load the synthetic CBOMs, build views, print metrics and conformance results."""
    fleet = build_fleet()
    boms = [make_cbom(i, d, fleet) for d in range(DAYS) for i in range(ASSETS)]
    results = []
    with psycopg.connect(DSN, autocommit=False) as con, con.cursor() as cur:
        for s in ("kg", "kg2"):
            cur.execute(q(SCHEMA, s))
        cur.execute(q(VIEWS, "kg"))
        con.commit()
        t = time.perf_counter()
        for b in boms:
            load(cur, "kg", b)
            con.commit()
        secs = time.perf_counter() - t
        t = time.perf_counter()
        cur.execute("REFRESH MATERIALIZED VIEW kg.v1_reach")
        cur.execute("ANALYZE kg.edge; ANALYZE kg.node; ANALYZE kg.v1_reach")
        con.commit()
        print(f"Refreshed reachability in {(time.perf_counter() - t) * 1000:.0f} ms")
        fp1 = fingerprint(cur, "kg")
        print(f"Loaded {len(boms)} CBOMs in {secs:.1f} s: {fp1[1]} nodes, {fp1[2]} edges\n")

        print("Metrics (v1 views, current graph)")
        cov = cur.execute(
            "SELECT sum(assets), sum(assets_with_pqc) FROM kg.v1_pqc_path_coverage WHERE tenant=%s",
            (TENANT,),
        ).fetchone()
        print(
            f"  PQC path coverage        {100 * cov[1] / cov[0]:.1f}%  ({cov[1]} of {cov[0]} assets)"
        )
        reuse = cur.execute("SELECT pct_assets_sharing_key FROM kg.v1_key_reuse").fetchone()[0]
        print(f"  Key reuse                {reuse}% of assets share a key")
        for ca, n, pct in cur.execute(
            "SELECT ca, assets, pct FROM kg.v1_ca_concentration ORDER BY assets DESC"
        ).fetchall():
            print(f"  CA concentration         {ca}: {n} assets ({pct}%)")
        t = time.perf_counter()
        lev = cur.execute(
            "SELECT label, name, assets, systems FROM kg.v1_leverage LIMIT 5"
        ).fetchall()
        ms = (time.perf_counter() - t) * 1000
        print(f"  Fix-first leverage (top 5, {ms:.0f} ms):")
        for lab, name, a, sy in lev:
            print(f"    {lab:10} {name[:28]:28} {a:5} assets {sy:3} systems")
        rot = cur.execute("SELECT count(*) FROM kg.v1_rotation_windows").fetchone()[0]
        print(f"  Rotation windows         {rot} vulnerable certs expire before 2031")
        orph = cur.execute("SELECT count(*) FROM kg.v1_orphans").fetchone()[0]
        print(f"  Orphan crypto            {orph}")
        vel = cur.execute(
            "SELECT day, pqc_edges_opened FROM kg.v1_velocity ORDER BY day"
        ).fetchall()
        print(
            "  Velocity (hybrid edges opened per day) "
            + ", ".join(f"{d:%m-%d}:{n}" for d, n in vel)
        )

        print("\nConformance tests")
        for b in boms:
            load(cur, "kg2", b)
        con.commit()
        results.append(
            ("Determinism (two empty schemas, same rows)", fingerprint(cur, "kg2")[0] == fp1[0])
        )
        for b in boms[:500]:
            load(cur, "kg", b)
        con.commit()
        results.append(
            ("Idempotence (reload changes nothing)", fingerprint(cur, "kg")[0] == fp1[0])
        )
        hyb = next(i for i, a in enumerate(fleet) if a["hybrid"])
        drop = make_cbom(hyb, DAYS, fleet, drop_hybrid=True)
        load(cur, "kg", drop)
        closed = cur.execute(
            "SELECT closed_by FROM kg.edge WHERE label='NEGOTIATES' AND dst='group:X25519MLKEM768'"
            " AND scope LIKE %s AND valid_to IS NOT NULL",
            (f"%host{hyb:04d}%",),
        ).fetchone()
        results.append(
            (
                "Open and close (dropped hybrid group closes its edge)",
                bool(closed) and closed[0] == drop["serialNumber"],
            )
        )
        before = fingerprint(cur, "kg")[2]
        late = make_cbom(hyb, 2, fleet)
        status = load(cur, "kg", late)
        results.append(
            (
                "Late arrival (older CBOM changes no edge)",
                status == "late" and fingerprint(cur, "kg")[2] == before,
            )
        )
        shared = cur.execute(
            "SELECT count(DISTINCT p.src) FROM kg.edge p JOIN kg.edge k ON k.src=p.dst AND k.label='HAS_KEY'"
            " WHERE p.label='PRESENTS' AND p.valid_to IS NULL AND k.valid_to IS NULL AND k.dst=%s",
            (f"key:{fleet[0]['key']}",),
        ).fetchone()[0]
        results.append(("Shared key (one Key node, two assets)", shared == 2))
        cur.execute(q(SCHEMA, "kg3"))
        load(cur, "kg3", make_cbom(5, 0, fleet, no_system=True))
        sysn = cur.execute("SELECT count(*) FROM kg3.node WHERE label='System'").fetchone()[0]
        cont = cur.execute("SELECT count(*) FROM kg3.edge WHERE label='CONTAINS'").fetchone()[0]
        results.append(
            ("No invention (no system.id, no System, no CONTAINS)", sysn == 0 and cont == 0)
        )
        cur.execute(q(SCHEMA, "kg4"))
        for b in boms:
            load(cur, "kg4", b)
        results.append(
            ("Rebuild (drop and reload, identical)", fingerprint(cur, "kg4")[0] == fp1[0])
        )
        con.commit()
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    sys.exit(0 if all(ok for _, ok in results) else 1)


if __name__ == "__main__":
    main()
