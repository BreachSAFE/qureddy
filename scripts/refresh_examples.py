# SPDX-FileCopyrightText: 2027 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Refresh documentation from validated QuReddy CLI bundles, never from a second scan."""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import subprocess
import sys
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp
from typing import TYPE_CHECKING

from scripts.bundle_json import read_object, validated_scan
from scripts.example_gallery import GALLERY, LABELS, Example, chart, pages, terminal
from scripts.tls_policy_lab import EDGE, LOOPBACK, ORIGIN, identity, serve
from scripts.validate_output_bundle import validate_bundle

from qureddy.core.quscore import QuScoreResult
from qureddy.output.cbom_findings import _stable_evidence_keys
from qureddy.scanners.tls.openssl_probe import resolve_openssl_path

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

ROOT = Path(__file__).resolve().parents[1]
POLICIES = (
    ("optional", f"{EDGE}:X25519"),
    ("required", EDGE),
    ("pure", ORIGIN),
)


def capture() -> Path:
    """Keep private key material outside both the bundle and the checkout."""
    openssl = resolve_openssl_path(None)
    subprocess.run(["bash", "scripts/build-report-tools.sh"], check=True, timeout=180)  # noqa: S607
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    runs = Path(mkdtemp(prefix="examples-", dir=build))
    print(f"Bundles: {runs}", flush=True)
    with TemporaryDirectory() as work:
        cert, key = Path(work) / "leaf.pem", Path(work) / "leaf.key"
        identity(cert, key, expired=False, openssl=openssl)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(cert, key)
        key.unlink()
        with serve(ctx) as port:
            for name, groups in POLICIES:
                ctx.set_groups(groups)
                scan(runs / name, f"{LOOPBACK}:{port}", cert, openssl)
    return runs


def scan(directory: Path, target: str, cert: Path, openssl: str) -> None:
    """Request every export in one CLI call with trust limited to this child process."""
    command = [
        sys.executable,
        "-m",
        "qureddy",
        "scan",
        "tls",
        target,
        "--sni",
        "localhost",
        "--openssl",
        openssl,
        "--output-dir",
        str(directory),
        "--format",
        "nuclei",
        "--format",
        "pdf",
        "--format",
        "html",
    ]
    subprocess.run(  # noqa: S603 - fixed CLI module and loopback target
        command, check=True, timeout=180, env={**os.environ, "SSL_CERT_FILE": str(cert)}
    )


def describe(name: str, result: ScanResult, digest: str) -> Example:
    """Require the observed handshake, explicit control and verified certificate."""
    score = result.summary.quscore
    if not isinstance(score, QuScoreResult) or not score.rating:
        raise ValueError("The policy comparison requires graded TLS results")
    if (
        result.scan.status != "completed"
        or not result.coverage
        or any(row.state != "complete" for row in result.coverage)
    ):
        raise ValueError(f"{name}: incomplete scan or coverage")
    (session,) = (row for row in result.evidence if row.id == score.path_source)
    (control,) = (
        row
        for row in result.evidence
        if row.probe_role == "classical_control" and row.expected_group == "X25519"
    )
    (leaf,) = (row for row in result.evidence if row.certificate)
    if not (
        leaf.certificate
        and leaf.certificate.sha256_fingerprint
        and leaf.tls_reference_name == "localhost"
        and leaf.tls_name_matches
        and leaf.tls_chain_error == 0
        and session.handshake_signature == "ML-DSA-87"
        and session.handshake_signature == leaf.certificate.signature_algorithm
    ):
        raise ValueError(f"{name}: unverified lab identity")
    expected = ("negotiated", "X25519") if name == "optional" else ("not_offered", None)
    if control.failure_category or (control.observation_type, control.negotiated_group) != expected:
        raise ValueError(f"{name}: unexpected X25519 control")
    if (
        session.negotiated_group != dict(POLICIES)[name].split(":")[0]
        or session.protocol_version != "TLSv1.3"
    ):
        raise ValueError(f"{name}: unexpected TLS session")
    refs = _stable_evidence_keys(result)
    factors = {f.category.value: f for f in score.factors}
    if len(factors) != len(score.factors) or score.scope != (
        "tls_probe" if name == "pure" else "session"
    ):
        raise ValueError(f"{name}: changed score scope or duplicate contribution needs review")
    return Example(
        policy=name,
        scan_id=result.scan.scan_id,
        version=result.scan.scanner_version,
        completed_at=result.scan.completed_at.isoformat(),
        target=result.target.original_input,
        fingerprint=leaf.certificate.sha256_fingerprint,
        method=score.method,
        scope=score.scope,
        group=factors["pq_kex"].factor,
        control="Accepted" if control.negotiated_group else "Rejected",
        cipher=factors["cipher"].factor,
        signature=session.handshake_signature,
        exchange_ref=refs[session.id],
        control_ref=refs[control.id],
        leaf_ref=refs[leaf.id],
        checks=len(result.coverage),
        findings=len(result.findings),
        points={key: factor.points for key, factor in factors.items()},
        raw=score.raw_score,
        ceiling=score.ceiling,
        score=score.score,
        rating=score.rating,
        scan_sha256=digest,
    )


def reports(directory: Path, result: ScanResult, row: Example) -> dict[str, bytes]:
    """Bind the PDF, HTML, inventory and every Nuclei row to the same scan ID."""
    (pdf,) = directory.glob("*.pdf")
    (html,) = directory.glob("*.html")
    cbom = (directory / "scan.cdx.json").read_bytes()
    props = read_object(cbom, "CBOM")["metadata"]["properties"]
    ids = [p["value"] for p in props if p["name"] == "qureddy:scan.id"]
    text = subprocess.check_output(["pdftotext", "-layout", str(pdf), "-"], timeout=30)  # noqa: S603, S607
    if (
        ids != [row.scan_id]
        or row.scan_id.encode() not in text
        or row.scan_id.encode() not in html.read_bytes()
    ):
        raise ValueError(f"{row.policy}: mismatched report identity")
    if row.grade not in " ".join(text.decode().split()):
        raise ValueError(f"{row.policy}: PDF grade differs from scan.json")
    nuclei = (directory / "scan.nuclei.jsonl").read_bytes()
    observed = []
    for line in nuclei.splitlines():
        record = read_object(line, "Nuclei")
        meta = record["meta"]
        observed.append(
            (meta["qureddy:scan_id"], meta["qureddy:finding_id"], record["matcher-name"])
        )
    expected = [(row.scan_id, f.id, f.finding_hash) for f in result.findings]
    if sorted(observed) != sorted(expected):
        raise ValueError(f"{row.policy}: Nuclei finding identities differ")
    with TemporaryDirectory() as work:
        prefix = Path(work) / "page"
        subprocess.run(  # noqa: S603
            ["pdftoppm", "-singlefile", "-scale-to", "1200", "-png", str(pdf), str(prefix)],  # noqa: S607
            check=True,
            timeout=30,
        )
        return {
            "cdx.json": cbom,
            "nuclei.jsonl": nuclei,
            "html": html.read_bytes(),
            "pdf": pdf.read_bytes(),
            "png": prefix.with_suffix(".png").read_bytes(),
            "svg": terminal((directory / "scan.rich.txt").read_text()),
        }


def prepare(runs: Path) -> tuple[list[Example], dict[Path, bytes]]:
    """Finish validation and rendering for every policy before changing the docs."""
    rows = []
    files = {}
    for name in LABELS:
        directory = runs / name
        if directory.is_symlink() or any(
            p.is_symlink() or not p.is_file() for p in directory.iterdir()
        ):
            raise ValueError(f"{name}: expected regular bundle files")
        scan_json = (directory / "scan.json").read_bytes()
        data = read_object(scan_json, "scan.json")
        target = data["target"]["original_input"]
        if not re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", target):
            raise ValueError("Expected a loopback lab bundle")
        print(name, validate_bundle(directory, "tls", target))
        result = validated_scan(data)
        row = describe(name, result, sha256(scan_json).hexdigest())
        rows.append(row)
        for ext, content in reports(directory, result, row).items():
            if re.search(
                rb"(/Users/|/home/|/private/tmp/|/var/folders/|BEGIN [A-Z ]*PRIVATE KEY)", content
            ):
                raise ValueError(f"{name}.{ext}: private path or key material")
            files[GALLERY / f"{name}.{ext}"] = content
    return rows, files


def render(rows: list[Example], files: dict[Path, bytes]) -> None:
    """Only replace explicitly owned regions. Preserve the historical captures."""
    if [r.policy for r in rows] != list(LABELS) or len({r.scan_id for r in rows}) != len(rows):
        raise ValueError("Expected one distinct scan per policy")
    if (
        len({(r.version, r.method, r.target, r.fingerprint, r.cipher, r.signature) for r in rows})
        != 1
    ):
        raise ValueError("Scanner, listener, identity or cipher changed between policies")
    a, b, c = rows
    if not (
        a.raw > a.score == a.ceiling
        and a.points.get("exposure", 0) < 0
        and a.points == {**b.points, "exposure": a.points["exposure"]}
        and b.points == {**c.points, "pq_kex": b.points["pq_kex"]}
    ):
        raise ValueError("The measured factors changed. Review the explanation before publishing.")
    files[GALLERY / "comparison.svg"] = chart(rows)
    for block, (filename, body) in pages(rows).items():
        path = Path(filename)
        source = files[path].decode() if path in files else path.read_text()
        start, end = (f"<!-- {tag} tls-policy:{block} -->" for tag in ("begin", "end"))
        if (
            source.count(start) != 1
            or source.count(end) != 1
            or source.index(start) >= source.index(end)
        ):
            raise ValueError(f"Check the {block} markers in {path}")
        files[path] = (
            source.split(start)[0] + start + "\n\n" + body + "\n\n" + end + source.split(end)[1]
        ).encode()


def check() -> list[Example]:
    """Check published artifacts and every generated region offline."""
    index = read_object((GALLERY / "captures.json").read_bytes(), "captures.json")
    files: dict[Path, bytes] = {}
    rows = [Example(**r) for r in index["scans"]]
    render(rows, files)
    for name in LABELS:
        for ext in ("pdf", "png", "html", "cdx.json", "nuclei.jsonl", "svg"):
            path = GALLERY / f"{name}.{ext}"
            if sha256(path.read_bytes()).hexdigest() != index["sha256"][path.name]:
                raise ValueError(f"Changed export: {path}")
    for path, content in files.items():
        if path.read_bytes() != content:
            raise ValueError(f"Stale generated content: {path}")
    print("TLS examples: published files and generated sections agree")
    return rows


def import_views(service: str, adapter: Path) -> None:
    """Explicit opt-in only. Stage deployment screenshots outside the public gallery."""
    rows = check()
    executable = adapter.resolve(strict=True)
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise ValueError("Expected an executable import and screenshot adapter")
    extension = {"kryptonite": "cdx.json", "defectdojo": "nuclei.jsonl"}[service]
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    out = Path(mkdtemp(prefix=f"{service}-", dir=build))
    print(f"Local review: {out}", flush=True)
    for row in rows:
        artifact = ROOT / GALLERY / f"{row.policy}.{extension}"
        screenshot = out / f"{row.policy}.png"
        digest = sha256(artifact.read_bytes()).hexdigest()
        subprocess.run(  # noqa: S603 - operator-selected executable, no shell
            [executable, artifact, row.scan_id, screenshot], check=True, timeout=180
        )
        if screenshot.is_symlink() or not screenshot.is_file():
            raise ValueError(f"{row.policy}: missing screenshot")
        png = screenshot.read_bytes()
        if not png.startswith(b"\x89PNG\r\n\x1a\n") or not png.endswith(b"IEND\xaeB`\x82"):
            raise ValueError(f"{row.policy}: expected a complete PNG")
        receipt = {
            "scan_id": row.scan_id,
            "input": artifact.name,
            "input_sha256": digest,
            "screenshot_sha256": sha256(png).hexdigest(),
        }
        screenshot.with_suffix(".json").write_text(json.dumps(receipt, indent=2) + "\n")


def refresh(runs: Path) -> None:
    """Stage every output before replacing individual files."""
    rows, files = prepare(runs)
    index = {
        "scans": [asdict(r) for r in rows],
        "sha256": {p.name: sha256(content).hexdigest() for p, content in files.items()},
    }
    files[GALLERY / "captures.json"] = (json.dumps(index, indent=2) + "\n").encode()
    render(rows, files)
    with TemporaryDirectory(dir=ROOT) as work:
        changed = [p for p, data in files.items() if not p.is_file() or p.read_bytes() != data]
        for path in changed:
            if path.resolve() != ROOT / path:
                raise ValueError(f"Refuse redirected output: {path}")
            staged = Path(work) / path
            staged.parent.mkdir(parents=True, exist_ok=True)
            staged.write_bytes(files[path])
        for path in changed:
            path.parent.mkdir(parents=True, exist_ok=True)
            (Path(work) / path).replace(path)
    print(f"{len(changed)} files updated. Review git status and git diff.")


def main() -> None:
    """Select a new capture, replay, or local drift check."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--from-dir", type=Path, help="Reuse the printed bundle directory")
    mode.add_argument("--check", action="store_true", help="Check published examples offline")
    mode.add_argument(
        "--kryptonite", type=Path, metavar="ADAPTER", help="Import CBOMs and capture views"
    )
    mode.add_argument(
        "--defectdojo", type=Path, metavar="ADAPTER", help="Import Nuclei and capture views"
    )
    args = parser.parse_args()
    if args.check:
        check()
    elif args.kryptonite:
        import_views("kryptonite", args.kryptonite)
    elif args.defectdojo:
        import_views("defectdojo", args.defectdojo)
    else:
        refresh(args.from_dir or capture())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"TLS examples: {error}")
