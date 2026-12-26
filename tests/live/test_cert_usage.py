# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""#1957. Check ML-KEM key usage with two certificates from a disposable local issuer."""

from __future__ import annotations

import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from tests.live.test_cert_scope import _scan_cert
from tests.live.test_live_targets import _openssl_path

_USAGES = ("keyEncipherment", "digitalSignature")


def _issue_pair(output: Path) -> None:
    """Keep the issuer and recipient keys fixed across leaves, then discard both private keys."""
    openssl = _openssl_path()
    with TemporaryDirectory(dir=output) as private:

        def run(*args: str) -> None:
            process = subprocess.run(  # noqa: S603 -- validated OpenSSL, local paths.
                [openssl, *args],
                cwd=private,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=20,
                check=False,
            )
            assert process.returncode == 0, process.stderr

        ca = ["req", "-x509", "-newkey", "ML-DSA-87", "-noenc", "-days", "1"]
        ca += ["-subj", "/CN=Local Issuer", "-keyout", "ca.key", "-out", "ca.pem"]
        ca += [
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ]
        run(*ca)
        run("genpkey", "-algorithm", "ML-KEM-1024", "-out", "kem.key")
        run("pkey", "-in", "kem.key", "-pubout", "-out", "recipient.pub")
        leaf = ["x509", "-new", "-force_pubkey", "recipient.pub", "-subj", "/CN=Recipient"]
        leaf += ["-CA", "ca.pem", "-CAkey", "ca.key", "-days", "1", "-extfile", "leaf.ext"]
        for serial, usage in enumerate(_USAGES, start=1):
            (Path(private) / "leaf.ext").write_text(
                f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,{usage}\n", encoding="ascii"
            )
            run(*leaf, "-set_serial", str(serial), "-out", str(output / f"{usage}.pem"))


def test_ml_kem_subject_requires_key_encipherment(tmp_path: Path) -> None:
    """An ML-DSA issuer signature cannot confer a signing role on the recipient's ML-KEM key."""
    _issue_pair(tmp_path)
    for usage in _USAGES:
        report = _scan_cert(tmp_path / f"{usage}.pem", tmp_path / usage)
        (evidence,) = report["evidence"]
        cert = evidence["certificate"]
        assert cert["public_key_algorithm"] == "ML-KEM-1024"
        assert cert["signature_algorithm"] == "ML-DSA-87"
        assert cert["key_usage"] == [usage]
        score = report["summary"]["quscore"]
        assert score["purpose"] == "Key encapsulation"
        assert {factor["source"] for factor in score["factors"]} == {evidence["id"]}
        valid = usage == "keyEncipherment"
        assert {factor["category"]: factor["points"] for factor in score["factors"]} == {
            "subject_key": 200,
            "issuer_signature": 150,
            "key_usage": 100 if valid else 0,
            "validity": 100,
        }
        assert score["raw_score"] == (850 if valid else 750)
        expected = (850, "A+", "assessed") if valid else (449, "F", "adverse")
        assert (score["score"], score["rating"], score["status"]) == expected
        assert score["ceiling"] == expected[0]
        conflicts = [f for f in report["findings"] if f["rule_id"] == "cert.key_usage.incompatible"]
        if valid:
            assert not conflicts
        else:
            (finding,) = conflicts
            assert finding["severity"] == "high"
            assert finding["algorithm"] == cert["public_key_algorithm"]
            assert finding["oid"] == cert["public_key_oid"] == "2.16.840.1.101.3.4.4.3"
            assert finding["evidence_ids"] == [evidence["id"]]
