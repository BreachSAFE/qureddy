# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One signed message + alternative saved TXT restrictions → attributed verifier outcome."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path

import pytest

from qureddy.core.email import DKIMSignature
from qureddy.core.errors import TargetParseError
from qureddy.scanners.email.report import import_email
from qureddy.scanners.email.verify import _exact_identity

_DIR = Path(__file__).parent / "fixtures/email"
_KEY = _DIR / "delivery-key.txt"
_MESSAGE = _DIR / "delivery.eml"


def _saved_key(tmp_path: Path, tags: str) -> Path:
    key = tmp_path / "key.txt"
    # Keep each TXT character-string bounded independently of the public key length.
    text = _KEY.read_text(encoding="ascii").replace("k=rsa;", f'k=rsa; {tags};" "')
    key.write_text(text, encoding="ascii")
    return key


@pytest.mark.parametrize(
    "tags",
    [
        "h=sha1 : sha256",
        r"h=sha1:\013\010 sha256",
        "h=other-hash:sha256",
        "s=other:email",
        "s=other : email",
        "s=* : other",
        "t=s",
        "t=extension-1",
        "t=other : s; h=other : sha256; s=email : other",
    ],
)
def test_permitted_key_lists_keep_the_original_signature(tmp_path: Path, tags: str) -> None:
    """RFC 6376 §3.6.1 permits extension tokens and folding whitespace around colons."""
    control = import_email(None, _MESSAGE, key_file=_KEY)
    scan = import_email(None, _MESSAGE, key_file=_saved_key(tmp_path, tags))
    signature = scan.evidence[0].email
    baseline = control.evidence[0].email
    assert isinstance(signature, DKIMSignature)
    assert isinstance(baseline, DKIMSignature)
    assert signature.verdict == "pass"
    assert signature.message_sha256 == baseline.message_sha256
    assert signature.signature_sha256 == baseline.signature_sha256
    assert signature.public_key == baseline.public_key


@pytest.mark.parametrize("tags", ["t=other : y", "t=s:y", "h=sha1:other", "s=tlsrpt:other"])
def test_unsupported_key_restrictions_still_stop_verification(tmp_path: Path, tags: str) -> None:
    """Retain the offline profile's refusal to issue a production result for a testing key."""
    with pytest.raises(TargetParseError, match="unsupported saved DKIM"):
        import_email(None, _MESSAGE, key_file=_saved_key(tmp_path, tags))


def test_strict_identity_defaults_to_signer_and_ignores_domain_case() -> None:
    """RFC 6376 §3.5 defaults i= to @d and treats its local part independently."""
    assert _exact_identity({b"d": b"qureddy.test"})
    assert _exact_identity({b"d": b"qureddy.test", b"i": b"demo@QuReddy.test"})


# The loopback delivery uses i=@qureddy.test. This additional public-only RSA-2048
# vector has a signed subdomain AUID. Altering i= on the delivery would break b=
# and could let a verifier that ignores the strict flag pass this test.
_PUBLIC = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7OBDiV5/rvsN+i5Wu4mxU580"
    "jiKyTSTNPonwprKhTKBEpZ1RBcjsB7lusNpzmqSwfLZCXyFWPHlp4R/NSz/ewoDX2FRr"
    "pHMV8Vju8cF+XmI1wX/Pj2MvN2alEMHfPboJPhxRzucPNhGSCjSx0zVslzHVZBaMupaV"
    "fI8jD++Y8dfUFsUkh8u1wwPWz+yhGRcmD8BUtVB2FaXgFT9xhzdIY/s2vUIkPPkKTzd2"
    "2/oLO/dF14m6FE7Ut2aIxaGz921M3GFWbx9VMZ++NwP53A5Al5romp0jzTUPIWfRebNm"
    "nVFPO5jvNtKv6EpC/ZyWZviy2o8CKTYwtJC2pq5QZJMD/wIDAQAB"
)
_SUBDOMAIN_MAIL = (
    b"DKIM-Signature: v=1; a=rsa-sha256; d=qureddy.test; i=@mail.qureddy.test; "
    b"s=delivery; h=from:date; bh=zDrVytgGkD1T+hyE34vAqLz6y7obOLiD9tg/XcKN/KI=; b="
    b"ra1OWWoKxnZqFQt0aaeBONOZnGtcq02ndV3aBq4oG7vCOEzJGFY3m4+jgYTR2vdqss2L"
    b"RCaSW3lOUtrmFvny6GMQ+IpBAsniIOxv0Wt0fiF6lnUSkqk/A/V2TP9A9Z0Q05g1bYaj"
    b"Wi0U9Qi2gx93YPdM+6cU/wllenKlKcCL4qdLv57vB+KxSoftM5L67SnMa1H2d7TfPBzk"
    b"tduE6vJdTJ73qNDHCPkC8D4aIasaf5EXbri3hxbfHjoeK8jVei19YpowFEo292hCVWYE"
    b"xJ/uErISIilUhC0K5MIiWBQ6SlXwWNNQPWOTxpSpV5GUFjb8j0dMc3twbA012J9ZM+X3"
    b"og=="
    b"\r\nFrom: demo@qureddy.test\r\nDate: Fri, 11 Jul 2003 21:00:37 -0700\r\n"
    b"\r\nSaved delivery.\r\n"
)


@pytest.mark.parametrize(
    ("flags", "outcome"), [("", "pass"), ("t=s;", "fail"), ("t=other : s;", "fail")]
)
def test_only_strict_key_excludes_valid_subdomain_auid(
    tmp_path: Path, flags: str, outcome: str
) -> None:
    """The same signed bytes must pass without t=s and fail under exact-domain policy."""
    owner = "delivery._domainkey.qureddy.test."
    key = tmp_path / "subdomain.txt"
    key.write_text(
        f"id 1\nopcode QUERY\nrcode NOERROR\nflags QR\n;QUESTION\n{owner} IN TXT\n"
        f';ANSWER\n{owner} 60 IN TXT "v=DKIM1; k=rsa; {flags} p={_PUBLIC[:180]}" '
        f'"{_PUBLIC[180:]}"\n;AUTHORITY\n;ADDITIONAL\n',
        encoding="ascii",
    )
    scan = import_email(None, BytesIO(_SUBDOMAIN_MAIL), key_file=key)
    assert [a.verdict for a in scan.dkim_by_evidence().values()] == [outcome]
