# SPDX-FileCopyrightText: 2026 Paul Volosen <paulvolosen@gmail.com>
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Generated input checks for the certificate-signature classifier (issue #86)."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from qureddy.scanners.tls.cert_sig import (
    CertSignature,
    parse_certificate_signature,
)


@settings(max_examples=1000, deadline=None)
@given(st.text())
def test_cert_sig(x509_text: str) -> None:
    """Drive ``parse_certificate_signature`` with generated x509 text."""
    result = parse_certificate_signature(x509_text)
    assert isinstance(result, CertSignature), "parser returned a non-CertSignature"
    # A post-quantum classification must be fully populated; a classical or
    # undetermined one must not claim a canonical name / OID / level.
    if result.is_post_quantum:
        assert result.canonical_name is not None, "PQC result missing canonical name"
        assert result.oid is not None, "PQC result missing OID"
        assert result.nist_level in {1, 2, 3, 5}, "PQC result has an invalid NIST level"
    else:
        assert result.canonical_name is None, "non-PQC result leaked a canonical name"
