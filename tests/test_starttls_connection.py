# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Regression tests for the shared STARTTLS connection argument contract."""

from __future__ import annotations

from qureddy.scanners.tls._optional_axes import _native_coverage_gap
from qureddy.scanners.tls.connection import (
    StartTLSMode,
    build_s_client_args,
    starttls_args,
)


def test_direct_tls_has_no_starttls_argument() -> None:
    """Direct TLS remains byte-compatible when no application mode is selected."""

    args = build_s_client_args("openssl", "example.test", 443, "example.test")

    assert args == [
        "openssl",
        "s_client",
        "-connect",
        "example.test:443",
        "-servername",
        "example.test",
    ]
    assert starttls_args(None) == ()


def test_starttls_mode_is_bounded_and_shared() -> None:
    """A selected enum contributes exactly one OpenSSL mode pair."""

    args = build_s_client_args(
        "openssl",
        "localhost",
        3306,
        "localhost",
        extra=("-tls1_3", "-groups", "X25519MLKEM768", "-brief"),
        starttls=StartTLSMode.MYSQL,
    )

    assert args[-5:] == ["-brief", "-starttls", "mysql", "-servername", "localhost"]


def test_xmpp_starttls_uses_sni_as_the_stream_host() -> None:
    for mode in (StartTLSMode.XMPP, StartTLSMode.XMPP_SERVER):
        args = build_s_client_args(
            "openssl",
            "192.0.2.10",
            5222,
            "chat.example.test",
            starttls=mode,
        )

        assert args[-6:] == [
            "-starttls",
            mode.value,
            "-xmpphost",
            "chat.example.test",
            "-servername",
            "chat.example.test",
        ]


def test_non_xmpp_starttls_does_not_add_an_xmpp_host() -> None:
    args = build_s_client_args(
        "openssl", "192.0.2.10", 25, "mail.example.test", starttls=StartTLSMode.SMTP
    )

    assert "-xmpphost" not in args


def test_starttls_does_not_claim_the_direct_only_native_selector() -> None:
    """An OpenSSL handshake and native suite coverage are independent facts."""
    assert _native_coverage_gap(None) == ()
    for mode in StartTLSMode:
        (receipt,) = _native_coverage_gap(mode)
        assert receipt.collector == "tls.native_excluded_suites"
        assert receipt.scope == f"starttls:{mode.value}"
        assert receipt.state.value == "not_run"
        assert receipt.reason == "native_selector_requires_direct_tls"
