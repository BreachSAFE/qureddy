# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared pytest fixtures and helpers for QuReddy tests."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import BinaryIO

import pytest
import typer.testing


@pytest.fixture(autouse=True)
def _no_native_ike_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the suite off the network.

    A live IKE scan adds a native IKEv2 pass that sends real datagrams. Tests
    stub the ike-scan subprocess, and that stub cannot intercept a probe that
    speaks the protocol directly, so the pass is disabled for every test. A
    test that needs it injects ``native=`` on the scanner.
    """
    monkeypatch.setenv("QUREDDY_NATIVE_IKE", "0")


@pytest.fixture
def fixed_timestamp() -> datetime:
    """A fixed UTC timestamp so models built in tests are deterministic."""
    return datetime(2026, 4, 26, 17, 0, 0, tzinfo=UTC)


@pytest.fixture
def redirected_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give CliRunner a real pipe at EOF. It normally maps both None and b"" to BytesIO."""
    original = typer.testing.make_input_stream

    def stream(data: str | bytes | None, charset: str) -> BinaryIO:
        if data != b"":
            return original(data, charset)
        reader, writer = os.pipe()
        os.close(writer)
        return os.fdopen(reader, "rb")

    monkeypatch.setattr(typer.testing, "make_input_stream", stream)
