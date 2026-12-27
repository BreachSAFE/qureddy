# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Transport evidence: HTTP transcripts and the indexer's TLS certificate.

HTTP status → wallet.http evidence + ProbeResult → report provenance

The certificate describes the endpoint that served the chain data. The chain
itself defines none.
"""

from __future__ import annotations

import os
import shutil
from typing import TYPE_CHECKING

from qureddy.core.errors import QureddyError
from qureddy.core.ids import new_id
from qureddy.core.models import Evidence, ProbeResult
from qureddy.core.vocabulary import Confidence, ObservationType
from qureddy.scanners.tls._presented_chain import parse_presented_certificates, presented_chain
from qureddy.scanners.tls.cert_probe import fetch_certificate_pem
from qureddy.scanners.tls.openssl_probe import resolve_openssl_path
from qureddy.scanners.tls.openssl_probe._results import build_probe_result
from qureddy.scanners.wallet.record import _note

if TYPE_CHECKING:  # pragma: no cover - typing only
    from qureddy.scanners.wallet.indexer import HttpExchange
    from qureddy.scanners.wallet.record import Builder

_OPENSSL_ENV = "QUREDDY_OPENSSL"
#: Candidates tried in order until one passes the capability gate unchanged. The
#: gate itself is untouched: a candidate is used only when `resolve_openssl_path`
#: accepts it. PATH alone is unreliable, because a box can carry LibreSSL at
#: /usr/bin/openssl and a 3.6 series build ahead of the 3.5 LTS one, and neither
#: satisfies the platform pin.
_OPENSSL_CANDIDATES: tuple[str, ...] = (
    "/opt/homebrew/opt/openssl@3.5/bin/openssl",
    "/usr/local/opt/openssl@3.5/bin/openssl",
)


def _probe_result(exchange: HttpExchange, timeout_seconds: int) -> ProbeResult:
    """One HTTP exchange as a ProbeResult, the structure every probe here uses.

    A REST call is a probe like any other: a command went out, bytes came back,
    and it took time. Using `ProbeResult` puts the transcript in `scan.json`
    beside every subprocess probe's, with no structure invented for it.

    `build_probe_result` is the shared builder, so the evidence-integrity
    contract from issue 202 holds here too: each stream's sha256 and excerpt
    derive from one value, which makes the excerpt a verifiable prefix of the
    hashed stream. `stdout` is the curl shaped transcript, the deepest trace
    this lane can produce.
    """
    return build_probe_result(
        args=[exchange.method, exchange.url, *([exchange.operation] if exchange.operation else [])],
        return_code=exchange.status,
        stdout=exchange.transcript(),
        stderr=exchange.error,
        parser_input="",
        duration_ms=exchange.duration_ms,
        attempt_number=1,
        timeout_seconds=timeout_seconds,
        failure_category=None,
    )


def record_exchanges(builder: Builder, exchanges: list[HttpExchange]) -> None:
    """Attach every HTTP round trip as its own evidence record."""
    for index, exchange in enumerate(exchanges, start=1):
        # An HTTP error proves a reply. The account recorder decides which data is usable.
        responded = bool(exchange.status)
        item = Evidence(
            id=new_id("evidence"),
            asset_id=builder.asset.id,
            evidence_type="wallet.http",
            observation_type=(
                ObservationType.OBSERVED if responded else ObservationType.NO_RESPONSE
            ),
            source="chain",
            protocol=builder.protocol,
            confidence=Confidence.HIGH if responded else Confidence.LOW,
            return_code=exchange.status or None,
            probe_result=_probe_result(exchange, builder.timeout_seconds),
            notes=(
                "lane=chain",
                f"source=HTTP exchange {index} of {len(exchanges)}",
            ),
        )
        builder.evidence.append(item)


def _resolve_openssl() -> str | None:
    """First OpenSSL the existing capability gate accepts, or None.

    Precedence matches the TLS lane: the environment override first, then the
    known LTS keg locations, then PATH. Each candidate goes through
    `resolve_openssl_path`, so the gate decides and this function only chooses
    what to offer it.
    """
    candidates = [
        os.environ.get(_OPENSSL_ENV),
        *_OPENSSL_CANDIDATES,
        shutil.which("openssl"),
    ]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            return resolve_openssl_path(candidate)
        except QureddyError:
            continue
    return None


def record_indexer_certificate(builder: Builder, host: str, port: int) -> None:
    """Record the provider's presented chain without assessing the wallet as a TLS endpoint."""
    path = _resolve_openssl()
    if path is None:
        builder.not_tested(
            "indexer.certificate",
            "no OpenSSL on this host passes the capability gate; "
            f"set {_OPENSSL_ENV} to a 3.5 LTS build",
            lane="transport",
        )
        return
    try:
        pem = fetch_certificate_pem(path, host, port, host, timeout_seconds=builder.timeout_seconds)
    except QureddyError as exc:
        builder.not_tested("indexer.certificate", str(exc), lane="transport")
        return
    if not pem:
        builder.not_tested(
            "indexer.certificate", "the handshake returned no leaf", lane="transport"
        )
        return
    records = parse_presented_certificates(path, pem, builder.timeout_seconds)
    rows, _ = presented_chain(
        builder.asset, records, runtime=None, now=None, include_findings=False
    )
    for index, row in enumerate(rows):
        label = f"chain[{index}]" if index else "leaf"
        notes = (*row.notes, *_note("transport", f"openssl s_client {label}"))
        builder.evidence.append(row.model_copy(update={"notes": notes}))
    _record_provider_finding(builder, rows)


def _record_provider_finding(builder: Builder, rows: list[Evidence]) -> None:
    """Keep the provider observation primary and cite each presented member after it."""
    leaf = rows[0].certificate
    if leaf is None:
        builder.not_tested("indexer.certificate", "the leaf did not parse", lane="transport")
    else:
        builder.record(
            "indexer.certificate",
            leaf.subject,
            lane="transport",
            source="openssl s_client leaf, parsed with openssl x509",
            observation=ObservationType.OBSERVED,
            description=(
                f"Issued by {leaf.issuer}, valid to {leaf.not_valid_after}, "
                f"signed with {leaf.signature_algorithm}. This authenticates the "
                f"API host and carries no statement about the account."
            ),
        )
    provider = builder.findings[-1]
    refs = (*provider.evidence_ids, *(row.id for row in rows))
    builder.findings[-1] = provider.model_copy(update={"evidence_ids": refs})
