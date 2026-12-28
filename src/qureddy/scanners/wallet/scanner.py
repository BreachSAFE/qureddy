# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Assemble a wallet scan into a ScanResult.

    address -> offline evidence retained for every result
    lookup  -> no attempt or usable data -> completed
            -> all attempts failed       -> typed target failure and exit 2

Every finding here obeys the claims contract in
`docs/architecture/wallet-scanner-adr.md` section 4. Four rules shape the code:

  C1  a finding names the lane and the expression its value came from, both
      carried in `Evidence.notes` and the finding description.
  C2  `ObservationType.OBSERVED` requires that this scanner read the bytes it
      reports. The Ethereum lane reads account state and never key material, so
      its exposure conclusions are `INFERRED` without exception.
  C3  absent evidence is `NOT_TESTABLE`. An unreachable lane yields that, and a
      `False` stays reserved for a measured negative.
  C4  a bounded sample carries its own coverage finding.

No severity, readiness, or security level is defined here. `core.vocabulary`
already holds those, and secp256k1 meets no NIST category, so every asset this
scanner emits carries level 0.
"""

from __future__ import annotations

import urllib.parse
from datetime import UTC, datetime

from qureddy.core.contracts import (
    Capability,
    CollectionFailure,
    CollectionFailureKind,
    CollectionResult,
    Scanner,
    ScanSource,
    SourceKind,
)
from qureddy.core.ids import canonicalize_scan_result, scan_id
from qureddy.core.models import (
    SUBJECT_SCHEMES,
    ScanResult,
    ScanTarget,
)
from qureddy.core.status import STATUS_COMPLETED
from qureddy.core.vocabulary import (
    FailureCategory,
    ObservationType,
    Readiness,
)
from qureddy.scanners.common.assets import build_wallet_asset
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.common.posture import build_scan_summary
from qureddy.scanners.wallet import address as btc_address
from qureddy.scanners.wallet import ethereum, indexer
from qureddy.scanners.wallet.bitcoin_records import record_bitcoin_chain
from qureddy.scanners.wallet.eth_records import record_ethereum
from qureddy.scanners.wallet.record import (
    CURVE,
    DEFAULT_TIMEOUT_SECONDS,
    NIST_LEVEL_SECP256K1,
    Builder,
)
from qureddy.scanners.wallet.transport import record_indexer_certificate

_KEY_SIZE_BITS = 256

NOT_TESTED = "not tested"
_OPENSSL_ENV = "QUREDDY_OPENSSL"
_HTTP_OK = 200
# A5: a bound that shapes output is named and reported, never applied silently.
#: Transaction ids listed per defect. The full set stays in the signature evidence.
_DEFECT_TXID_LIMIT = 6


def _unavailable_signing_scheme(builder: Builder, reason: str, *, lane: str) -> None:
    """An unresolved script or account kind establishes neither scheme nor category."""
    for name in ("algorithm", "nist.quantum_security_level"):
        builder.not_tested(name, reason, lane=lane)


def _record_signing_scheme(
    builder: Builder, scheme: str, curve: str, source: str, *, account_kind: str | None = None
) -> None:
    """Keep the chain category for a contract without attributing a signing key to it."""
    algorithm = f"{scheme}-{curve}"
    is_contract = account_kind == ethereum.KIND_CONTRACT
    readiness = Readiness.NOT_APPLICABLE if is_contract else Readiness.QUANTUM_VULNERABLE
    builder.record(
        "algorithm",
        f"{scheme} {curve}",
        lane="offline",
        source=source,
        observation=ObservationType.OBSERVED,
        readiness=readiness,
        signature_algorithm=algorithm,
        negotiated_group=None if is_contract else algorithm,
    )
    builder.record(
        "nist.quantum_security_level",
        str(NIST_LEVEL_SECP256K1),
        lane="constant",
        source="scanner.NIST_LEVEL_SECP256K1",
        observation=ObservationType.OBSERVED,
        readiness=readiness,
        description=(
            f"{curve} meets no NIST post-quantum category, so Shor recovers the "
            f"private key from a published public key."
        )
        if account_kind is None
        else "",
    )


def _record_offline(builder: Builder, decoded: btc_address.DecodedAddress) -> None:
    """Facts the address string alone establishes."""
    if decoded.scheme == "unknown":
        _unavailable_signing_scheme(builder, "unrecognized witness script", lane="offline")
    else:
        _record_signing_scheme(
            builder, decoded.scheme, decoded.curve, "address._SCRIPT_SCHEMES[script]"
        )
    builder.record(
        "script.type",
        decoded.script,
        lane="offline",
        source="bech32 witness version and program length, or the base58 version byte",
        observation=ObservationType.OBSERVED,
    )
    for name, value in (("chain", decoded.chain), ("network", decoded.network)):
        builder.record(
            name,
            value,
            lane="offline",
            source="bech32 hrp, or the base58 version byte",
            observation=ObservationType.OBSERVED,
        )
    builder.record(
        "address.encoding",
        decoded.encoding,
        lane="offline",
        source="the checksum that validated",
        observation=ObservationType.OBSERVED,
    )


def _lookup_failure(
    facts: indexer.ChainFacts | ethereum.AccountFacts,
) -> FailureCategory | None:
    """Only an attempted lookup with no usable account data fails the scan."""
    if facts.reachable or not facts.exchanges:
        return None
    if any(exchange.status for exchange in facts.exchanges):
        return FailureCategory.TARGET_SCAN_FAILED
    return FailureCategory.TARGET_CONNECT_FAILED


def _build_result(
    target: ScanTarget,
    builder: Builder,
    started: datetime,
    protocol: str,
    facts: indexer.ChainFacts | ethereum.AccountFacts,
) -> ScanResult:
    failure = _lookup_failure(facts)
    summary = build_scan_summary(
        target, builder.findings, builder.evidence, failure, protocol=protocol
    )
    # C3 reserves false for a measured page. An address summary alone cannot establish coverage.
    if isinstance(facts, indexer.ChainFacts) and facts.reachable and not facts.error:
        summary = summary.model_copy(update={"truncated": facts.truncated})
    return canonicalize_scan_result(
        ScanResult(
            scan=build_scan_metadata(
                scan_id=scan_id(target, scanner_name="wallet"),
                started_at=started,
                scanner_name="wallet",
                status=failure.value if failure else STATUS_COMPLETED,
                total_attempts=sum(1 for item in builder.evidence if item.probe_result is not None)
                or 1,
                completed_at=datetime.now(UTC),
            ),
            target=target,
            dependencies=(),
            assets=(builder.asset,),
            evidence=tuple(builder.evidence),
            findings=tuple(builder.findings),
            summary=summary,
        )
    )


def scan_wallet(
    target: ScanTarget, *, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
) -> ScanResult:
    """Reject non-wallet targets before dispatching to a chain provider.

    Each provider request and certificate probe uses the caller's timeout.
    """
    protocol = target.scheme
    if protocol not in SUBJECT_SCHEMES:
        msg = f"unsupported wallet scheme {protocol!r}"
        raise ValueError(msg)
    started = datetime.now(UTC)
    subject = target.subject or ""
    if protocol == "eth":
        # The CLI has already normalized subject. Preserve the caller's casing
        # only when the original input names this very account.
        supplied = target.original_input.strip()
        decoded_eth = ethereum.decode(supplied if supplied.lower() == subject.lower() else subject)
        subject = decoded_eth.address if decoded_eth.valid else subject
        network = None
    else:
        decoded_btc = btc_address.decode(subject)
        subject = decoded_btc.address if decoded_btc.valid else subject
        network = decoded_btc.network
    if target.subject != subject:
        target = target.model_copy(update={"subject": subject})
    asset = build_wallet_asset(target, network)
    builder = Builder(asset, protocol, timeout_seconds=timeout_seconds)

    facts: indexer.ChainFacts | ethereum.AccountFacts
    if protocol == "eth":
        facts = _scan_ethereum(builder, decoded_eth, timeout_seconds)
    else:
        _record_offline(builder, decoded_btc)
        facts = indexer.fetch(subject, chain=decoded_btc.chain, timeout_seconds=timeout_seconds)
        record_bitcoin_chain(builder, facts, decoded_btc.script)

    record_indexer_certificate(builder, target.host, target.port)
    builder.record(
        "chain.pki",
        "none",
        lane="offline",
        source="this chain defines no certificate format",
        observation=ObservationType.OBSERVED,
    )
    return _build_result(target, builder, started, protocol, facts)


def _scan_ethereum(
    builder: Builder, decoded_eth: ethereum.AccountDecoded, timeout_seconds: int
) -> ethereum.AccountFacts:
    """Record only the signing facts supported by the account lookup."""
    facts = ethereum.fetch(decoded_eth.address, timeout_seconds=timeout_seconds)
    if facts.reachable:
        _record_signing_scheme(
            builder,
            "ECDSA",
            CURVE,
            "Ethereum externally owned accounts sign on this curve",
            account_kind=facts.kind,
        )
    else:
        _unavailable_signing_scheme(builder, "account kind unavailable", lane="rpc")
    builder.record(
        "address.encoding",
        "eip-55" if decoded_eth.valid and decoded_eth.checksum_present else "hex",
        lane="offline",
        source="verified mixed-case checksum on the supplied address, otherwise plain hex",
        observation=ObservationType.OBSERVED,
    )
    record_ethereum(builder, facts)
    return facts


def _target_from_source(source: ScanSource, subject: str) -> ScanTarget:
    """Rebuild the ScanTarget a locator plus a subject describe."""
    parts = urllib.parse.urlsplit(source.locator)
    if not parts.hostname or not parts.port:
        msg = f"a wallet locator is scheme://host:port, and this one is {source.locator!r}"
        raise ValueError(msg)
    if parts.scheme != source.protocol:
        msg = f"wallet locator scheme {parts.scheme!r} differs from protocol {source.protocol!r}"
        raise ValueError(msg)
    return ScanTarget(
        original_input=subject,
        host=parts.hostname,
        port=parts.port,
        sni=None,
        scheme=parts.scheme,
        subject=subject,
        locator=f"{parts.scheme}://{parts.hostname}:{parts.port}",
    )


class WalletScanner(Scanner[ScanTarget]):
    """Contract adapter for the wallet scan.

    Carries the collector seam as well, so `_execute_scan` accepts it on the same
    terms as the endpoint scanners. A wallet scan runs no external tool, so
    `collect` delegates straight to `scan`.
    """

    scanner_name = "wallet"
    collector_name = "wallet"
    collector_version = "1"
    capabilities = frozenset({Capability.WALLET_ACCOUNT})

    def collect(self, source: ScanSource, *, timeout_seconds: int) -> CollectionResult:
        """Collect one account result through the canonical collector seam.

        A wallet source names the endpoint in `locator` and the account in
        `metadata["subject"]`, because an account is not an endpoint and the
        locator grammar is `scheme://host:port`. A source without a subject is
        an unsupported source, reported as such in place of an exception.
        """
        unsupported = (
            source.kind is not SourceKind.ENDPOINT or source.protocol not in SUBJECT_SCHEMES
        )
        if unsupported:
            return self._refuse(
                f"a wallet source is an endpoint on {sorted(SUBJECT_SCHEMES)}, "
                f"and this one is {source.protocol!r} of kind {source.kind.value}"
            )
        subject = source.metadata.get("subject", "")
        if not subject:
            return self._refuse("a wallet source carries the account in metadata['subject']")
        try:
            target = _target_from_source(source, subject)
        except ValueError as exc:
            return self._refuse(str(exc))
        result = self.scan(target, timeout_seconds=timeout_seconds)
        return CollectionResult(
            collector=self.collector_name,
            collector_version=self.collector_version,
            scan_result=result,
        )

    def _refuse(self, message: str) -> CollectionResult:
        """Report an unusable source as a failure the caller cannot mistake for a scan."""
        return CollectionResult(
            collector=self.collector_name,
            collector_version=self.collector_version,
            failure=CollectionFailure(kind=CollectionFailureKind.UNSUPPORTED, message=message),
        )

    def scan(
        self, target: ScanTarget, *, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    ) -> ScanResult:
        """Collect wallet evidence for one account."""
        return scan_wallet(target, timeout_seconds=timeout_seconds)
