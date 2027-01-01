# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Expose the native IKEv2 prober through the adapter contract ``scanner.py`` uses.

``IKEScanner`` is written against a single ``run(source, *, timeout_seconds)``
method, so a second backend needs no scanner change. The two adapters differ
only in how a ``ParsedIKEResponse`` is obtained, which keeps ``parser.py``,
``classify.py`` and ``evidence.py`` shared rather than duplicated per backend.

The native backend is IKEv2 only. An IKEv1 mode is reported as unsupported
rather than silently probed over IKEv2, because a caller asking for Main Mode
and receiving IKEv2 evidence would read a version it never tested.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import time
from dataclasses import replace
from urllib.parse import urlparse

from qureddy.core.contracts import (
    CollectionFailure,
    CollectionFailureKind,
    ScanSource,
    SourceKind,
)
from qureddy.core.ids import new_id
from qureddy.core.models import Evidence
from qureddy.core.probe_models import (
    ExternalToolDependency,
    ProbeCommand,
    ProbeResult,
)
from qureddy.core.vocabulary import (
    Confidence,
    FailureCategory,
    ObservationType,
)
from qureddy.scanners.ike._packet import (
    _NAMES_KE,
    _T_ADDKE1,
    NOTIFY_INTERMEDIATE_SUPPORTED,
    PORT_NAT_T,
    available_methods,
)
from qureddy.scanners.ike.adapter import IkeProbeResult
from qureddy.scanners.ike.evidence import response_evidence
from qureddy.scanners.ike.native import (
    LocalProbeError,
    NativeProbe,
)
from qureddy.scanners.ike.native_sweep import sweep
from qureddy.scanners.ike.types import IKEMode, IKEParseStatus

#: Reported as the tool name so provenance distinguishes a native run from an
#: ``ike-scan`` run in the same result set.
TOOL_ID = "qureddy-native-ike"

#: Set to "0" to suppress the native pass. Present for hermetic tests: they stub
#: the ike-scan subprocess, and a probe that speaks the protocol directly would
#: reach the network regardless of that stub.
NATIVE_IKE_ENV = "QUREDDY_NATIVE_IKE"

#: The probe calls OpenSSL only to generate ephemeral public values, so a host
#: whose OpenSSL lacks ML-KEM can still probe the classical methods. Absence of
#: every method is the dependency failure; a partial set is not.
_EMPTY = FailureCategory.LOCAL_OPENSSL_MISSING

#: A responder that sent a notify answered, so REJECTED carries no failure: the
#: refusal is the observation. Silence maps to the same category the ike-scan
#: adapter uses, so a quiet target reads `no_response` from either backend and
#: a responder that drops one group silently does not fail the whole scan.
_FAILURE_BY_STATUS: dict[IKEParseStatus, FailureCategory | None] = {
    IKEParseStatus.RESPONDED: None,
    IKEParseStatus.REJECTED: None,
    IKEParseStatus.NO_RESPONSE: FailureCategory.IKE_TARGET_NO_RESPONSE,
    IKEParseStatus.UNBOUND: FailureCategory.IKE_OUTPUT_MALFORMED,
}

#: Source metadata key carrying the first attempt number this pass may use. The
#: scanner sets it past the ike-scan rows for the same mode and transport, so
#: the two backends never share a CBOM probe key.
FIRST_ATTEMPT_KEY = "first_attempt"

#: Wall-clock ceiling for one sweep, as a multiple of the per-probe timeout. A
#: silent target costs one timeout per method, so the ceiling bounds the pass
#: instead of letting it grow with the method list.
_BUDGET_FACTOR = 6


#: The scanner-wide OpenSSL override. Named here rather than imported from the
#: TLS package so the IKE scanner does not depend on a sibling scanner; the
#: variable is part of the CLI contract, not of either scanner.
OPENSSL_ENV = "QUREDDY_OPENSSL"


def _default_openssl() -> str:
    """Resolve the OpenSSL to use, honouring the scanner-wide override.

    A bare ``openssl`` is the fallback and is deliberately last: on a host with
    several formulae installed the newest owns the unversioned symlink, so the
    override is what keeps a probe on the pinned series.
    """
    return os.environ.get(OPENSSL_ENV) or "openssl"


def _openssl_version(openssl: str) -> str | None:
    """Return the OpenSSL version string, or None when it cannot be read."""
    try:
        out = subprocess.run(  # noqa: S603 - argv list, shell=False
            [openssl, "version"], capture_output=True, text=True, check=False, timeout=10
        ).stdout.strip()
    except OSError, subprocess.SubprocessError:
        return None
    return out or None


def _selected_group(probe: NativeProbe) -> int | None:
    """Require a single matching primary group before attributing a native selection."""
    response = probe.response
    if response.mode is not IKEMode.IKEV2 or response.status is not IKEParseStatus.RESPONDED:
        return None
    if not probe.responder_spi or not probe.responder_spi.strip("0"):
        return None
    if len(response.dh_groups) != 1 or response.dh_groups[0][0] != probe.key_exchange:
        return None
    if probe.additional_accepted not in (None, 0, probe.additional_key_exchange):
        return None
    return probe.key_exchange


def _addke_evidence(probe: NativeProbe, mode: Evidence) -> Evidence:
    """Bind an extra selection to the same attempt. Completion requires separate evidence."""
    accepted = probe.additional_accepted
    offered = probe.additional_key_exchange
    name = _NAMES_KE.get(accepted, str(accepted)) if accepted else None
    return Evidence(
        id=new_id("ev"),
        asset_id=mode.asset_id,
        evidence_type="ike.addke.selected" if name else "ike.addke.not_selected",
        observation_type=(ObservationType.NEGOTIATED if name else ObservationType.NOT_OFFERED),
        source=mode.source,
        protocol="ike",
        protocol_version=mode.protocol_version,
        ike_exchange_mode=mode.ike_exchange_mode,
        transport=mode.transport,
        attempt_number=mode.attempt_number,
        probe_identity=mode.probe_identity,
        probe_state=mode.probe_state,
        return_code=mode.return_code,
        duration_ms=mode.duration_ms,
        ike_group_id=accepted if name else None,
        algorithm=name,
        negotiated_group=name,
        # High: the responder's own transform, read off the wire. The ike-scan
        # backend cannot reach this field at all, which is why its records stay
        # low-confidence.
        confidence=Confidence.HIGH if name else Confidence.MEDIUM,
        notes=(
            f"addke1_offered={offered}",
            f"addke1_offered_name={_NAMES_KE.get(offered, '?') if offered is not None else '?'}",
            f"addke1_accepted={accepted if accepted is not None else 'none'}",
            f"rfc=9370 transform_type={_T_ADDKE1}",
        ),
    )


def _intermediate_evidence(probe: NativeProbe, asset_id: str, source: str) -> Evidence:
    """Record whether the responder advertised RFC 9242 IKE_INTERMEDIATE support.

    RFC 9370 carries additional key exchanges inside IKE_INTERMEDIATE
    exchanges, so a responder that never sends INTERMEDIATE_EXCHANGE_SUPPORTED
    cannot complete a multi-round post-quantum exchange whatever its ADDKE
    transforms say. That makes this an independent post-quantum signal rather
    than a restatement of the ADDKE result.
    """
    supported = NOTIFY_INTERMEDIATE_SUPPORTED in probe.status_notifies
    return Evidence(
        id=new_id("ev"),
        asset_id=asset_id,
        evidence_type=("ike.intermediate.supported" if supported else "ike.intermediate.absent"),
        # The notification is the responder's own advertisement, so its presence
        # is observed. Its absence is observed too: the exchange succeeded and
        # the notification was not in it.
        observation_type=ObservationType.OBSERVED,
        source=source,
        protocol="ike",
        protocol_version="IKEv2",
        confidence=Confidence.HIGH,
        notes=(
            f"rfc=9242 notify={NOTIFY_INTERMEDIATE_SUPPORTED}",
            f"intermediate_exchange_supported={supported}",
            "status_notifies=" + ",".join(str(n) for n in probe.status_notifies),
        ),
    )


class NativeIkeAdapter:
    """IKEv2 backend that speaks the protocol instead of invoking ``ike-scan``."""

    tool_id = TOOL_ID

    #: Exchanges the last run sent, read by the scanner for total_attempts.
    last_probe_count = 0

    def __init__(
        self, *, openssl: str | None = None, timeout: float = 4.0, retries: int = 1
    ) -> None:
        """Configure the OpenSSL path, per-probe timeout and silent-probe retries."""
        # The OpenSSL path is server-owned, matching the TLS scanner: a caller
        # naming an executable is the primitive the tool contract forbids.
        self._openssl = openssl or _default_openssl()
        self._timeout = timeout
        self._retries = retries

    def available(self) -> bool:
        """True when at least one key exchange method can be generated locally."""
        return bool(available_methods(self._openssl))

    def version(self) -> str:
        """Report the probe's own contract version, not a third-party tool's."""
        return "ikev2-sa-init/1"

    def dependency(self) -> ExternalToolDependency:
        """Describe the external runtime this backend actually uses."""
        methods = available_methods(self._openssl)
        return ExternalToolDependency(
            name="openssl",
            path=self._openssl,
            # The real version. Capability is reported through the failure
            # category, because a version string that encodes a count cannot be
            # compared against a pinned release.
            version=_openssl_version(self._openssl),
            failure_category=None if methods else _EMPTY,
        )

    def run(self, source: ScanSource, *, timeout_seconds: int) -> IkeProbeResult:
        """Probe one endpoint and project every exchange onto canonical Evidence."""
        self.last_probe_count = 0
        rejection = self._reject(source)
        if rejection is not None:
            return rejection

        parsed = urlparse(source.locator)
        host, port = parsed.hostname, parsed.port
        if host is None or port is None:  # pragma: no cover - _reject already refused this
            return self._failure(CollectionFailureKind.MALFORMED, "invalid IKE source metadata")
        asset_id = source.metadata["asset_id"]
        started = time.monotonic()
        per_probe = min(self._timeout, timeout_seconds)
        try:
            probes = sweep(
                host,
                port,
                timeout=per_probe,
                deadline=started + per_probe * _BUDGET_FACTOR,
            )
        except LocalProbeError as exc:
            # A fault on this host is never a statement about the responder, so
            # it surfaces as a collection failure rather than as no_response.
            return self._failure(CollectionFailureKind.UNAVAILABLE, str(exc))

        elapsed_ms = int((time.monotonic() - started) * 1000)
        nat_t = port == PORT_NAT_T or source.metadata.get("nat_t") == "true"
        first = int(source.metadata.get(FIRST_ATTEMPT_KEY, "1"))
        evidence = self._project(probes, asset_id, elapsed_ms, nat_t=nat_t, first=first)
        # The sweep sends one datagram per key exchange method and per
        # additional-key-exchange offer, so the count is the number of
        # exchanges attempted on the wire rather than the number of adapter
        # calls. Reporting 1 would understate the probing a target saw.
        self.last_probe_count = len(probes)
        # Findings stay in classify.py, which the scanner calls on the assembled
        # evidence. A backend emitting its own would be a second place severity
        # is decided.
        return IkeProbeResult(evidence=tuple(evidence), failure=None)

    def _project(
        self,
        probes: tuple[NativeProbe, ...],
        asset_id: str,
        elapsed_ms: int,
        *,
        nat_t: bool,
        first: int = 1,
    ) -> list[Evidence]:
        """Turn every exchange into canonical Evidence.

        The primary selection precedes any additional group. Both belong
        to the same attempt, even when the same group recurs in a later reply.
        """
        per_probe_ms = elapsed_ms // max(len(probes), 1)
        records: list[Evidence] = []
        # Each swept exchange is a distinct attempt. The CBOM keys a probe row by
        # mode, transport and attempt number, so leaving every probe at the
        # default of 1 collapses the whole sweep onto one key and the writer
        # rejects the duplicate.
        for attempt, probe in enumerate(probes, start=first):
            source = self._source_name(probe)
            selected = _selected_group(probe)
            rows = response_evidence(
                replace(probe.response, selected_ikev2_group=selected),
                asset_id=asset_id,
                source=source,
                probe_result=self._probe_result(probe, per_probe_ms, attempt),
                nat_t=nat_t,
            )
            records.extend(rows)
            if probe.status_notifies:
                records.append(_intermediate_evidence(probe, asset_id, source))
            if selected is not None and probe.additional_key_exchange is not None:
                records.append(_addke_evidence(probe, rows[0]))
        return records

    def _reject(self, source: ScanSource) -> IkeProbeResult | None:
        """Refuse a source this backend cannot answer for, or return None.

        An IKEv1 mode is refused rather than silently probed over IKEv2: a
        caller asking for Main Mode and receiving IKEv2 evidence would read a
        version it never tested.
        """
        if source.kind is not SourceKind.ENDPOINT or source.protocol != "ike":
            return self._failure(CollectionFailureKind.UNSUPPORTED, "source is not an IKE endpoint")
        if not self.available():
            return self._failure(
                CollectionFailureKind.UNAVAILABLE, "no key exchange method can be generated locally"
            )
        mode = source.metadata.get("mode")
        if mode and IKEMode(mode) is not IKEMode.IKEV2:
            return self._failure(
                CollectionFailureKind.UNSUPPORTED, f"native backend probes IKEv2 only, not {mode}"
            )
        parsed = urlparse(source.locator)
        if (
            source.metadata.get("asset_id") is None
            or parsed.hostname is None
            or parsed.port is None
        ):
            return self._failure(CollectionFailureKind.MALFORMED, "invalid IKE source metadata")
        return None

    def _source_name(self, probe: NativeProbe) -> str:
        """Name the exchange so one probe is distinguishable in the evidence set."""
        name = f"{TOOL_ID}:ke={probe.key_exchange}"
        if probe.additional_key_exchange is not None:
            name = f"{name}:addke1={probe.additional_key_exchange}"
        return name

    def _probe_result(self, probe: NativeProbe, duration_ms: int, attempt: int) -> ProbeResult:
        """Record what was sent, as the subprocess adapter records its argv.

        There is no stdout or stderr to digest, so the request's own parameters
        stand in: they are what a reader needs to reproduce the exchange.
        """
        args: tuple[str, ...] = (f"--key-exchange={probe.key_exchange}",)
        if probe.additional_key_exchange is not None:
            args = (*args, f"--addke1={probe.additional_key_exchange}")
        failure = _FAILURE_BY_STATUS.get(probe.response.status)
        return ProbeResult(
            command=ProbeCommand(
                executable=TOOL_ID,
                args=args,
                timeout_seconds=int(self._timeout),
            ),
            return_code=0,
            stdout_sha256=hashlib.sha256((probe.responder_spi or "").encode()).hexdigest(),
            stderr_sha256=hashlib.sha256(b"").hexdigest(),
            duration_ms=duration_ms,
            attempt_number=attempt,
            failure_category=failure,
        )

    def _failure(self, kind: CollectionFailureKind, message: str) -> IkeProbeResult:
        return IkeProbeResult(failure=CollectionFailure(kind=kind, message=message))


def configured_native() -> NativeIkeAdapter | None:
    """Return the native pass for a live scan, or None when the environment disables it."""
    return None if os.environ.get(NATIVE_IKE_ENV) == "0" else NativeIkeAdapter()
