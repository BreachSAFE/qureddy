# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Legacy TLS protocol + full cipher-suite enumeration (issue #192).

`openssl_probe.py` only ever asks "does this target negotiate the one
PQC-relevant hybrid/classical group on TLS 1.3?" — real, but a narrower
question than "what is this target's whole protocol/cipher surface,"
which is what a credible "PQC readiness" claim needs (independent TLS
scanners found TLS 1.0/1.1 and a SWEET32-vulnerable 3DES cipher on a
target qureddy reported clean on, because qureddy never asked).

Kept out of `openssl_probe.py` (already near its 400-line hard ceiling,
issue #82) rather than adding to an over-ceiling file, same reasoning
as `cert_probe.py`.

## Why `@SECLEVEL=0` is required, and why this still works on the
## project's supported OpenSSL 3.5 LTS series

OpenSSL 3.x's default security level (1) refuses TLS < 1.2 and most
legacy ciphers outright — confirmed live: `openssl s_client -tls1`
against a real target fails with "no protocols available" on a stock
OpenSSL 3.x build. This is a *security-level* gate, not a compile-time
one: appending `@SECLEVEL=0` to the `-cipher` string restores TLS 1.0/
1.1 negotiation on the same binary (confirmed live against real
targets: `pq.cloudflareresearch.com` negotiates TLSv1 with SECLEVEL=0,
fails without it). No second, legacy-enabled OpenSSL build is needed —
unlike testssl.sh, which historically vendors its own OpenSSL for
exactly this reason.

## Why iterative exclusion, not one-cipher-at-a-time

A naive sweep (try each of OpenSSL's ~65 known TLS 1.2 cipher names
individually) is O(candidate_count) handshakes per protocol — correct
but slow. Offering the *entire* remaining candidate list each round and
recording whichever one the server actually picks (its real preference
order) turns this into O(accepted_count) handshakes per protocol —
the same method testssl.sh uses. Measured live: ~65-100ms per real
handshake; a full TLS 1.0/1.1/1.2 sweep against a real target completes
in the 10s-of-seconds range, not minutes.

ANTIPATTERN ACCEPTED: cert-verification-skip (inherited from the same
reasoning as `cert_probe.py` — this must observe what a target actually
offers, including deliberately-weak configurations, not refuse to look).

## Runtime coverage

The modern OpenSSL 3.5.x lane still uses `@SECLEVEL=0` to expose protocols
and ciphers that are security-level gated. It cannot restore suites compiled
out of that build, such as RC4 and 3DES. When OpenSSL 1.0.2u is locally
available, QuReddy runs this same sweep in a separate compatibility lane and
merges its findings with the modern lane. If either runtime is unavailable,
the scan continues with the runtime it can find and reports incomplete
legacy coverage. `WEAK_CIPHER_MARKERS` remains forward-compatible with
results from either lane.
"""

from __future__ import annotations

import re
import subprocess
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from qureddy.core.logging import get_logger
from qureddy.scanners.tls._classify import is_server_decline
from qureddy.scanners.tls._legacy_probe_concurrency import run_bounded_probes
from qureddy.scanners.tls.connection import StartTLSMode, build_s_client_args
from qureddy.scanners.tls.native_selector import probe_excluded_suites
from qureddy.scanners.tls.openssl_probe.executor import LaunchStatus, raise_for_launch
from qureddy.scanners.tls.openssl_probe.executor import run_openssl as execute
from qureddy.scanners.tls.parse import _temp_key_bits

_log = get_logger(__name__)

# NOT parse.py's CIPHERSUITE regex: that pattern (`[A-Z0-9_]+`) is
# written for TLS 1.3's IANA underscore-style names
# (TLS_AES_128_GCM_SHA256), the only cipher-name shape
# openssl_probe.py's forced-TLS-1.3 probes ever see. Legacy TLS
# 1.0-1.2 cipher names use OpenSSL's hyphenated "classic" naming
# convention (ECDHE-RSA-AES256-SHA) — confirmed live, the shared
# regex silently matched nothing against real legacy-protocol output
# during development of this module. Two genuinely different name
# grammars, not one regex two ways to write it.
_LEGACY_CIPHERSUITE = re.compile(
    r"(?:Ciphersuite:|Cipher is)[^\S\r\n]*(?P<cipher>[A-Za-z0-9_-]+)",
    re.MULTILINE,
)

DEFAULT_TIMEOUT_SECONDS = 10
MAX_INDIVIDUAL_PROBE_WORKERS = 5
# Temporary lane guard until the scan-wide budget in #998 is available. This
# is a wall-clock safety limit, not a failure-count cutoff: responsive targets
# still attempt the complete candidate list.
INDIVIDUAL_SWEEP_BUDGET_SECONDS = 120
_SECLEVEL_OVERRIDE = "@SECLEVEL=0"

# SSLv2/SSLv3 intentionally excluded: OpenSSL 3.x does not compile them
# in at all (unlike TLS 1.0/1.1, which are merely SECLEVEL-gated), so no
# flag on this binary can restore them — a genuinely different, EOL-only
# build would be required, out of scope here.
LEGACY_PROTOCOLS: tuple[tuple[str, str], ...] = (
    ("-tls1", "TLSv1"),
    ("-tls1_1", "TLSv1.1"),
    ("-tls1_2", "TLSv1.2"),
)


# Weak-cipher markers and their protocol-neutral predicate live in
# ``qureddy.core.ciphers`` so output adapters and future scanners share one
# source of truth.
@dataclass(frozen=True, slots=True)
class LegacyProtocolResult:
    """Outcome of one protocol's cipher-enumeration sweep."""

    protocol_flag: str
    protocol_version: str
    offered: bool
    accepted_ciphers: tuple[str, ...]
    accepted_cipher_bits: tuple[tuple[str, int | None], ...] = ()
    probe_incomplete: bool = False
    """True when a subprocess timeout cut the sweep short — issue #246.

    Distinct from a genuine, complete "server rejects every candidate"
    result: `offered=False` alone doesn't distinguish "we asked and the
    answer was no" from "we don't know, the probe never finished."
    """
    duration_ms: int | None = None


def _run_openssl(
    args: list[str], *, event_prefix: str, timeout_seconds: int
) -> subprocess.CompletedProcess[str] | None:
    """One openssl call via the executor; returns None on timeout (degrade).

    Callers read ``.returncode`` / ``.stdout`` / ``.stderr`` off the returned
    ``CompletedProcess``, so the executor outcome is re-wrapped into one to keep
    those call sites unchanged. A missing or unlaunchable binary now raises the
    typed exit-3 error via ``raise_for_launch`` (the OSError was previously
    uncaught and crashed the sweep).
    """
    _log.info(f"{event_prefix}.start", args=args, timeout_seconds=timeout_seconds)
    outcome = execute(args, timeout_seconds=timeout_seconds)
    if outcome.timed_out:
        _log.warning(f"{event_prefix}.timeout", args=args, timeout_seconds=timeout_seconds)
        return None
    if outcome.launch is not LaunchStatus.OK:
        _log.error(f"{event_prefix}.openssl_unlaunchable", openssl_path=args[0])
    raise_for_launch(outcome, args[0])
    _log.info(f"{event_prefix}.complete", return_code=outcome.returncode)
    return_code = outcome.returncode
    assert return_code is not None  # noqa: S101 -- OK launch guarantees an exit code
    return subprocess.CompletedProcess(args, return_code, outcome.stdout, outcome.stderr)


def _candidate_ciphers(
    openssl_path: str,
    protocol_flag: str,
    *,
    timeout_seconds: int,
    legacy_compat: bool = False,
) -> tuple[list[str], bool]:
    """List every cipher name this OpenSSL build knows for `protocol_flag`.

    Seeds the candidate set from the local binary's own knowledge
    (`openssl ciphers -s <flag> ...`) rather than a hand-maintained
    table — avoids drifting from whatever names this specific OpenSSL
    build actually uses.

    Returns `(candidates, timed_out)`. Issue #246: a subprocess timeout
    (`completed is None`) is a "we don't know" outcome, not the same
    thing as this OpenSSL build genuinely listing zero ciphers for the
    protocol (which never happens in practice) — the caller must be
    able to tell these apart instead of both collapsing to `[]`.
    """
    args = [
        openssl_path,
        "ciphers",
        "-s",
        protocol_flag,
        "ALL:COMPLEMENTOFALL" if legacy_compat else f"ALL:COMPLEMENTOFALL:{_SECLEVEL_OVERRIDE}",
    ]
    completed = _run_openssl(
        args, event_prefix="legacy_probe.candidates", timeout_seconds=timeout_seconds
    )
    if completed is None:
        return [], True
    if completed.returncode != 0 or not completed.stdout.strip():
        return [], False
    return completed.stdout.strip().split(":"), False


def _handshake_with_cipher_list(
    openssl_path: str,
    host: str,
    port: int,
    sni: str | None,
    protocol_flag: str,
    cipher_list: list[str],
    *,
    timeout_seconds: int,
    starttls: StartTLSMode | None = None,
    legacy_compat: bool = False,
) -> tuple[str | None, int | None, bool, bool]:
    """One handshake offering `cipher_list`.

    Returns `(negotiated_cipher_or_None, key_bits, timed_out, retry_individually)`.
    A client-side failure for a broad list can be caused by one unusable
    candidate (for example an ECDHE suite on an old runtime); callers can
    retry the remaining candidates one at a time instead of losing a
    supported RC4/3DES suite behind that failure.
    """
    args = build_s_client_args(
        openssl_path,
        host,
        port,
        sni,
        extra=(
            protocol_flag,
            "-cipher",
            ":".join(cipher_list if legacy_compat else [*cipher_list, _SECLEVEL_OVERRIDE]),
        ),
        starttls=starttls,
    )
    completed = _run_openssl(
        args, event_prefix="legacy_probe.handshake", timeout_seconds=timeout_seconds
    )
    if completed is None:
        return None, None, True, False
    if completed.returncode != 0:
        # A client failure is not evidence that the peer rejected every remaining
        # cipher. Preserve unknown coverage unless the transcript contains a
        # recognized peer alert, which is a confirmed negative (#817).
        transcript = f"{completed.stdout}\n{completed.stderr}"
        if is_server_decline(transcript):
            return None, None, False, False
        return None, None, False, True
    # `-brief` output can land on either stream; join with `\n`, not bare
    # concatenation, so a stream boundary cannot create a synthetic match.
    combined = f"{completed.stdout}\n{completed.stderr}"
    match = _LEGACY_CIPHERSUITE.search(combined)
    return (
        (match.group("cipher") if match else None),
        _temp_key_bits(combined),
        False,
        match is None,
    )


def probe_legacy_protocol(
    openssl_path: str,
    host: str,
    port: int,
    sni: str | None,
    protocol_flag: str,
    protocol_version: str,
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    starttls: StartTLSMode | None = None,
    legacy_compat: bool = False,
    native_fallback: bool = False,
    probe_executor: ThreadPoolExecutor | None = None,
    probe_deadline: float | None = None,
) -> LegacyProtocolResult:
    """Iterative-exclusion cipher enumeration for one legacy protocol version.

    Offers the full remaining candidate list each round; the server's
    picked cipher is removed before the next round, so this terminates
    in accepted-cipher-count rounds, not candidate-count rounds.
    """
    _log.info("legacy_probe.protocol.start", protocol=protocol_version)
    started = time.monotonic()
    accepted, incomplete, had_candidates = _enumerate_ciphers(
        openssl_path,
        host,
        port,
        sni,
        protocol_flag,
        timeout_seconds=timeout_seconds,
        starttls=starttls,
        legacy_compat=legacy_compat,
        probe_executor=probe_executor,
        probe_deadline=probe_deadline,
    )
    accepted = _normalize_cipher_observations(accepted)
    if starttls is None and native_fallback and had_candidates and not incomplete:
        native_accepted, native_incomplete = probe_excluded_suites(
            host, port, sni, protocol_version, timeout_seconds=timeout_seconds
        )
        native_observations = _normalize_cipher_observations(native_accepted)
        accepted_names = {cipher for cipher, _bits in accepted}
        accepted.extend(
            observation
            for observation in native_observations
            if observation[0] not in accepted_names
        )
        incomplete = incomplete or native_incomplete
    return _legacy_protocol_result(
        protocol_flag,
        protocol_version,
        accepted,
        incomplete,
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def _normalize_cipher_observations(
    accepted: Sequence[tuple[str, int | None] | str],
) -> list[tuple[str, int | None]]:
    return [item if isinstance(item, tuple) else (item, None) for item in accepted]


def _enumerate_ciphers(
    openssl_path: str,
    host: str,
    port: int,
    sni: str | None,
    protocol_flag: str,
    *,
    timeout_seconds: int,
    starttls: StartTLSMode | None,
    legacy_compat: bool,
    probe_executor: ThreadPoolExecutor | None = None,
    probe_deadline: float | None = None,
) -> tuple[list[tuple[str, int | None]], bool, bool]:
    remaining, incomplete = _candidate_ciphers(
        openssl_path,
        protocol_flag,
        timeout_seconds=timeout_seconds,
        legacy_compat=legacy_compat,
    )
    if not remaining:
        return [], incomplete, False
    accepted, sweep_incomplete, retry_individually = _sweep_cipher_candidates(
        openssl_path,
        host,
        port,
        sni,
        protocol_flag,
        remaining,
        timeout_seconds=timeout_seconds,
        starttls=starttls,
        legacy_compat=legacy_compat,
    )
    incomplete = incomplete or sweep_incomplete
    if retry_individually:
        individual_accepted, individual_incomplete = _enumerate_individually(
            openssl_path,
            host,
            port,
            sni,
            protocol_flag,
            remaining,
            timeout_seconds=timeout_seconds,
            starttls=starttls,
            legacy_compat=legacy_compat,
            probe_executor=probe_executor,
            probe_deadline=probe_deadline,
        )
        accepted.extend(individual_accepted)
        incomplete = incomplete or individual_incomplete
    return accepted, incomplete, True


def _sweep_cipher_candidates(
    openssl_path: str,
    host: str,
    port: int,
    sni: str | None,
    protocol_flag: str,
    remaining: list[str],
    *,
    timeout_seconds: int,
    starttls: StartTLSMode | None,
    legacy_compat: bool,
) -> tuple[list[tuple[str, int | None]], bool, bool]:
    """Offer the remaining list until the target declines or times out."""
    accepted: list[tuple[str, int | None]] = []
    incomplete = False
    while remaining:
        cipher, key_bits, timed_out, retry_individually = _handshake_with_cipher_list(
            openssl_path,
            host,
            port,
            sni,
            protocol_flag,
            remaining,
            timeout_seconds=timeout_seconds,
            starttls=starttls,
            legacy_compat=legacy_compat,
        )
        if timed_out:
            incomplete = True
            break
        if retry_individually:
            return accepted, incomplete, True
        if cipher is None or cipher not in remaining:
            break
        accepted.append((cipher, key_bits))
        remaining.remove(cipher)
    return accepted, incomplete, False


def _enumerate_individually(
    openssl_path: str,
    host: str,
    port: int,
    sni: str | None,
    protocol_flag: str,
    candidates: list[str],
    *,
    timeout_seconds: int,
    starttls: StartTLSMode | None,
    legacy_compat: bool,
    budget_seconds: int = INDIVIDUAL_SWEEP_BUDGET_SECONDS,
    probe_executor: ThreadPoolExecutor | None = None,
    probe_deadline: float | None = None,
) -> tuple[list[tuple[str, int | None]], bool]:
    """Best-effort one-cipher fallback with bounded concurrency.

    A broad-list client failure does not identify which candidate caused it,
    so every candidate remains eligible. Five workers keep the subprocess
    count bounded while a wall-clock budget prevents a non-responsive peer
    from holding the scan forever. The budget is not a failure-count cutoff.
    """
    deadline = probe_deadline or (time.monotonic() + budget_seconds)

    def probe(_index: int, candidate: str) -> tuple[tuple[str, int | None] | None, bool]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, True
        probe_timeout = max(1, min(timeout_seconds, int(remaining + 0.999)))
        cipher, key_bits, timed_out, retry_individually = _handshake_with_cipher_list(
            openssl_path,
            host,
            port,
            sni,
            protocol_flag,
            [candidate],
            timeout_seconds=probe_timeout,
            starttls=starttls,
            legacy_compat=legacy_compat,
        )
        return ((candidate, key_bits) if cipher == candidate else None), (
            timed_out or retry_individually
        )

    return run_bounded_probes(
        candidates,
        probe,
        max_workers=MAX_INDIVIDUAL_PROBE_WORKERS,
        deadline=deadline,
        executor=probe_executor,
    )


def _legacy_protocol_result(
    protocol_flag: str,
    protocol_version: str,
    accepted: Sequence[tuple[str, int | None] | str],
    incomplete: bool,
    *,
    duration_ms: int,
) -> LegacyProtocolResult:
    """Record the outcome and elapsed time once, even when the sweep timed out."""
    observations = _normalize_cipher_observations(accepted)
    result = LegacyProtocolResult(
        protocol_flag=protocol_flag,
        protocol_version=protocol_version,
        offered=bool(observations),
        accepted_ciphers=tuple(cipher for cipher, _bits in observations),
        accepted_cipher_bits=tuple(observations),
        probe_incomplete=incomplete,
        duration_ms=duration_ms,
    )
    _log.info(
        "legacy_probe.protocol.complete",
        protocol=protocol_version,
        offered=result.offered,
        incomplete=result.probe_incomplete,
        duration_ms=duration_ms,
    )
    return result
