# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Local OpenSSL path, version, and TLS-group capability detection.

Executable and reported library -> shared version check -> dependency metadata
Eligible dependency -> required group check -> readiness or typed failure
"""

from __future__ import annotations

import os  # noqa: F401 -- compatibility module attribute for existing callers/tests
from dataclasses import dataclass

from packaging.version import Version

from qureddy.core.errors import (
    LocalOpenSSLBroken,
    LocalOpenSSLIsLibreSSL,
    LocalOpenSSLLacksGroup,
    LocalOpenSSLTooOld,
    LocalOpenSSLVersionMismatch,
    LocalOpenSSLVersionUnreadable,
)
from qureddy.core.models import FailureCategory, OpenSSLDependency
from qureddy.scanners.tls.openssl_probe._capability_io import (
    extract_library_version,
    extract_libressl_version,
    extract_version,
    parse_tls_list,
    run_openssl,
)
from qureddy.scanners.tls.openssl_probe._constants import (
    DEFAULT_TIMEOUT_SECONDS,
    ENV_OVERRIDE,
    HYBRID_GROUP,
    MIN_OPENSSL_VERSION,
    OPENSSL_COMPATIBLE_MIN,
    OPENSSL_COMPATIBLE_UPPER_BOUND,
    OPENSSL_LTS_LABEL,
    OPENSSL_REVIEWED_UPPER_BOUND,
    SUPPORTED_OPENSSL_RELEASES,
)
from qureddy.scanners.tls.openssl_probe.resolver import (
    resolve_openssl_path,
    resolve_openssl_with_capability,
)

_INSTALL_GUIDANCE = (
    f"pip installs QuReddy, not OpenSSL. Install a checksum-verified OpenSSL {OPENSSL_LTS_LABEL} "  # noqa: S608  # nosec B608 -- operator guidance, not SQL
    f"LTS build separately (minimum: {MIN_OPENSSL_VERSION}), then pass "
    "--openssl PATH or set QUREDDY_OPENSSL. macOS: the Homebrew openssl@3.5 formula is "
    "a moving channel; select it only after `openssl version` reports a supported 3.5.x "
    "release for the executable and any explicitly reported linked library. Linux: install "
    "OpenSSL 3.5.x LTS from your distribution or trusted vendor. Windows: install a "
    "maintained OpenSSL 3.5.x LTS distribution and pass its full path."
)

__all__ = [
    "OpenSSLInventories",
    "probe_capability",
    "probe_inventories",
    "probe_version",
    "raise_if_unusable",
    "resolve_openssl_path",
    "resolve_openssl_with_capability",
]


@dataclass(frozen=True, slots=True)
class OpenSSLInventories:
    """Target-free local lists reported by the selected OpenSSL executable."""

    kex_groups: tuple[str, ...]
    signature_algorithms: tuple[str, ...]


def probe_capability(
    openssl_path: str,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> OpenSSLDependency:
    """Return typed version and group support for a local OpenSSL binary."""
    _, dependency = probe_version(openssl_path, timeout_seconds=timeout_seconds)
    if dependency.failure_category is not None:
        return dependency
    groups_text = run_openssl(
        [openssl_path, "list", "-tls1_3", "-tls-groups"],
        timeout_seconds=timeout_seconds,
    )
    groups = parse_tls_list(groups_text)
    hybrid = HYBRID_GROUP.lower() in {group.lower() for group in groups}
    return dependency.model_copy(
        update={
            "supports_tls13_groups": bool(groups),
            "supports_x25519mlkem768": hybrid,
            "confidence_note": dependency.confidence_note if hybrid else None,
            "failure_category": None if hybrid else FailureCategory.LOCAL_OPENSSL_LACKS_GROUP,
        }
    )


def probe_inventories(
    openssl_path: str,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> OpenSSLInventories:
    """Read supported KEX groups and signature algorithms without a target."""
    groups = parse_tls_list(
        run_openssl(
            [openssl_path, "list", "-tls1_3", "-tls-groups"],
            timeout_seconds=timeout_seconds,
        )
    )
    signatures = parse_tls_list(
        run_openssl(
            [openssl_path, "list", "-tls-signature-algorithms"],
            timeout_seconds=timeout_seconds,
        )
    )
    if not groups or not signatures:
        raise LocalOpenSSLBroken(
            "OpenSSL returned an empty TLS inventory",
            dependency=OpenSSLDependency(
                path=openssl_path, failure_category=FailureCategory.LOCAL_OPENSSL_BROKEN
            ),
        )
    return OpenSSLInventories(tuple(groups), tuple(signatures))


def probe_version(openssl_path: str, *, timeout_seconds: int) -> tuple[str, OpenSSLDependency]:
    """Check the executable and linked library once, retaining the original banner for X.509."""
    version_text = run_openssl([openssl_path, "version"], timeout_seconds=timeout_seconds).strip()
    version = extract_version(version_text)
    library_version = extract_library_version(version_text)
    libressl_version = extract_libressl_version(version_text)
    failure: FailureCategory | None
    confidence_note = None
    if libressl_version is not None:
        failure = FailureCategory.LOCAL_OPENSSL_IS_LIBRESSL
    elif version is None or ("(Library:" in version_text and library_version is None):
        failure = FailureCategory.LOCAL_OPENSSL_VERSION_UNREADABLE
    else:
        failure, confidence_note = _version_policy(version, library_version)
    return version_text, OpenSSLDependency(
        path=openssl_path,
        version=_render_version(version, library_version) or libressl_version,
        confidence_note=confidence_note,
        failure_category=failure,
    )


def _version_policy(
    executable: Version, library: Version | None
) -> tuple[FailureCategory | None, str | None]:
    """Return the first failure or a confidence note for a newer runtime.

    A newer executable cannot mask an older library. Check prereleases
    explicitly because they can sort inside a supported version window.
    """
    confidence_note = None
    for version in (executable, library):
        if version is None:
            continue
        if version < MIN_OPENSSL_VERSION:
            return FailureCategory.LOCAL_OPENSSL_TOO_OLD, None
        if version.is_prerelease:
            return FailureCategory.LOCAL_OPENSSL_VERSION_MISMATCH, None
        if version < OPENSSL_REVIEWED_UPPER_BOUND:
            continue
        if not OPENSSL_COMPATIBLE_MIN <= version < OPENSSL_COMPATIBLE_UPPER_BOUND:
            return FailureCategory.LOCAL_OPENSSL_VERSION_MISMATCH, None
        confidence_note = (
            "Lower confidence in results because the local runtime is outside "
            f"the reviewed OpenSSL {OPENSSL_LTS_LABEL}.x LTS series."
        )
    return None, confidence_note


def _render_version(version: Version | None, library_version: Version | None) -> str | None:
    """Render an explicit CLI/library mismatch without changing clean output."""
    if version is None:
        return None
    if library_version is not None and library_version != version:
        return f"{version} (Library: OpenSSL {library_version})"
    return str(version)


def raise_if_unusable(dep: OpenSSLDependency) -> None:
    """Translate an unusable dependency into its public typed exception."""
    category = dep.failure_category
    if category is FailureCategory.LOCAL_OPENSSL_BROKEN:
        raise LocalOpenSSLBroken(f"OpenSSL at {dep.path} exited nonzero", dependency=dep)
    if category is FailureCategory.LOCAL_OPENSSL_VERSION_UNREADABLE:
        message = (
            f"OpenSSL at {dep.path} has unparseable version output "
            f"(required: {SUPPORTED_OPENSSL_RELEASES})"
        )
        raise LocalOpenSSLVersionUnreadable(message, dependency=dep)
    if category is FailureCategory.LOCAL_OPENSSL_IS_LIBRESSL:
        raise LocalOpenSSLIsLibreSSL(_libressl_guidance(dep), dependency=dep)
    if category is FailureCategory.LOCAL_OPENSSL_TOO_OLD:
        raise LocalOpenSSLTooOld(
            f"OpenSSL {dep.version} is below the required minimum {MIN_OPENSSL_VERSION} "
            f"for {OPENSSL_LTS_LABEL}.x LTS. "
            f"{_INSTALL_GUIDANCE}",
            dependency=dep,
        )
    if category is FailureCategory.LOCAL_OPENSSL_VERSION_MISMATCH:
        raise LocalOpenSSLVersionMismatch(
            f"OpenSSL {dep.version} is unsupported. Use {SUPPORTED_OPENSSL_RELEASES} "
            "for the executable and any reported linked library. "
            f"{_INSTALL_GUIDANCE}",
            dependency=dep,
        )
    if category is FailureCategory.LOCAL_OPENSSL_LACKS_GROUP:
        raise LocalOpenSSLLacksGroup(
            f"OpenSSL at {dep.path} does not list {HYBRID_GROUP}",
            dependency=dep,
        )


def _libressl_guidance(dep: OpenSSLDependency) -> str:
    return (
        f"{dep.path} is LibreSSL {dep.version}, not OpenSSL — install a checksum-verified "
        f"OpenSSL {OPENSSL_LTS_LABEL}.x LTS build with {HYBRID_GROUP}, then pass "
        f"--openssl PATH or set {ENV_OVERRIDE}. On macOS, Homebrew openssl@3.5 is a "
        "moving channel; select it only after `openssl version` reports a supported 3.5.x for the "
        "executable and any explicitly reported linked library."
    )
