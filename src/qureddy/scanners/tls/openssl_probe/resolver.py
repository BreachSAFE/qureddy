# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Cross-platform discovery of a usable OpenSSL 3.5.x binary.

Discovery only supplies candidates.  Every candidate, including an explicit
override, is probed through the scanner's single subprocess boundary before
it is returned.  This is important on macOS (where ``/usr/bin/openssl`` is
LibreSSL) and on Windows (where PATH often contains an unrelated OpenSSL).
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import sys
from pathlib import Path, PurePath

from packaging.version import InvalidVersion, Version

from qureddy.core.errors import (
    LocalOpenSSLBroken,
    LocalOpenSSLIsLibreSSL,
    LocalOpenSSLLacksGroup,
    LocalOpenSSLMissing,
    LocalOpenSSLTooOld,
    LocalOpenSSLVersionMismatch,
    LocalOpenSSLVersionUnreadable,
    QureddyError,
)
from qureddy.core.models import FailureCategory, OpenSSLDependency
from qureddy.scanners.tls.openssl_probe._capability_io import run_openssl
from qureddy.scanners.tls.openssl_probe._constants import (
    ENV_OVERRIDE,
    HYBRID_GROUP,
    LEGACY_ENV_OVERRIDE,
    OPENSSL_LTS_FORMULA,
    OPENSSL_LTS_LABEL,
    PINNED_OPENSSL_VERSION,
)


def _version_key(value: str) -> Version:
    """Return the canonical packaging version encoded in an OpenSSL path."""
    name = PurePath(value).parent.parent.name.removeprefix("openssl").lstrip("-_")
    try:
        return Version(name)
    except InvalidVersion:
        return Version("0")


def _present(*paths: str | None) -> list[str]:
    return [path for path in paths if path is not None]


def _win_registry_openssl() -> list[str]:
    if sys.platform != "win32":
        return []
    import winreg  # noqa: PLC0415 -- Windows-only stdlib module

    candidates: list[str] = []
    for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for subkey in (r"SOFTWARE\OpenSSL", r"SOFTWARE\WOW6432Node\OpenSSL"):
            try:
                with winreg.OpenKey(root, subkey) as key:
                    for name in ("OPENSSLDIR", "InstallDir", "InstallLocation"):
                        try:
                            base, _ = winreg.QueryValueEx(key, name)
                        except OSError:
                            continue
                        candidates.append(os.path.join(base, "bin", "openssl.exe"))  # noqa: PTH118 -- Windows path text
            except OSError:
                continue
    return candidates


def _mac_candidates() -> list[str]:
    return _present(
        f"/opt/homebrew/opt/{OPENSSL_LTS_FORMULA}/bin/openssl",
        f"/usr/local/opt/{OPENSSL_LTS_FORMULA}/bin/openssl",
        "/opt/local/bin/openssl",
        shutil.which("openssl"),
        shutil.which("openssl3"),
    )


def _unix_candidates() -> list[str]:
    candidates = _present(shutil.which("openssl3"), shutil.which("openssl"), "/usr/bin/openssl")
    candidates.extend(["/usr/local/bin/openssl", "/usr/local/ssl/bin/openssl"])
    for root in (Path("/opt"), Path("/usr/local")):
        candidates.extend(
            sorted(
                (str(path) for path in root.glob("openssl*/bin/openssl")),
                key=_version_key,
                reverse=True,
            )
        )
    return candidates


def _windows_candidates() -> list[str]:
    drive = os.environ.get("SystemDrive", "C:")  # noqa: SIM112 -- Windows variable spelling
    pf = os.environ.get("ProgramFiles", rf"{drive}\Program Files")  # noqa: SIM112
    pf64 = os.environ.get("ProgramW6432", pf)  # noqa: SIM112
    pfx86 = os.environ.get("ProgramFiles(x86)", rf"{drive}\Program Files (x86)")  # noqa: SIM112
    pdata = os.environ.get("ProgramData", rf"{drive}\ProgramData")  # noqa: SIM112
    user = os.environ.get("USERPROFILE", "")
    return _present(
        shutil.which("openssl"),
        rf"{pf64}\OpenSSL-Win64\bin\openssl.exe",
        rf"{pf}\OpenSSL-Win64\bin\openssl.exe",
        rf"{pfx86}\OpenSSL-Win32\bin\openssl.exe",
        rf"{pdata}\chocolatey\lib\openssl\tools\openssl.exe",
        rf"{pdata}\chocolatey\bin\openssl.exe",
        rf"{pf64}\Git\mingw64\bin\openssl.exe",
        rf"{pfx86}\Git\mingw64\bin\openssl.exe",
        rf"{drive}\msys64\mingw64\bin\openssl.exe",
        rf"{drive}\cygwin64\bin\openssl.exe",
        rf"{drive}\Strawberry\c\bin\openssl.exe",
        rf"{user}\scoop\apps\openssl\current\bin\openssl.exe" if user else None,
        *_win_registry_openssl(),
    )


def _candidate_paths() -> list[str]:
    """Return existence-filtered, de-duplicated platform candidates."""
    if sys.platform == "darwin":
        candidates = _mac_candidates()
    elif sys.platform.startswith(("linux", "cygwin", "msys")):
        candidates = _unix_candidates()
    elif sys.platform.startswith("win"):
        candidates = _windows_candidates()
    else:
        candidates = []

    seen: set[str] = set()
    result: list[str] = []
    for path in candidates:
        if Path(path).is_file():
            real = os.path.realpath(path)
            if real not in seen:
                seen.add(real)
                result.append(path)
    return result


def require_configured_openssl(configured: str, *, source: str = ENV_OVERRIDE) -> None:
    """Reject implicit PATH lookup before validating an operator-supplied binary."""
    path = Path(configured)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise LocalOpenSSLMissing(
            f"{source} must identify an executable file by absolute path.",
            dependency=_missing_dependency(configured or None),
        )


def _validate_candidate(path: str, timeout_seconds: int) -> OpenSSLDependency:
    """Use the canonical capability probe; discovery must not duplicate it."""
    # Local import breaks the capability -> resolver compatibility re-export cycle.
    from qureddy.scanners.tls.openssl_probe.capability import (  # noqa: PLC0415
        probe_capability,
        raise_if_unusable,
    )

    dependency = probe_capability(path, timeout_seconds=timeout_seconds)
    raise_if_unusable(dependency)
    return dependency


def resolve_openssl_with_capability(
    explicit: str | None, *, timeout_seconds: int = 30
) -> tuple[str, OpenSSLDependency]:
    """Resolve and return a path plus its single canonical capability result."""
    override = explicit if explicit is not None else os.environ.get(ENV_OVERRIDE)
    if override is not None:
        if not Path(override).is_file() or not os.access(override, os.X_OK):
            raise LocalOpenSSLMissing(
                f"openssl path is not an executable file: {override}. {_install_guidance()}",
                dependency=_missing_dependency(override),
            )
        try:
            return override, _validate_candidate(override, timeout_seconds)
        except (
            LocalOpenSSLBroken,
            LocalOpenSSLIsLibreSSL,
            LocalOpenSSLLacksGroup,
            LocalOpenSSLMissing,
            LocalOpenSSLTooOld,
            LocalOpenSSLVersionMismatch,
            LocalOpenSSLVersionUnreadable,
        ):
            raise
        except QureddyError as error:
            raise LocalOpenSSLMissing(
                f"{override}: {error}. {_install_guidance()}",
                dependency=_missing_dependency(override),
            ) from error
    for candidate in _candidate_paths():
        try:
            return candidate, _validate_candidate(candidate, timeout_seconds)
        except QureddyError:
            continue
    raise LocalOpenSSLMissing(
        f"no working OpenSSL {OPENSSL_LTS_LABEL} LTS (with {HYBRID_GROUP}) found. {_install_guidance()}",
        dependency=_missing_dependency(None),
    )


def resolve_openssl_path(explicit: str | None) -> str:
    """Resolve an explicit/env override or the first validated platform candidate."""
    path, _ = resolve_openssl_with_capability(explicit)
    return path


def resolve_legacy_openssl(
    explicit: str | None = None, *, timeout_seconds: int = 30
) -> tuple[str | None, OpenSSLDependency]:
    """Discover the optional legacy runtime for compatibility cipher probes."""
    override = explicit if explicit is not None else os.environ.get(LEGACY_ENV_OVERRIDE)
    candidates = [override] if override is not None else _legacy_candidate_paths()
    for candidate in candidates:
        version = _legacy_version(candidate, timeout_seconds)
        if version == "1.0.2u":
            return candidate, OpenSSLDependency(
                name="openssl-legacy", path=candidate, version=version
            )
        if explicit is not None and version is not None:
            raise LocalOpenSSLVersionMismatch(
                f"--legacy received OpenSSL {version}. OpenSSL 1.0.2u is required.",
                dependency=OpenSSLDependency(
                    name="openssl-legacy",
                    path=candidate,
                    version=version,
                    failure_category=FailureCategory.LOCAL_OPENSSL_VERSION_MISMATCH,
                ),
            )
    return None, OpenSSLDependency(
        name="openssl-legacy",
        path=override or None,
        failure_category=FailureCategory.LOCAL_OPENSSL_MISSING,
    )


def _legacy_version(candidate: str, timeout_seconds: int) -> str | None:
    """Read the letter-suffixed OpenSSL 1.x release from an absolute executable."""
    path = Path(candidate)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        return None
    try:
        banner = run_openssl([candidate, "version"], timeout_seconds=timeout_seconds)
    except QureddyError:
        return None
    match = re.match(r"OpenSSL\s+(\S+)", banner)
    return match.group(1) if match else None


def _legacy_candidate_paths() -> list[str]:
    """Return managed and platform-native paths for the 1.0.2u helper."""
    runtime_dir = os.environ.get("QUREDDY_RUNTIME_DIR")
    runtime_root = Path(runtime_dir) if runtime_dir else Path.home() / ".cache" / "qureddy"
    candidates = _packaged_legacy_candidates()
    candidates.extend(_managed_legacy_candidates(runtime_root))
    candidates.extend(_native_legacy_candidates())
    return [str(path) for path in candidates]


def _packaged_legacy_candidates() -> list[Path]:
    if sys.platform != "darwin":
        return []
    architecture = platform.machine()
    source = Path(__file__).resolve().parents[5] / "openssl-legacy" / "1.0.2u"
    package = Path(__file__).resolve().parents[3] / "_vendor" / "openssl-legacy" / "1.0.2u"
    return [package / architecture / "bin" / "openssl", source / architecture / "bin" / "openssl"]


def _managed_legacy_candidates(runtime_root: Path) -> list[Path]:
    return [
        runtime_root / "openssl-legacy" / "1.0.2u" / platform.machine() / "bin" / "openssl",
        runtime_root / "openssl-legacy" / "1.0.2u" / "bin" / "openssl",
        Path.home() / "claude" / "cache" / "qureddy-openssl-legacy-darwin" / "bin" / "openssl",
        Path.home() / "Library" / "Caches" / "qureddy-app" / "openssl-legacy" / "bin" / "openssl",
        Path.home()
        / "Library"
        / "Caches"
        / "qureddy-app"
        / "openssl-legacy-docker"
        / "bin"
        / "openssl",
    ]


def _native_legacy_candidates() -> list[Path]:
    candidates = [
        Path("/opt/homebrew/opt/openssl@1.0/bin/openssl"),
        Path("/opt/openssl-legacy/bin/openssl"),
        Path("/opt/openssl10/bin/openssl"),
        Path("/usr/local/openssl-legacy/bin/openssl"),
        Path("/usr/local/opt/openssl@1.0/bin/openssl"),
    ]
    candidates.extend(
        Path(path) for path in (shutil.which("openssl-legacy"), shutil.which("openssl10")) if path
    )
    if sys.platform == "win32":
        program_files = Path(os.environ.get("PROGRAMFILES", "C:/Program Files"))
        program_files_x86 = Path(os.environ.get("PROGRAMFILES(X86)", "C:/Program Files (x86)"))
        candidates.extend(
            [
                program_files / "OpenSSL-Win64" / "bin" / "openssl.exe",
                program_files / "OpenSSL-Win32" / "bin" / "openssl.exe",
                program_files_x86 / "OpenSSL-Win32" / "bin" / "openssl.exe",
                Path("C:/openssl-legacy/bin/openssl.exe"),
            ]
        )
    return candidates


def _missing_dependency(path: str | None) -> OpenSSLDependency:
    return OpenSSLDependency(path=path, failure_category=FailureCategory.LOCAL_OPENSSL_MISSING)


def _install_guidance() -> str:
    common = (
        f"pip installs QuReddy, not OpenSSL. Install a checksum-verified OpenSSL {OPENSSL_LTS_LABEL} LTS build with {HYBRID_GROUP} "
        f"(minimum: {PINNED_OPENSSL_VERSION}); set {ENV_OVERRIDE}=<path> or pass --openssl PATH. "
        f"The Homebrew {OPENSSL_LTS_FORMULA} formula is a moving channel; verify the reported version."
    )
    if sys.platform == "darwin":
        return f"{common} macOS: `brew install {OPENSSL_LTS_FORMULA}`. Linux: install from a trusted vendor. Windows: install a maintained build."
    if sys.platform.startswith("win"):
        return f"{common} Windows: install a maintained OpenSSL {OPENSSL_LTS_LABEL} LTS build or use Docker. macOS: `brew install {OPENSSL_LTS_FORMULA}` is a moving channel; verify the reported version. Linux: install from a trusted vendor."
    return f"{common} Linux: install OpenSSL {OPENSSL_LTS_LABEL} from your distribution or trusted vendor. macOS: `brew install {OPENSSL_LTS_FORMULA}` is a moving channel; verify the reported version. Windows: install a maintained build."


__all__ = ["resolve_openssl_path", "resolve_openssl_with_capability"]
