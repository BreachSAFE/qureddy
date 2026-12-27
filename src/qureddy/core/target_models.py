# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Validated endpoint, domain, certificate and saved-message targets for QuReddy reports."""

from __future__ import annotations

import ipaddress
import re
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from qureddy.core.errors import TargetParseError
from qureddy.core.vocabulary import StartTLSMode

FROZEN = ConfigDict(frozen=True, extra="forbid")

WEB_ORIGINS = ("http://", "https://")
MIN_PORT = 1
MAX_PORT = 65535

# The target parsers and both models share this grammar via core.models (#315).
# Callers use `.fullmatch` (not `.match`): the trailing `$` also matches just
# before a final "\n", so `.match` would accept "example.com\n" and let a
# control char / newline reach OpenSSL argv; `.fullmatch` rejects it (#369).
HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$",
)

# Constrain schemes so deserialized input cannot reach downstream tooling (#369).
# "btc" and "eth" name a wallet scan: the endpoint contacted is a chain indexer or
# RPC node, and the account under examination travels in ScanTarget.subject.
SUPPORTED_SCHEMES = frozenset({"tls", "ssh", "ike", "btc", "eth", "ltc", "email"})

# Schemes whose subject is an account identifier rather than the endpoint itself.
SUBJECT_SCHEMES = frozenset({"btc", "eth", "ltc"})


def is_fqdn(host: str) -> bool:
    """Require a DNS hostname with a nonnumeric final label."""
    return (
        "." in host
        and not host.rsplit(".", 1)[1].isdigit()
        and HOSTNAME_PATTERN.fullmatch(host) is not None
    )


def domain_from_origin(value: str) -> str | None:
    """Recognize only a web scheme and a complete domain, with one optional root slash.

    Validate the entire authority before normalizing it. Credentials, ports, paths,
    queries and fragments cannot disappear silently or enter a diagnostic.
    """
    if not value.lower().startswith(WEB_ORIGINS):
        return None
    authority = value.partition("://")[2].removesuffix("/")
    host = authority.removesuffix(".")
    if not value.isascii() or not is_fqdn(host):
        raise TargetParseError("expected a domain or an HTTP(S) URL containing only a domain")
    return host.lower()


def is_ip_literal(value: str) -> bool:
    """Recognize IPv4 and IPv6 without DNS. Each target decides whether an IP is valid."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _endpoint_locator(scheme: str, host: str, port: int) -> str:
    """Bracket IPv6 so the last address segment cannot be mistaken for a port (#236)."""
    rendered_host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{rendered_host}:{port}"


class ScanTarget(BaseModel):
    """A normalized scan target.

    Issue #236: enforces its own invariants at the construction boundary
    so a caller building this model directly (or deserializing external
    JSON via `model_validate`) cannot supply a `locator` that names a
    different endpoint than `host`/`port`/`sni` — the scanner would
    connect to the latter but attribute evidence to the former.
    """

    model_config = FROZEN

    original_input: str
    host: str
    port: int = Field(ge=MIN_PORT, le=MAX_PORT)
    sni: str | None
    scheme: str = "tls"
    starttls_mode: StartTLSMode | None = Field(default=None, exclude_if=lambda value: value is None)
    # A wallet scan asks an indexer about an account, so the endpoint in
    # host/port/locator and the thing examined are different identifiers. subject
    # carries the account; locator keeps naming the endpoint actually contacted,
    # which is what every existing consumer of locator already assumes.
    subject: str | None = Field(default=None, exclude_if=lambda value: value is None)
    locator: str

    def transport_fields(self) -> dict[str, str]:
        """Project TLS transport from the measured target, independently of port."""
        if self.scheme not in {"tls", "email"}:
            return {}
        if self.starttls_mode is None:
            return {"transport_mode": "direct"}
        return {
            "transport_mode": self.starttls_mode.value,
            "starttls_mode": self.starttls_mode.value,
        }

    @field_validator("host")
    @classmethod
    def _host_must_be_valid(cls, value: str) -> str:
        if not value or not value.strip():
            msg = "host cannot be empty"
            raise ValueError(msg)
        if "[" in value or "]" in value:
            # scanners/tls/_net.py::build_connect_target brackets IPv6
            # hosts itself and assumes `host` is stored unbracketed
            # (confirmed live: a pre-bracketed host produces a
            # double-bracketed, malformed `-connect` argv). Reject at
            # the source instead of letting that corruption happen
            # downstream in a different module.
            msg = f"host must not contain brackets, store IPv6 unbracketed: {value!r}"
            raise ValueError(msg)
        if not is_ip_literal(value) and not HOSTNAME_PATTERN.fullmatch(value):
            msg = f"host is not a valid hostname or IP: {value!r}"
            raise ValueError(msg)
        return value

    @field_validator("sni")
    @classmethod
    def _sni_must_be_valid(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.strip():
            msg = "sni cannot be empty or whitespace-only"
            raise ValueError(msg)
        if not HOSTNAME_PATTERN.fullmatch(value):
            # SNI is passed verbatim as OpenSSL's `-servername`; a leading dash,
            # newline, control char, ANSI escape, or space is argv injection or
            # a non-hostname that has no business on the wire (RFC 6066, #369/#145).
            msg = f"sni is not a valid hostname: {value!r}"
            raise ValueError(msg)
        return value

    @field_validator("scheme")
    @classmethod
    def _scheme_must_be_supported(cls, value: str) -> str:
        if value not in SUPPORTED_SCHEMES:
            msg = f"scheme must be one of {sorted(SUPPORTED_SCHEMES)}: {value!r}"
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _locator_matches_endpoint(self) -> ScanTarget:
        scheme = self.scheme
        if scheme == "email":
            if self.starttls_mode not in {None, StartTLSMode.SMTP}:
                raise ValueError("email endpoint requires SMTP or implicit TLS")
            expected_sni = None if is_ip_literal(self.host) else self.host
            if self.sni != expected_sni:
                raise ValueError("SMTP certificate identity must match the requested host")
            scheme = "smtp" if self.starttls_mode else "smtps"
        expected = _endpoint_locator(scheme, self.host, self.port)
        if self.locator != expected:
            msg = f"locator {self.locator!r} does not match host/port/scheme {expected!r}"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _subject_belongs_to_a_subject_scheme(self) -> ScanTarget:
        # A subject on a tls/ssh/ike target would be silently ignored by every
        # renderer, so reject it at construction instead of carrying dead data.
        if self.subject is not None and self.scheme not in SUBJECT_SCHEMES:
            msg = f"subject is only valid for {sorted(SUBJECT_SCHEMES)}: scheme is {self.scheme!r}"
            raise ValueError(msg)
        if self.subject is not None and not self.subject.strip():
            msg = "subject cannot be empty or whitespace-only"
            raise ValueError(msg)
        return self


def build_scan_target(
    *,
    original_input: str,
    host: str,
    port: int,
    sni: str | None = None,
    scheme: str = "tls",
) -> ScanTarget:
    """Build a parsed TLS, SSH or IKE target and preserve the parser's error contract.

    Inputs that pass string-level checks can still fail a model validator. Surface
    those failures as ``TargetParseError`` so the CLI reports invalid input.
    """
    try:
        return ScanTarget(
            original_input=original_input,
            host=host,
            port=port,
            sni=sni,
            scheme=scheme,
            locator=_endpoint_locator(scheme, host, port),
        )
    except ValidationError as exc:
        errors = exc.errors()
        detail = errors[0].get("msg", "invalid target") if errors else "invalid target"
        raise TargetParseError(f"invalid target: {detail}") from exc


class _PortlessTarget[Scheme: str](BaseModel):
    """A report subject has no connection fields. Concrete schemes own locator semantics."""

    model_config = FROZEN

    host: str
    original_input: str
    locator: str
    scheme: Scheme
    port: None = None
    sni: None = None
    subject: None = None
    starttls_mode: None = None

    @model_validator(mode="after")
    def _validate_certificate_source(self) -> Self:
        """Bind a file or directory to its exact source path without a network endpoint."""
        if self.scheme == "cert" and (
            not self.original_input
            or self.host != self.original_input
            or self.locator != f"cert://{self.original_input}"
        ):
            raise ValueError("invalid certificate source or locator")
        return self

    def _matches_domain(self) -> bool:
        return (
            bool(HOSTNAME_PATTERN.fullmatch(self.host))
            and not is_ip_literal(self.host)
            and self.host == self.original_input.lower().removesuffix(".")
        )

    def transport_fields(self) -> dict[str, str]:
        """Any observed transport belongs to a separate connection."""
        return {}


class DNSDomainTarget(_PortlessTarget[Literal["dns"]]):
    """A DNS report can describe several record sets under a single domain.

    RFC 4501 §3 assigns the authority of a dns: URI to a resolver. Use a
    QuReddy report identifier so this domain can never name that resolver.
    """

    scheme: Literal["dns"] = "dns"

    @classmethod
    def for_domain(cls, domain: str) -> DNSDomainTarget:
        """Keep the supplied spelling while giving the report a stable subject."""
        host = domain.lower().removesuffix(".")
        return cls(host=host, original_input=domain, locator=f"qureddy:dns:{host}")

    @model_validator(mode="after")
    def _validate_domain(self) -> DNSDomainTarget:
        if not self._matches_domain() or self.locator != f"qureddy:dns:{self.host}":
            raise ValueError("invalid DNS report domain or locator")
        return self


class EmailDomainTarget(_PortlessTarget[Literal["email"]]):
    """Portless email inventory subject. An unbound file is identified by its digest."""

    scheme: Literal["email"] = "email"

    @classmethod
    def for_message(cls, run_id: str) -> EmailDomainTarget:
        """Keep the actual file path and any untrusted author out of the target."""
        identity = f"message:{run_id}"
        return cls(host=identity, original_input=identity, locator=f"email:{identity}")

    @property
    def is_message(self) -> bool:
        """A digest-scoped message has no domain to query or grade."""
        return self.locator.startswith("email:message:")

    @model_validator(mode="after")
    def _validate_domain(self) -> EmailDomainTarget:
        if self.is_message:
            if not re.fullmatch(r"message:[a-f0-9]{32}", self.host):
                raise ValueError("invalid message run ID")
            if self.original_input != self.host or self.locator != f"email:{self.host}":
                raise ValueError("inconsistent message identity")
            return self
        if not self._matches_domain() or self.locator != f"email://{self.host}":
            raise ValueError("invalid mail domain or locator")
        return self


CertificateTarget = _PortlessTarget[Literal["cert"]]
ReportTarget = ScanTarget | EmailDomainTarget | DNSDomainTarget | CertificateTarget


def is_file_target(target: ReportTarget) -> bool:
    """Local files have resource identities but no hostname or port observations."""
    return target.scheme == "cert" or (isinstance(target, EmailDomainTarget) and target.is_message)
