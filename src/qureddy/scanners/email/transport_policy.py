# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved transport policy inputs -> publication and applicability summaries.

TLS-RPT TXT -> shared URI validation -> counts without private addresses
MTA-STS TXT + policy text + MX names -> syntax and name coverage only
"""

from __future__ import annotations

import re
from collections import Counter
from typing import TYPE_CHECKING

from pydantic import ValidationError

from qureddy.core.email_policy import ReportDestinations
from qureddy.core.target_models import HOSTNAME_PATTERN

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord

_MX_FIELDS = 2
_MAX_PREFERENCE = 65535
_OCTET_MAX = 255
_TLSA_FIELDS = 4
_EXTENSION_NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}"
_EXTENSION = re.compile(_EXTENSION_NAME + r"=[\x21-\x3a\x3c\x3e-\x7e]+")
_MAX_AGE = 31_557_600


def _fields(values: tuple[str, ...], version: str) -> tuple[str, ...]:
    """RFC 8460 §3 and RFC 8461 §3.1 both require a single matching RR."""
    records = [v for v in values if v.partition(";")[0].rstrip(" \t") == version]
    if not records:
        return ()
    if len(records) != 1:
        raise ValueError("Multiple matching transport policy TXT records.")
    fields = records[0].rstrip(" \t").removesuffix(";").split(";")[1:]
    if not fields:
        raise ValueError("Missing required fields in the transport policy TXT record.")
    return tuple(field.strip(" \t") for field in fields)


def _report_counts(fields: tuple[str, ...]) -> tuple[int, int]:
    uris: list[str] = []
    for field in fields:
        if field.startswith("rua="):
            uris.extend(field[4:].split(","))
        elif not _EXTENSION.fullmatch(field):
            raise ValueError("Invalid TLS-RPT extension.")
    if not uris:
        raise ValueError("Missing TLS-RPT rua destination.")
    try:
        destinations = ReportDestinations(
            administrator=None, dmarc_reports=(), tls_reports=tuple(uris)
        )
    except ValidationError as exc:
        raise ValueError("Invalid or unsupported TLS-RPT reporting URI.") from exc
    addresses = sum(uri.startswith("mailto:") for uri in destinations.tls_reports)
    return addresses, len(destinations.tls_reports) - addresses


def assess_tls_rpt(values: tuple[str, ...] | None) -> tuple[str, str]:
    """Interpret supported reporting destinations without implying successful delivery."""
    if values is None:
        return "unassessed", "No usable saved TXT response for TLS-RPT."
    try:
        fields = _fields(values, "v=TLSRPTv1")
        if not fields:
            return "missing", "No TLS-RPT record in the saved TXT response."
        mail, https = _report_counts(fields)
    except ValueError as exc:
        return "invalid", str(exc)
    return (
        "observed",
        f"TLS-RPT lists {mail} mailboxes and {https} HTTPS origins. Delivery unverified.",
    )


def _indicator(values: tuple[str, ...]) -> bool:
    fields = _fields(values, "v=STSv1")
    if not fields:
        return False
    if any(not _EXTENSION.fullmatch(field) for field in fields):
        raise ValueError("Invalid MTA-STS TXT field.")
    first_id = next((field for field in fields if field.startswith("id=")), "")
    if not re.fullmatch(r"id=[a-zA-Z0-9]{1,32}", first_id):
        raise ValueError("Missing or invalid MTA-STS policy identifier.")
    return True


def _policy_fields(text: str) -> tuple[dict[str, str], set[str]]:
    fields: dict[str, str] = {}
    patterns: set[str] = set()
    for line in text.replace("\r\n", "\n").removesuffix("\n").split("\n"):
        key, _, value = line.partition(":")
        value = value.strip(" \t")
        if not re.fullmatch(_EXTENSION_NAME, key) or not value or not value.isprintable():
            raise ValueError("Malformed MTA-STS policy field.")
        if key == "mx":
            if not HOSTNAME_PATTERN.fullmatch(value.removeprefix("*.")):
                raise ValueError("Invalid MTA-STS MX pattern.")
            patterns.add(value.lower())
        else:
            # RFC 8461 §3.2. Only mx is repeatable. The first other field wins.
            fields.setdefault(key, value)
    return fields, patterns


def _policy(text: str) -> tuple[str, int, set[str]]:
    fields, patterns = _policy_fields(text)
    if fields.get("version") != "STSv1":
        raise ValueError("Missing or invalid MTA-STS policy version.")
    mode = fields.get("mode", "")
    if mode not in {"enforce", "testing", "none"}:
        raise ValueError("Missing or invalid MTA-STS policy mode.")
    lifetime = fields.get("max_age", "")
    if not re.fullmatch(r"[0-9]{1,10}", lifetime) or int(lifetime) > _MAX_AGE:
        raise ValueError("Missing or invalid MTA-STS max_age.")
    if not patterns and mode != "none":
        raise ValueError("MTA-STS policy requires at least one MX pattern.")
    return mode, int(lifetime), patterns


def _mx_hosts(values: tuple[str, ...]) -> set[str]:
    hosts: set[str] = set()
    for value in values:
        fields = value.split()
        if fields == ["0", "."]:
            if len(values) != 1:
                raise ValueError(
                    "RFC 7505 prohibits combining a null MX with other mail exchangers."
                )
            continue
        if (
            len(fields) != _MX_FIELDS
            or not re.fullmatch(r"[0-9]{1,5}", fields[0])
            or int(fields[0]) > _MAX_PREFERENCE
        ):
            raise ValueError("Malformed saved MX record.")
        host = fields[1].lower().removesuffix(".")
        if not HOSTNAME_PATTERN.fullmatch(host):
            raise ValueError("Malformed saved MX host.")
        hosts.add(host)
    return hosts


def _applicability(text: str, hosts: set[str]) -> tuple[str, str]:
    mode, lifetime, patterns = _policy(text)
    summary = f"Saved mode={mode}, max_age={lifetime}s. HTTPS provenance and freshness unverified."
    if mode == "none" or not hosts:
        return "review", f"{summary} MX applicability unassessed."
    # RFC 8461 §4.1. A wildcard replaces exactly one complete leftmost label.
    matches = sum(host in patterns or f"*.{host.partition('.')[2]}" in patterns for host in hosts)
    status = "observed" if mode == "enforce" and lifetime else "review"
    if matches != len(hosts):
        status = "mismatch"
    return status, f"{summary} {matches}/{len(hosts)} saved MX names match."


def assess_mta_sts(
    values: tuple[str, ...] | None, policy: str | None, mx: DNSRecord | None
) -> tuple[str, str]:
    """Separate the DNS indicator from saved policy content and SMTP enforcement."""
    if values is None:
        return "unassessed", "No usable saved TXT response for MTA-STS."
    try:
        if not _indicator(values):
            return "missing", "No MTA-STS indicator in the saved TXT response."
        if policy is None:
            return "unassessed", "MTA-STS indicator present. No saved policy content."
        return _applicability(policy, _routes(mx))
    except ValueError as exc:
        return "invalid", str(exc)


def _routes(mx: DNSRecord | None) -> set[str]:
    """RFC 7672 §2.2.3. Implicit MX requires a positive observation of no MX data."""
    if mx is None or mx.dnssec == "bogus" or mx.status in {"error", "nxdomain"}:
        return set()
    return {mx.name} if mx.status == "nodata" else _mx_hosts(mx.values)


def _association(value: str) -> str:
    """RFC 6698 §2.2. Inspect TLSA field shape, leaving certificate validation separate."""
    fields = value.split()
    if len(fields) < _TLSA_FIELDS or any(
        not re.fullmatch("[0-9]{1,3}", f) or int(f) > _OCTET_MAX for f in fields[:3]
    ):
        return "malformed"
    usage, selector, matching = map(int, fields[:3])
    data = "".join(fields[3:])
    length = {1: 64, 2: 128}.get(matching)
    if not re.fullmatch("[a-fA-F0-9]+", data) or len(data) % 2 or (length and len(data) != length):
        return "malformed"
    # RFC 7672 §3.1.3. This profile only summarizes DANE-TA/EE digest associations.
    if usage not in {2, 3} or selector not in {0, 1} or not length:
        return "unsupported"
    return "published"


def _tlsa_state(record: DNSRecord | None) -> str:
    if not record or record.status == "error":
        return "unavailable"
    if record.dnssec != "secure":
        return record.dnssec
    if not record.values:
        return "missing"
    states = {_association(value) for value in record.values}
    if "published" in states:
        return "published"
    return "malformed" if "malformed" in states else "unsupported"


def _summary(counts: Counter[str]) -> str:
    if counts["bogus"] or counts["malformed"]:
        return "invalid"
    if counts["insecure"] or counts["unsupported"]:
        return "review"
    if counts["missing"]:
        return "missing"
    if counts["indeterminate"] or counts["unavailable"]:
        return "unassessed"
    return "observed"


def assess_dane(mx: DNSRecord | None, records: tuple[DNSRecord, ...]) -> tuple[str, str]:
    """RFC 7672 §2.2. Count saved publication states for the supplied mail routes only."""
    if mx is not None and mx.dnssec == "bogus":
        return "invalid", "MX DNSSEC reported bogus. DANE applicability unknown."
    try:
        hosts = _routes(mx)
    except ValueError as exc:
        return "invalid", str(exc)
    if not hosts:
        return "unassessed", "No applicable saved SMTP route for DANE."
    tlsa = {row.name: row for row in records if row.rrtype == "TLSA"}
    counts = Counter(_tlsa_state(tlsa.get(f"_25._tcp.{host}")) for host in hosts)
    observed = counts["published"]
    if mx is not None and mx.dnssec != "secure":
        counts[mx.dnssec] += 1
    states = ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
    return (
        _summary(counts),
        f"{observed}/{len(hosts)} routes with reported secure SMTP TLSA digests. "
        f"DNS observations include {states}. Peer certificate match unverified.",
    )
