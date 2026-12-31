# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One absolute DNS question → typed response, including negative and failed answers."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Literal

import dns.exception
import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver
from dns.rdtypes.ANY.TXT import TXT

from qureddy.core.dns import (
    MAX_EDE_CODES,
    PINNED_SOURCE,
    VALIDATOR_SOURCE,
    DNSRecord,
    ValidatorRecord,
)
from qureddy.core.dns_inventory import INVENTORY_QUESTIONS, InventoryQuestion
from qureddy.scanners.common.dns_delegation import delegation_proof, saved_parent_ds_proof
from qureddy.scanners.common.dns_inventory import answer_inventory
from qureddy.scanners.common.dns_validator import validator_answer, validator_reply

if TYPE_CHECKING:
    from dns.message import QueryMessage
    from dns.rrset import RRset

    from qureddy.scanners.common.dns_resolver import LoopbackResolver

type Question = Literal["TXT", "MX", "TLSA", "CAA"] | InventoryQuestion


def _values(rrset: RRset, kind: Question) -> tuple[str, ...]:
    """Join segments of a single TXT record only (RFC 7208 §3.3)."""
    if rrset.rdtype != dns.rdatatype.from_text(kind):
        raise ValueError("unexpected record type")
    return tuple(
        b"".join(row.strings).decode("utf-8") if isinstance(row, TXT) else row.to_text()
        for row in rrset
    )


def _positive(
    name: str,
    kind: Question,
    answer: dns.resolver.Answer,
    local: LoopbackResolver | None,
    source: str,
) -> DNSRecord:
    """Retain the original question and verify positive answers before using their values."""
    if not answer.rrset:
        raise dns.resolver.NoAnswer
    observed_at = datetime.now(UTC)
    verdict: Literal["secure", "bogus", "indeterminate"] = "indeterminate"
    if local and local.zone and local.dnskey:
        from qureddy.scanners.common.dns_verify import verify_local_answer  # noqa: PLC0415

        expected = dns.name.from_text(name), dns.rdatatype.from_text(kind)
        if (answer.qname, answer.rdtype) != expected:
            raise ValueError("DNS answer does not match the requested question")
        verdict = verify_local_answer(
            answer, zone=local.zone, dnskey=local.dnskey, observed_at=observed_at
        )
    return DNSRecord(
        name=name,
        rrtype=kind,
        source=source,
        observed_at=observed_at,
        ttl=answer.rrset.ttl,
        dnssec=verdict,
        values=_values(answer.rrset, kind),
    )


def _source(name: str, kind: Question, local: LoopbackResolver | None) -> str:
    """Select provenance at the same boundary that enforces the resolver scope."""
    if kind in INVENTORY_QUESTIONS and (local is None or not local.allows_inventory(name)):
        raise ValueError("question outside the DNSSEC inventory scope")
    if local is None:
        return "system-resolver"
    if not local.contains(name):
        raise ValueError("question outside the configured resolver scope")
    if local.validator_name:
        return VALIDATOR_SOURCE
    return PINNED_SOURCE if local.dnskey else "loopback-resolver"


def _diagnostics(response: QueryMessage) -> tuple[int, ...]:
    """RFC 8914 §6. Retain numeric diagnostics only. EDE cannot change the RCODE."""
    if response.rcode() != dns.rcode.SERVFAIL:
        return ()
    codes = {int(error.code) for error in response.extended_errors()}
    return tuple(sorted(codes))[:MAX_EDE_CODES]


def _empty_record(
    name: str,
    kind: Question,
    source: str,
    observed: datetime,
    *,
    status: Literal["nxdomain", "nodata", "error"] = "error",
    alias_target_missing: bool = False,
    ede_codes: tuple[int, ...] = (),
) -> DNSRecord:
    """Retain the question and diagnostic context even if no RRset was returned."""
    record_type = ValidatorRecord if kind in INVENTORY_QUESTIONS else DNSRecord
    return record_type(
        name=name,
        rrtype=kind,
        source=source,
        observed_at=observed,
        status=status,
        alias_target_missing=alias_target_missing,
        ede_codes=ede_codes,
    )


def _answer_status(
    response: QueryMessage, rows: RRset | None
) -> Literal["answer", "nodata", "nxdomain"]:
    """Only classify replies after validating the owner or negative authority."""
    if rows is not None:
        return "answer"
    return "nxdomain" if response.rcode() == dns.rcode.NXDOMAIN else "nodata"


def _trust(
    response: QueryMessage, local: LoopbackResolver
) -> tuple[Literal["secure", "insecure", "indeterminate"], str | None, str | None]:
    """Distinguish a verified answer from a verified break in the signing chain."""
    if response.flags & dns.flags.AD:
        return "secure", None, None
    owner = response.question[0].name.to_text(omit_final_dot=True).lower()
    exact, span = delegation_proof(owner, local)
    if exact or span:
        return "insecure", exact, span
    return "indeterminate", None, None


def _validator_record(name: str, kind: Question, local: LoopbackResolver) -> DNSRecord:
    """Use the validator's AD decision only on a complete authenticated response."""
    collect = local.inventory_owner is not None
    record_type = ValidatorRecord if collect else DNSRecord
    response = validator_reply(name, kind, local, signatures=collect)
    observed = datetime.now(UTC)
    chain = validator_answer(response, local)
    if chain is None:
        return _empty_record(
            name, kind, VALIDATOR_SOURCE, observed, ede_codes=_diagnostics(response)
        )
    rows = chain.answer
    inventory = (
        answer_inventory(response, rows, observed).model_dump()
        if rows is not None and collect
        else {}
    )
    values = _values(rows, kind) if rows else ()
    previous = len(local.delegation_expiry)
    prior_keys = len(local.dnskey_queries)
    verdict, delegation, span = _trust(response, local)
    status = _answer_status(response, rows)
    if (
        kind == "DS"
        and status == "nodata"
        and name == local.inventory_owner
        and (proof := saved_parent_ds_proof(name, local)) is not None
    ):
        inventory["parent_ds_proof"] = proof
    return record_type(
        name=name,
        rrtype=kind,
        source=VALIDATOR_SOURCE,
        observed_at=observed,
        status=status,
        alias_target_missing=status == "nxdomain" and bool(chain.cnames),
        dnssec=verdict,
        unsigned_delegation=delegation,
        optout_span=span,
        dnskey_queries=tuple(local.dnskey_queries[prior_keys:]),
        ttl=chain.minimum_ttl if rows else None,
        values=values,
        ds_queries=tuple(local.delegation_expiry)[previous:],
        **inventory,
    )


def _missing_alias(name: str, failure: dns.resolver.NXDOMAIN) -> bool:
    """A single absolute question can end at another name after alias expansion."""
    owner = dns.name.from_text(name)
    return owner in failure.kwargs.get("responses", {}) and failure.canonical_name != owner


def resolve_record(name: str, kind: Question, local: LoopbackResolver | None) -> DNSRecord:
    """Keep inventory at the requested owner and on the same authenticated transport."""
    source = _source(name, kind, local)
    status: Literal["nxdomain", "nodata", "error"]
    alias_target_missing = False
    try:
        if local and local.validator_name:
            return _validator_record(name, kind, local)
        query = local.resolve if local else dns.resolver.resolve
        result = query(f"{name}.", kind, search=False, lifetime=1.5)
        return _positive(name, kind, result, local, source)
    except dns.resolver.NXDOMAIN as exc:
        status = "nxdomain"
        alias_target_missing = _missing_alias(name, exc)
    except dns.resolver.NoAnswer:
        status = "nodata"
    except dns.exception.DNSException, EOFError, OSError, ValueError:
        # dnspython raises EOFError if the stream ends within a DNS frame.
        status = "error"
    return _empty_record(
        name,
        kind,
        source,
        datetime.now(UTC),
        status=status,
        alias_target_missing=alias_target_missing,
    )
