# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved TXT RRset -> SPF record selection -> published fallback.

RFC 7208 §§4.5-4.7 and 5.1. Static inspection cannot evaluate the sender,
expand macros, count dynamic lookups or establish a receiver's SPF result.
"""

from __future__ import annotations

import ipaddress
import re

from qureddy.core.dns_publication import SPF_CATCH_ALL_RULE
from qureddy.core.rules import rule_text

_MAX_V4 = 32
_MAX_V6 = 128


def _prefix(value: str | None, maximum: int) -> bool:
    """RFC 7208 §5.6 allows a single zero but no decimal leading zeros or netmasks."""
    if value is None:
        return True
    return bool(re.fullmatch("0|[1-9][0-9]{0,2}", value)) and int(value) <= maximum


def _ip(term: str) -> bool:
    literal, slash, prefix = term[4:].partition("/")
    if "%" in literal:
        return False
    try:
        address = ipaddress.ip_address(literal)
    except ValueError:
        return False
    return term[2] == str(address.version) and _prefix(
        prefix if slash else None, address.max_prefixlen
    )


def _mechanism(term: str) -> bool:
    """Check mechanism form and IP literals without attempting macro expansion."""
    if term.startswith(("ip4:", "ip6:")):
        return _ip(term)
    if re.fullmatch(r"all|(?:include|exists):.+|ptr(?::.+)?", term):
        return True
    dual = re.fullmatch(r"(?:a|mx)(?::[^/]+)?(?:/([0-9]+))?(?://([0-9]+))?", term)
    return dual is not None and _prefix(dual[1], _MAX_V4) and _prefix(dual[2], _MAX_V6)


def _modifier(term: str, seen: set[str]) -> None:
    name, _, value = term.partition("=")
    if name in {"redirect", "exp"} and (not value or name in seen):
        raise ValueError("SPF has a duplicate or empty redirect or exp modifier.")
    seen.add(name)


def _directive(term: str) -> tuple[str, str]:
    qualifier = term[0] if term[0] in "+-~?" else ""
    mechanism = term[len(qualifier) :]
    if not _mechanism(mechanism):
        raise ValueError("SPF has an invalid mechanism. Review the published record.")
    return qualifier or "+", mechanism


def _terms(terms: list[str]) -> tuple[str, bool, bool]:
    """Track literal catch-alls per address family while validating every term."""
    modifiers: set[str] = set()
    fallback = ""
    remaining = {"ip4", "ip6"}
    broad_pass = False
    for term in terms:
        if re.match(r"^[a-z][a-z0-9_.-]*=", term):
            _modifier(term, modifiers)
            continue
        qualifier, mechanism = _directive(term)
        if fallback:
            continue
        if mechanism == "all":
            fallback = qualifier + "all"
            broad_pass |= qualifier == "+" and bool(remaining)
        elif (family := mechanism.partition(":")[0]) in remaining and mechanism.endswith("/0"):
            # A /0 consumes that family before any later fallback (RFC 7208 §5.6).
            remaining.remove(family)
            broad_pass |= qualifier == "+"
    return fallback, "redirect" in modifiers, broad_pass


def _all_result(fallback: str) -> tuple[str, str]:
    """Describe an explicit all mechanism independently of redirect."""
    meaning = {"-": "fail", "+": "pass", "~": "softfail", "?": "neutral"}[fallback[0]]
    status = "observed" if fallback == "-all" else "review"
    return (
        status,
        f"Published SPF fallback {fallback} ({meaning}). Sender evaluation unavailable.",
    )


def _fallback(policy: str) -> tuple[str, str]:
    if not policy.isascii() or not policy.isprintable():
        return "invalid", "SPF requires printable US-ASCII."
    fallback, redirect, broad_pass = _terms(policy.lower().split()[1:])
    if broad_pass:
        return "broad_pass", rule_text(SPF_CATCH_ALL_RULE, "description")
    if fallback:
        return _all_result(fallback)
    if redirect:
        # RFC 7208 §6.1 requires the target policy to resolve this fallback.
        return (
            "delegated",
            "SPF delegates fallback by redirect. The target policy was not evaluated.",
        )
    return "review", "No SPF all mechanism or redirect. Unmatched senders default to neutral."


def assess_spf(values: tuple[str, ...] | None) -> tuple[str, str]:
    """Classify one SPFv1 record by its literal catch-alls and fallback."""
    if values is None:
        return "unassessed", "No usable TXT response for SPF."
    records = [v for v in values if v.partition(" ")[0].lower() == "v=spf1"]
    if not records:
        return "missing", "No SPF version 1 record in the TXT response."
    if len(records) != 1:
        return "invalid", "Multiple SPF version 1 records cause a permanent SPF error."
    try:
        return _fallback(records[0])
    except ValueError as exc:
        return "invalid", str(exc)
