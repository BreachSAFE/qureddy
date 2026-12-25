# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved TXT RRset -> SPF record selection -> published fallback.

RFC 7208 §§4.5-4.7 and 5.1. Static inspection cannot evaluate the sender,
expand macros, count dynamic lookups or establish a receiver's SPF result.
"""

from __future__ import annotations

import ipaddress
import re

# RFC 7208 §5.3. The /v4 and //v6 prefixes constrain different address families.
_MAX_V4 = 32
_MAX_V6 = 128


def _mechanism(term: str) -> bool:
    """Check mechanism form and IP literals without attempting macro expansion."""
    if term.startswith(("ip4:", "ip6:")):
        if "%" in term:
            return False
        try:
            network = ipaddress.ip_network(term[4:], strict=False)
        except ValueError:
            return False
        _, slash, prefix = term.partition("/")
        return term[2] == str(network.version) and (not slash or prefix.isdigit())
    if re.fullmatch(r"all|(?:include|exists):.+|ptr(?::.+)?", term):
        return True
    dual = re.fullmatch(r"(?:a|mx)(?::[^/]+)?(?:/([0-9]{1,2}))?(?://([0-9]{1,3}))?", term)
    if dual is None:
        return False
    return int(dual[1] or 0) <= _MAX_V4 and int(dual[2] or 0) <= _MAX_V6


def _fallback(terms: list[str]) -> tuple[str, str]:
    modifiers: set[str] = set()
    fallback = ""
    for term in terms:
        if re.match(r"^[a-z][a-z0-9_.-]*=", term):
            modifier, _, value = term.partition("=")
            if modifier in {"redirect", "exp"} and (not value or modifier in modifiers):
                return "invalid", "SPF has a duplicate or empty redirect or exp modifier."
            modifiers.add(modifier)
            continue
        qualifier = term[0] if term[0] in "+-~?" else ""
        mechanism = term[len(qualifier) :]
        if not _mechanism(mechanism):
            return "invalid", "SPF has an invalid mechanism. Review the published record."
        # RFC 7208 §5.1. The first all ends evaluation. Check syntax even after it.
        if mechanism == "all" and not fallback:
            fallback = (qualifier or "+") + "all"
    if fallback:
        meaning = {"-": "fail", "+": "pass", "~": "softfail", "?": "neutral"}[fallback[0]]
        status = "observed" if fallback == "-all" else "review"
        return (
            status,
            f"Published SPF fallback {fallback} ({meaning}). Sender evaluation unavailable.",
        )
    if "redirect" in modifiers:
        return "review", "SPF delegates fallback by redirect. The target policy was not evaluated."
    return "review", "No SPF all mechanism or redirect. Unmatched senders default to neutral."


def assess_spf(values: tuple[str, ...] | None) -> tuple[str, str]:
    """Identify an unambiguous SPFv1 policy and summarize the first all mechanism."""
    if values is None:
        return "unassessed", "No usable saved TXT response for SPF."
    records = [v for v in values if v.partition(" ")[0].lower() == "v=spf1"]
    if not records:
        return "missing", "No SPF version 1 record in the saved TXT response."
    if len(records) != 1:
        return "invalid", "Multiple SPF version 1 records cause a permanent SPF error."
    if not records[0].isascii() or not records[0].isprintable():
        return "invalid", "SPF requires printable US-ASCII."
    return _fallback(records[0].lower().split()[1:])
