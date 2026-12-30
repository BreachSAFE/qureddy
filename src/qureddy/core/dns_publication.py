# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Public decisions from private TXT and MX records, retained across report formats."""

from __future__ import annotations

import hashlib
import operator
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

type Control = Literal["spf", "dmarc", "mta_sts", "tls_rpt", "mx"]
type _Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]

SMTP_PREFIX = "_25._tcp."
SPF_CATCH_ALL_RULE = "dns.spf.broad_pass"

_STATES = {
    "spf": {"observed", "review", "broad_pass", "invalid", "missing", "delegated"},
    "dmarc": {"reject", "quarantine", "none", "invalid", "missing"},
    "mta_sts": {"indicator", "invalid", "missing"},
    "tls_rpt": {"observed", "invalid", "missing"},
    "mx": {"routes", "null_mx", "invalid"},
}


def route_digest(owner: str) -> str:
    """Bind each expected TLSA owner without disclosing unqueried MX names."""
    return hashlib.sha256(owner.encode("ascii")).hexdigest()


class DNSPublication(BaseModel):
    """One direct publication. No addresses, transport policy text or report URIs."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    control: Control
    state: str
    route_digests: tuple[_Digest, ...] = Field(default=(), max_length=256, exclude_if=operator.not_)

    @model_validator(mode="after")
    def _valid_decision(self) -> DNSPublication:
        if self.state not in _STATES[self.control]:
            raise ValueError("invalid DNS publication decision")
        if bool(self.route_digests) != (self.state == "routes"):
            raise ValueError("only selected MX routes require TLSA owner digests")
        if self.route_digests != tuple(sorted(set(self.route_digests))):
            raise ValueError("expected unique, ordered TLSA owner digests")
        return self

    def check_response(self, name: str, rrtype: str, status: str) -> None:
        """Only a confirmed empty MX response selects the implicit route (RFC 7672 §2.2.2)."""
        expected = "MX" if self.control == "mx" else "TXT"
        if rrtype != expected:
            raise ValueError("publication requires a response of the matching type")
        if status == "answer":
            return
        if rrtype == "TXT":
            if self.state != "missing":
                raise ValueError("negative TXT cannot contain a policy")
            return
        implicit = route_digest(f"{SMTP_PREFIX}{name}")
        if status != "nodata" or self.route_digests != (implicit,):
            raise ValueError("only MX NODATA can establish the implicit route")
