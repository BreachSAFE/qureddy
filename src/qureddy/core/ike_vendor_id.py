# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Bounds on the IKE Vendor ID payloads one reply may add to a result.

RFC 7296 section 3.12 sets no limit and the peer chooses both the count and the
length, so the result model sets them. The longest pattern in the pinned
ike-scan 1.9.5 list is 44 octets.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

MAX_IKE_VENDOR_IDS = 32
MAX_IKE_VENDOR_ID_OCTETS = 256
IkeVendorIdHex = Annotated[
    str, Field(pattern=rf"^([0-9a-f]{{2}}){{1,{MAX_IKE_VENDOR_ID_OCTETS}}}$")
]
