# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Privacy limits for IKE Vendor ID metadata retained per reply (#563).

The parser counts body octets. The persisted model enforces the same limits
when replaying a report, without coercing a digit-only hex string to a size.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

MAX_IKE_VENDOR_IDS = 32
MAX_IKE_VENDOR_ID_OCTETS = 256
IkeVendorIdLength = Annotated[int, Field(strict=True, ge=1, le=MAX_IKE_VENDOR_ID_OCTETS)]
