# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Protocol-neutral collector implementations."""

from __future__ import annotations

from qureddy.collectors.native import NativeSSHCollector, NativeTLSCollector

__all__ = ["NativeSSHCollector", "NativeTLSCollector"]
