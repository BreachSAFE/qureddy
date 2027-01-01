#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Run under uv so converter_path resolves inside the same environment as pytest.
set -euo pipefail
target=$(python -c 'from qureddy.output.document import converter_path; print(converter_path())')
cd third_party/breachsafe-pdf
shasum -a 256 -c SHA256SUMS
mkdir -p "$(dirname "$target")"
CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local go build -trimpath -buildvcs=false -o "$target" .
