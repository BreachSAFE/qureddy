<!-- SPDX-FileCopyrightText: 2026 BreachSAFE -->
<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# BreachSAFE document converter

This is the BreachSAFE CBOM converter from source revision
`4ab89a1cb82ccf9bfcbe63d6909e7cf413ef9c39`, adapted for QuReddy's Linux
image. The executable consumes CycloneDX JSON on stdin. It renders the
report fields supplied by QuReddy without computing a grade.

## Contents

1. [Data flow](#data-flow)
2. [Build and run](#build-and-run)

## Data flow

```text
CBOM -> metadata and finding cards -> embedded HTML template
                                      ├─ - -html -> HTML on stdout
                                      └─ - -     -> WeasyPrint -> PDF on stdout
```

The print backend uses WeasyPrint so the default container user can print
without launching a browser. The Go build uses only the standard library.

Email, DNS and certificate cards display scope and status from the scan
metadata. DNS and certificate cards retain the limitation alongside the
grade. The DNS table shows redacted observations even with zero findings.
Measured DNS controls display the supplied explanations and units, including
zeros, with collector coverage. Missing controls stay ungraded. Signature
observations retain their basis and risk wording even when a finding falls
outside the three shown on the first page.

A provisional policy subtotal keeps its number without a letter. Only a missing numeric
score displays as **Ungraded**. Rebuild this converter alongside QuReddy
when the document fields change.

## Build and run

For the QuReddy CLI, run `just report-tools` at the repository root. Rebuild
after changing the converter or template. The recipe verifies the manifest
and installs into the project's Python environment. The Docker build does
this during image creation. Neither CLI searches PATH for `breachsafe-pdf`.

The Python wheel does not include a platform binary. For a separate wheel
installation, activate its environment and run these commands from the root
of the matching release with Go installed.

```sh
(
  set -eu
  target=$(python -c 'from qureddy.output.document import converter_path; print(converter_path())')
  cd third_party/breachsafe-pdf
  shasum -a 256 -c SHA256SUMS
  mkdir -p "$(dirname "$target")"
  CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local go build -trimpath -buildvcs=false -o "$target" .
)
```

Run these commands in this directory for a local build and a current CBOM.

```sh
shasum -a 256 -c SHA256SUMS
CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local go build -trimpath -buildvcs=false -o /tmp/breachsafe-pdf-bin .
/tmp/breachsafe-pdf-bin - -html < scan.cdx.json > report.html
/tmp/breachsafe-pdf-bin - - < scan.cdx.json > report.pdf
```

PDF output requires `weasyprint` on PATH. QuReddy also checks email PDFs
with `pdftotext`. After reviewing source or template changes, refresh the
manifest with `LC_ALL=C shasum -a 256 *.go go.mod template.html > SHA256SUMS`.
