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
CBOM -> shared ReportData model    -> embedded HTML template
                                      ├─ - -html -> HTML on stdout
                                      └─ - -     -> WeasyPrint -> PDF on stdout
```

The print backend uses WeasyPrint so the default container user can print
without launching a browser. The Go build uses only the standard library.

The **Score based on** box names the scanner that produced the score.
An ungraded inventory omits this box. DNS reports retain their DNS Security
Assessment heading. Email reports use the separate header contract in
`src/qureddy/output/email_document.py`.

The converter reads
the assessment from the CBOM once. The same template places the target,
decision, score, recommendation and coverage in the HTML and PDF. A missing
grade leaves the recommendation and observed findings visible. After a
failed scan, the display recommendation takes precedence over a generic
action. All scanners show coverage followed by the full findings table.
The PDF repeats the scan ID and contact links on each page.

SSH reports show offered algorithms, their score contributions and the
host-key evidence. IKE reports keep the observations and any limitations
on tunnel assessment. A partial certificate assessment can show individual
factors without a total. Email reports identify the scope beside the grade
and separate message inputs from the normalized score. DNS reports show
the scanner's policy units, source IDs and coverage, including zero units.
The scanner supplies the DNS headline, explanation and DNSSEC and DANE labels.
When a single policy finding repeats the headline, the coverage row carries
its severity and evidence reference. Green highlights
identify authenticated live answers. Imported DNSSEC labels stay neutral.

TLS assessments use the score scope and signed factors from the CBOM.
The certificate factor's evidence ID selects the leaf for the identity row.
The converter verifies the SHA-256 fingerprint against the supplied DER.
Matching handshakes share the first evidence ID for that signing method.
The converter checks citations against CBOM occurrences before rendering.
QuReddy supplies the recommended action, the fallback observation and the
factor highlights. The trust panel links the recorded OpenSSL chain result
and DNS or IP match to the same leaf occurrence and endpoint. Each missing
check stays unverified. The converter never reconnects to the server.

The TLS report groups CWE citations in the first box when findings cite
weaknesses. **TLS offered** lists distinct versions from the CBOM's TLS
protocol assets in descending order. The scored offer, session or alternate
probe appears separately with its evidence ID.

The TLS executive report uses the scanner's headline, hardening explanation,
long-term risk and recommended action. It pairs these with the measured TLS
session or offer, the classical check and certificate trust. An unscored
assessment keeps any verified identity evidence and omits the points table.
The session line and score table share the scanner's factor highlights.
Grade B appears in orange. A recorded protocol rejection replaces a redundant
pre-observation timeout in the executive summary. Raw coverage receipts remain
in the CBOM. A timeout by itself leaves the protocol result unresolved.

Both executive formats omit the PEM appendix. The full public certificates
and evidence IDs remain in the CBOM. In a bundle, `certificate.pem` also
contains the public certificates.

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
/tmp/breachsafe-pdf-bin --theme black - -html < scan.cdx.json > report-black.html
/tmp/breachsafe-pdf-bin --theme black - - < scan.cdx.json > report-black.pdf
```

The converter accepts `--theme white` (default) or `--theme black` before
the input path. Both formats use the same template. The default uses warm paper
(`#fafaf7`). The converter embeds the BreachSAFE [light](https://breachsafe.io/breachsafe_logo_light_thin.png)
and [dark](https://breachsafe.io/breachsafe_logo.png) helmets at 128 px high.
Each report includes only its own mark and opens offline.

PDF output requires `weasyprint` on PATH. QuReddy also checks email PDFs
with `pdftotext`. After reviewing source or template changes, refresh the
manifest with `LC_ALL=C shasum -a 256 *.go go.mod helmet-*.png template.html > SHA256SUMS`.
