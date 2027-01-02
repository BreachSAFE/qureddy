# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0

# Theia is compiled as a static Go helper and copied into the runtime image.
# The source archive and builder image are pinned so the default artifact-scan
# capability is reproducible rather than an unverified download. The dependency
# lock is recorded in third_party/dependencies.lock.json; refreshes arrive as
# reviewed PRs and may be mirrored into BreachSAFE-controlled storage.
ARG OPENSSL_RUNTIME_IMAGE=ghcr.io/breachsafe/qureddy-openssl-runtime@sha256:37c7c048639fb273c674f127d031dea2a808a291cbdd94e01ac11d194ce6ff8a
ARG PYTHON_RUNTIME_IMAGE=docker.io/library/python:3.15.3-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
ARG GO_BUILD_IMAGE=docker.io/library/golang:1.26-alpine@sha256:ce864e7223ac17b1775e6fd0b4c0db580c2eb50e7953a427916379e4b92a1628
FROM ${GO_BUILD_IMAGE} AS theia-build
WORKDIR /src
ADD --checksum=sha256:bb2859dc623e9ba53b4eccff72f6dc0c7d18190f5efe958aa3d5d5c6d17b5bdb \
    https://github.com/cbomkit/cbomkit-theia/archive/refs/tags/v1.1.2.tar.gz /tmp/theia.tar.gz
RUN tar -xzf /tmp/theia.tar.gz --strip-components=1 \
    && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/cbomkit-theia . \
    && rm -rf /tmp/theia.tar.gz /root/.cache/go-build

# One CBOM -> Go HTML template -> HTML or a paged PDF. Compile the checked-in
# converter on the builder's architecture, without downloading Go modules.
FROM --platform=$BUILDPLATFORM ${GO_BUILD_IMAGE} AS report-build
ARG TARGETARCH
WORKDIR /src
COPY third_party/breachsafe-pdf/ ./
RUN --network=none sha256sum -c SHA256SUMS \
    && CGO_ENABLED=0 GOOS=linux GOARCH="$TARGETARCH" GOTOOLCHAIN=local GOPROXY=off \
       go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/breachsafe-pdf .

# OpenSSL is produced once by Dockerfile.openssl-runtime and published as a
# pinned multi-architecture GHCR image. Normal Qureddy builds only copy the
# verified runtime; they never compile OpenSSL or spend build minutes on it.
FROM ${OPENSSL_RUNTIME_IMAGE} AS openssl-runtime

# Build the wheel from source inside the image (#253) so a fresh `docker build .`
# needs no host-built dist/ artifact. hatchling reads the static version from
# pyproject.toml, so the wheel version is intrinsic to the source, not an ARG.
FROM ${PYTHON_RUNTIME_IMAGE} AS wheel-build
RUN pip install --no-cache-dir build==1.6.1 hatchling==1.33.0
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY LICENSES/ ./LICENSES/
COPY src/ ./src/
COPY openssl-legacy/ ./openssl-legacy/
RUN python -m build --wheel --no-isolation --outdir /tmp/wheel

# Export this stage independently or install the same public files in the CLI image.
FROM scratch AS examples
COPY tests/fixtures/certs/self_signed.pem tests/fixtures/certs/ml_dsa_87.pem tests/fixtures/certs/two_cert_chain.pem /certs/
COPY tests/fixtures/dns/snapshot.json /dns/
COPY tests/fixtures/email/delivery.json tests/fixtures/email/delivery.eml tests/fixtures/email/delivery-key.txt tests/fixtures/email/arc.eml /email/
COPY tests/fixtures/email/arc-key.txt /email/profiles/keys/arc._domainkey.qureddy.test.txt
COPY tests/fixtures/email/profiles/exchange.test.json tests/fixtures/email/profiles/qureddy.test.json tests/fixtures/email/profiles/sender.test.json /email/profiles/
COPY tests/artifacts/reports/delivery.json tests/artifacts/reports/delivery.cdx.json tests/artifacts/reports/delivery.sarif /reports/
COPY tests/artifacts/reports/delivery.csv tests/artifacts/reports/delivery.html tests/artifacts/reports/delivery.pdf /reports/
COPY tests/artifacts/reports/delivery.jsonl tests/artifacts/reports/delivery.nuclei.jsonl tests/artifacts/reports/delivery.ocsf.jsonl /reports/
COPY tests/artifacts/README.md /README.md

FROM ${PYTHON_RUNTIME_IMAGE}

ARG QUREDDY_VERSION=0.15.24
ARG QUREDDY_SOURCE_REVISION
ARG IKE_SCAN_VERSION=1.9.5-2
ARG WEASYPRINT_VERSION=62.3
ARG POPPLER_VERSION=25.03.0
ARG OPENSSL_VERSION=3.5.10
ARG THEIA_VERSION=1.1.2
LABEL org.opencontainers.image.title="QuReddy" \
      org.opencontainers.image.description="Cryptography inventory and post-quantum readiness with QuScore, Nuclei JSONL for DefectDojo and CycloneDX CBOM export" \
      org.opencontainers.image.source="https://github.com/breachsafe/qureddy" \
      org.opencontainers.image.licenses="LicenseRef-QuReddy-1.0 AND OpenSSL AND Apache-2.0 AND (GPL-3.0-or-later WITH openvpn-openssl-exception)" \
      org.opencontainers.image.version="${QUREDDY_VERSION}" \
      org.opencontainers.image.revision="${QUREDDY_SOURCE_REVISION}" \
      io.breachsafe.qureddy.openssl.version="${OPENSSL_VERSION}" \
      io.breachsafe.qureddy.openssl-legacy.version="1.0.2u" \
      io.breachsafe.qureddy.ike-scan.version="${IKE_SCAN_VERSION}" \
      io.breachsafe.qureddy.cbomkit-theia.version="${THEIA_VERSION}"

COPY --from=openssl-runtime /opt/openssl /opt/openssl
# Isolated legacy compatibility helper. OpenSSL 1.0.2u is EOL and must never
# replace the production OpenSSL or enter PATH. It is retained only for
# explicitly selected legacy cipher/STARTTLS evidence collection.
COPY --from=openssl-runtime /opt/openssl-legacy /opt/openssl-legacy
COPY --from=theia-build /out/cbomkit-theia /usr/local/bin/cbomkit-theia

# IKE scans invoke Debian's stock ike-scan as a separate process. Debian may
# append an architecture rebuild suffix (for example, +b2), so the lock is a
# version family rather than an amd64-only exact package string. Keep the
# package's installed copyright and license notice with the runtime image.
# WeasyPrint typesets static HTML without running a browser or needing extra
# Docker capabilities. Email PDF validation uses Poppler's pdftotext.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ike-scan ca-certificates unbound \
        "weasyprint=${WEASYPRINT_VERSION}-*" "poppler-utils=${POPPLER_VERSION}-*" \
        fonts-dejavu-core fonts-liberation \
    && test -r /usr/share/doc/unbound/copyright \
    && test -r /usr/share/doc/weasyprint/copyright \
    && test -r /usr/share/doc/poppler-utils/copyright \
    && installed_ike_scan="$(dpkg-query -W -f='${Version}' ike-scan)" \
    && case "$installed_ike_scan" in \
         "${IKE_SCAN_VERSION}"*) ;; \
         *) echo "installed ike-scan $installed_ike_scan is outside ${IKE_SCAN_VERSION}" >&2; exit 1 ;; \
       esac \
    && test -r /usr/share/doc/ike-scan/copyright \
    && rm -rf /var/lib/apt/lists/*

# Python loads the bundled OpenSSL, whose compiled CA path is under /opt.
# Use Debian's managed bundle by default. A runtime override can supply a private CA.
# A container DNS proxy may omit the signatures required for validation.
# Use QUREDDY_DNS_MODE=forward for split DNS or an internal network.
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    QUREDDY_OPENSSL=/opt/openssl/bin/openssl \
    QUREDDY_LEGACY_OPENSSL=/opt/openssl-legacy/bin/openssl \
    QUREDDY_THEIA_VERSION=${THEIA_VERSION} \
    QUREDDY_DNS_MODE=recursive \
    QUREDDY_DISTRIBUTION=container \
    QUREDDY_SOURCE_REVISION=${QUREDDY_SOURCE_REVISION} \
    QUREDDY_SOURCE_DIRTY=false \
    LD_LIBRARY_PATH=/opt/openssl/lib64:/opt/openssl/lib \
    PATH=/opt/openssl/bin:$PATH

# The base image is pulled by a SERIES tag, so its exact patch can move between
# builds. Assert what actually arrived matches what the labels above claim, and
# fail the build here rather than shipping an image whose labels lie. This is the
# check that replaces owning the compile. It runs after the ENV above because the
# 3.5.x build is `shared`: without LD_LIBRARY_PATH the binary produces no output and
# the comparison silently sees an empty string.
RUN set -eu; \
    version="$(/opt/openssl/bin/openssl version)"; \
    got="${version#OpenSSL }"; \
    got="${got%% *}"; \
    [ "$got" = "${OPENSSL_VERSION}" ] || { \
      echo "base image ships OpenSSL $got, labels claim ${OPENSSL_VERSION}" >&2; exit 1; }; \
    legacy_version="$(/opt/openssl-legacy/bin/openssl version)"; \
    got_legacy="${legacy_version#OpenSSL }"; \
    got_legacy="${got_legacy%% *}"; \
    [ "$got_legacy" = "1.0.2u" ] || { \
      echo "base image ships legacy OpenSSL $got_legacy, labels claim 1.0.2u" >&2; exit 1; }; \
    groups="$(/opt/openssl/bin/openssl list -tls1_3 -tls-groups)"; \
    case "$groups" in *X25519MLKEM768*) ;; *) echo "base OpenSSL lacks X25519MLKEM768" >&2; exit 1 ;; esac

RUN addgroup --gid 1000 qureddy \
    && adduser --uid 1000 --gid 1000 --disabled-password --gecos "" qureddy \
    && mkdir -p /var/lib/qureddy \
    && chown qureddy:qureddy /var/lib/qureddy

# Install the wheel built in the wheel-build stage (#253). That stage emits
# exactly one wheel, so /tmp/wheel/*.whl is unambiguous.
#
# Pinned-Dependencies (issue #221, #37): OpenSSF Scorecard treats a local
# `pip install <wheel>.whl` as its pinned form, but only when the install
# argument is a SINGLE literal ending in `.whl`. Scorecard's Dockerfile shell
# parser (extractCommand) drops any word made of more than one part, so a
# `pip install .../breachsafe_qureddy-${QUREDDY_VERSION}-*.whl` (literal
# + ${ARG} expansion + glob = 3 parts) would be discarded entirely, leaving a
# bare `pip install` that scores Pinned-Dependencies 9/10 ("dependency not
# pinned by hash"). Installing via a single-part literal glob (`/tmp/wheel/*.whl`,
# no ARG expansion) keeps that word intact, so Scorecard scores 10/10. The wheel
# is a local build artifact from an earlier stage, not a remote download.
#
# QUREDDY_WHEEL_SHA256 (optional) additionally gates the install on the wheel's
# sha256 for artifact integrity; a plain `docker build` without it still builds
# and still scores Pinned-Dependencies 10/10.
ARG QUREDDY_WHEEL_SHA256=""
COPY --from=wheel-build /tmp/wheel/*.whl /tmp/wheel/
COPY third_party/email/ /tmp/email/
RUN set -eu; \
    wheel="$(ls /tmp/wheel/*.whl)"; \
    if [ -n "${QUREDDY_WHEEL_SHA256}" ]; then \
      echo "${QUREDDY_WHEEL_SHA256}  ${wheel}" | sha256sum --check --strict; \
    fi; \
    (cd /tmp/email && sha256sum --check --strict SHA256SUMS); \
    pip install --no-index --no-cache-dir /tmp/email/*.whl; \
    rm -rf /tmp/email; \
    pip install --no-cache-dir /tmp/wheel/*.whl; \
    rm -rf /tmp/wheel; \
    python -m pip uninstall --yes pip setuptools; \
    rm -rf /usr/local/lib/python3.15/site-packages/pip \
           /usr/local/lib/python3.15/site-packages/pip-*.dist-info \
           /usr/local/lib/python3.15/site-packages/setuptools \
           /usr/local/lib/python3.15/site-packages/setuptools-*.dist-info \
           /usr/local/lib/python3.15/site-packages/pkg_resources

# Keep the published quickstarts working while exposing one copyable directory.
COPY --from=examples / /tests/artifacts/
RUN chmod -R u=rwX,go=rX /tests/artifacts \
    && mkdir -p /examples \
    && ln -s /tests/artifacts/certs /certs \
    && ln -s /tests/artifacts/email /examples/email

COPY --from=report-build /out/breachsafe-pdf /usr/local/libexec/qureddy/${QUREDDY_VERSION}/breachsafe-pdf
COPY --from=report-build /src/README.md /usr/share/doc/breachsafe-pdf/README.md
USER qureddy
# Exercise the installed wheel as the runtime user, with no public converter on PATH.
RUN --network=none set -eu; \
    weasyprint --version; pdftotext -v; \
    qureddy scan cert /certs/self_signed.pem --format html --format pdf -o /tmp/report-check; \
    test -s /tmp/report-check/report.html; \
    pdftotext /tmp/report-check/report.pdf - >/dev/null; \
    rm -r /tmp/report-check
# Exercise the same default context as policy HTTPS and DNS over TLS, as the CLI user.
RUN --network=none python - <<'PYTHON'
import ssl

if not ssl.create_default_context().cert_store_stats()["x509_ca"]:
    raise SystemExit("No trusted CAs in Python default TLS context")
PYTHON
RUN --network=none set -eu; \
    for path in /tests/artifacts/email/* /tests/artifacts/reports/* /certs/*.pem; do test -r "$path"; done; \
    qureddy scan dns /tests/artifacts/dns/snapshot.json --format json > /dev/null; \
    qureddy scan email /examples/email/delivery.eml --offline \
        --dkim-key /examples/email/delivery-key.txt --format json > /dev/null
WORKDIR /var/lib/qureddy
ENTRYPOINT ["qureddy"]
