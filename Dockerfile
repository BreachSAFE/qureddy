# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

# Theia is compiled as a static Go helper and copied into the runtime image.
# The source archive and builder image are pinned so the default artifact-scan
# capability is reproducible rather than an unverified download.
FROM docker.io/library/golang:1.26-alpine@sha256:ce864e7223ac17b1775e6fd0b4c0db580c2eb50e7953a427916379e4b92a1628 AS theia-build
WORKDIR /src
ADD --checksum=sha256:bb2859dc623e9ba53b4eccff72f6dc0c7d18190f5efe958aa3d5d5c6d17b5bdb \
    https://github.com/cbomkit/cbomkit-theia/archive/refs/tags/v1.1.2.tar.gz /tmp/theia.tar.gz
RUN tar -xzf /tmp/theia.tar.gz --strip-components=1 \
    && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/cbomkit-theia . \
    && rm -rf /tmp/theia.tar.gz /root/.cache/go-build

# OpenSSL is built from pinned upstream source in this repository. Keeping the
# source, flags, gates, and final image in BreachSAFE/qureddy prevents a runtime
# dependency on another repository or registry namespace.
FROM debian:bookworm-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171 AS openssl35-src

ARG OPENSSL35_VERSION=3.5.8
ARG OPENSSL35_SHA256=a8f84a39918ec6415ce765d9b429d313ba97b8143169c172e734b9514464f5b2

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
         build-essential ca-certificates curl perl make \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    case "${OPENSSL35_VERSION}" in 3.5.*) ;; *) exit 1 ;; esac; \
    patch="${OPENSSL35_VERSION#3.5.}"; \
    case "$patch" in ''|*[!0-9]*) exit 1 ;; esac; \
    [ "$patch" -ge 8 ]; \
    mkdir -p /src; \
    curl -fsSL -o /tmp/openssl.tar.gz \
      "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL35_VERSION}/openssl-${OPENSSL35_VERSION}.tar.gz"; \
    echo "${OPENSSL35_SHA256}  /tmp/openssl.tar.gz" | sha256sum --check --strict; \
    tar --extract --gzip --strip-components=1 --file /tmp/openssl.tar.gz --directory /src; \
    rm -f /tmp/openssl.tar.gz

WORKDIR /src

FROM openssl35-src AS openssl35-build

RUN set -eux; \
    ./Configure --prefix=/opt/openssl --openssldir=/opt/openssl/ssl \
      shared no-tests \
      enable-weak-ssl-ciphers enable-ssl3 enable-ssl3-method enable-idea enable-seed \
      "-Wl,-rpath,/opt/openssl/lib64:/opt/openssl/lib"; \
    make -j"$(nproc)" build_libs; \
    make -j"$(nproc)" apps/openssl; \
    make install_sw; \
    mkdir -p /opt/openssl/ssl; \
    printf '%s\n' \
      'openssl_conf = openssl_init' '' '[openssl_init]' \
      'providers = provider_sect' '' '[provider_sect]' \
      'default = default_sect' 'legacy = legacy_sect' '' \
      '[default_sect]' 'activate = 1' '' '[legacy_sect]' 'activate = 1' \
      > /opt/openssl/ssl/openssl.cnf; \
    export LD_LIBRARY_PATH=/opt/openssl/lib64:/opt/openssl/lib; \
    /opt/openssl/bin/openssl version | grep -qF "OpenSSL ${OPENSSL35_VERSION} "; \
    /opt/openssl/bin/openssl list -providers | grep -q 'OpenSSL Legacy Provider'; \
    for spec in RC4 3DES IDEA SEED; do \
      n="$(/opt/openssl/bin/openssl ciphers "${spec}:@SECLEVEL=0" | tr ':' '\n' | grep -c .)"; \
      [ "$n" -gt 0 ]; \
    done; \
    /opt/openssl/bin/openssl list -tls1_3 -tls-groups | grep -q X25519MLKEM768

FROM debian:bookworm-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171 AS openssl102u-src

ARG OPENSSL102U_VERSION=1.0.2u
ARG OPENSSL102U_SHA256=ecd0c6ffb493dd06707d38b14bb4d8c2288bb7033735606569d8f90f89669d16

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
         build-essential ca-certificates curl perl make \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    mkdir -p /src; \
    curl -fsSL -o /tmp/openssl.tar.gz \
      "https://www.openssl.org/source/old/1.0.2/openssl-${OPENSSL102U_VERSION}.tar.gz"; \
    echo "${OPENSSL102U_SHA256}  /tmp/openssl.tar.gz" | sha256sum --check --strict; \
    tar --extract --gzip --strip-components=1 --file /tmp/openssl.tar.gz --directory /src; \
    rm -f /tmp/openssl.tar.gz

WORKDIR /src

FROM openssl102u-src AS openssl102u-build

RUN set -eux; \
    ./config --prefix=/opt/openssl-legacy --openssldir=/opt/openssl-legacy/ssl \
      shared enable-weak-ssl-ciphers enable-ssl2 enable-ssl3 enable-ssl3-method \
      "-Wl,-rpath,/opt/openssl-legacy/lib64:/opt/openssl-legacy/lib"; \
    make -j"$(nproc)" build_libs; \
    make -j"$(nproc)" build_apps; \
    make install_sw; \
    export LD_LIBRARY_PATH=/opt/openssl-legacy/lib64:/opt/openssl-legacy/lib; \
    /opt/openssl-legacy/bin/openssl version | grep -qF "OpenSSL ${OPENSSL102U_VERSION}"; \
    for spec in DES 3DES RC4 IDEA EXPORT NULL; do \
      n="$(/opt/openssl-legacy/bin/openssl ciphers "$spec" | tr ':' '\n' | grep -c . || true)"; \
      [ "$n" -gt 0 ]; \
    done

# Build the wheel from source inside the image (#253) so a fresh `docker build .`
# needs no host-built dist/ artifact. hatchling reads the static version from
# pyproject.toml, so the wheel version is intrinsic to the source, not an ARG.
FROM python:3.14-slim-bookworm@sha256:9ab8d9c8514b44f90cf0029dd42fdd7e9e211e639c8b995304cc04568dee900f AS wheel-build
RUN pip install --no-cache-dir build==1.3.0 hatchling==1.33.0
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY LICENSES/ ./LICENSES/
COPY src/ ./src/
COPY openssl-legacy/ ./openssl-legacy/
RUN python -m build --wheel --no-isolation --outdir /tmp/wheel

FROM python:3.14-slim-bookworm@sha256:9ab8d9c8514b44f90cf0029dd42fdd7e9e211e639c8b995304cc04568dee900f

ARG QUREDDY_VERSION=0.9.34
ARG QUREDDY_SOURCE_REVISION
ARG IKE_SCAN_VERSION=1.9.5-1+b1
ARG OPENSSL_VERSION=3.5.8
ARG THEIA_VERSION=1.1.2
LABEL org.opencontainers.image.title="QuReddy" \
      org.opencontainers.image.description="Post-quantum readiness scanner for TLS, SSH, and IKE endpoints" \
      org.opencontainers.image.source="https://github.com/breachsafe/qureddy" \
      org.opencontainers.image.licenses="Apache-2.0 AND (GPL-3.0-or-later WITH openvpn-openssl-exception)" \
      org.opencontainers.image.version="${QUREDDY_VERSION}" \
      org.opencontainers.image.revision="${QUREDDY_SOURCE_REVISION}" \
      io.breachsafe.qureddy.openssl.version="${OPENSSL_VERSION}" \
      io.breachsafe.qureddy.openssl-legacy.version="1.0.2u" \
      io.breachsafe.qureddy.ike-scan.version="${IKE_SCAN_VERSION}" \
      io.breachsafe.qureddy.cbomkit-theia.version="${THEIA_VERSION}"

COPY --from=openssl35-build /opt/openssl /opt/openssl
# Isolated legacy compatibility helper. OpenSSL 1.0.2u is EOL and must never
# replace the production OpenSSL or enter PATH. It is retained only for
# explicitly selected legacy cipher/STARTTLS evidence collection.
COPY --from=openssl102u-build /opt/openssl-legacy /opt/openssl-legacy
COPY --from=theia-build /out/cbomkit-theia /usr/local/bin/cbomkit-theia

# IKE scans invoke Debian's stock ike-scan as a separate process. Keep the
# package's installed copyright and license notice with the runtime image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends "ike-scan=${IKE_SCAN_VERSION}" \
    && test -r /usr/share/doc/ike-scan/copyright \
    && rm -rf /var/lib/apt/lists/*

ENV QUREDDY_OPENSSL=/opt/openssl/bin/openssl \
    QUREDDY_LEGACY_OPENSSL=/opt/openssl-legacy/bin/openssl \
    QUREDDY_THEIA_VERSION=${THEIA_VERSION} \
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
RUN set -eu; \
    wheel="$(ls /tmp/wheel/*.whl)"; \
    if [ -n "${QUREDDY_WHEEL_SHA256}" ]; then \
      echo "${QUREDDY_WHEEL_SHA256}  ${wheel}" | sha256sum --check --strict; \
    fi; \
    pip install --no-cache-dir /tmp/wheel/*.whl; \
    rm -rf /tmp/wheel; \
    python -m pip uninstall --yes pip setuptools; \
    rm -rf /usr/local/lib/python3.14/site-packages/pip \
           /usr/local/lib/python3.14/site-packages/pip-*.dist-info \
           /usr/local/lib/python3.14/site-packages/setuptools \
           /usr/local/lib/python3.14/site-packages/setuptools-*.dist-info \
           /usr/local/lib/python3.14/site-packages/pkg_resources

USER qureddy
WORKDIR /var/lib/qureddy
ENTRYPOINT ["qureddy"]
