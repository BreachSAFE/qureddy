# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Contract tests for the container publication safety boundary.

Workflow and Dockerfile -> publication checks
Repository README -> Docker Hub overview -> link, command and byte checks
"""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest
from scripts.dockerhub_readme import render

WORKFLOW = (Path(__file__).parents[1] / ".github" / "workflows" / "container.yml").read_text()
DOCKERFILE = (Path(__file__).parents[1] / "Dockerfile").read_text()


def test_runtime_image_bundles_pinned_stock_ike_scan() -> None:
    """The published image must run the advertised IKE scanner without mutation."""
    runtime = DOCKERFILE[DOCKERFILE.rindex("FROM ${PYTHON_RUNTIME_IMAGE}\n") :]

    assert (
        "ARG PYTHON_RUNTIME_IMAGE=docker.io/library/python:3.15.3-slim-trixie@sha256:" in DOCKERFILE
    )
    assert "ARG IKE_SCAN_VERSION=1.9.5-2" in runtime
    assert "apt-get install -y --no-install-recommends ike-scan" in runtime
    assert '"${IKE_SCAN_VERSION}"*)' in runtime
    assert "rm -rf /var/lib/apt/lists/*" in runtime
    assert "/usr/share/doc/ike-scan/copyright" in runtime
    assert "GPL-3.0-or-later WITH openvpn-openssl-exception" in runtime
    assert 'io.breachsafe.qureddy.ike-scan.version="${IKE_SCAN_VERSION}"' in runtime
    assert "ARG QUREDDY_SOURCE_REVISION" in runtime
    assert 'org.opencontainers.image.revision="${QUREDDY_SOURCE_REVISION}"' in runtime
    assert "QUREDDY_DISTRIBUTION=container" in runtime
    assert "QUREDDY_SOURCE_REVISION=${QUREDDY_SOURCE_REVISION}" in runtime
    assert "QUREDDY_SOURCE_DIRTY=false" in runtime
    assert runtime.index("apt-get install -y --no-install-recommends ike-scan") < runtime.index(
        "USER qureddy"
    )


def test_container_smoke_executes_bundled_ike_scan() -> None:
    """CI must fail when the stock IKE dependency is absent or drifts."""
    smoke = WORKFLOW[: WORKFLOW.index("\n  version:\n")]

    assert "--entrypoint ike-scan" in smoke
    assert "--version" in smoke
    assert "io.breachsafe.qureddy.ike-scan.version" in smoke
    assert "-W -f='${Version}' ike-scan" in smoke
    assert '"$expected"*) ;;' in smoke
    assert "test -r /usr/share/doc/ike-scan/copyright" in smoke


def test_container_smoke_executes_theia_artifact_scans() -> None:
    """CI must exercise both shipped Theia CLI modes in the built image."""
    smoke = WORKFLOW[: WORKFLOW.index("\n  version:\n")]

    assert "scan dir /scan" in smoke
    assert "scan image alpine:latest" in smoke
    assert "var/run/docker.sock:/var/run/docker.sock:ro" in smoke
    assert "docker_gid=\"$(stat -c '%g' /var/run/docker.sock)\"" in smoke
    assert 'docker run --rm --group-add "$docker_gid"' in smoke
    assert 'd["bomFormat"] == "CycloneDX"' in smoke


def test_container_build_passes_exact_source_revision() -> None:
    """The published image must receive the source revision it claims."""
    assert '--build-arg "QUREDDY_SOURCE_REVISION=${GITHUB_SHA}"' in WORKFLOW

    publish = WORKFLOW[WORKFLOW.index("\n  publish:\n") : WORKFLOW.index("\n  manifest:\n")]
    assert '--build-arg "QUREDDY_SOURCE_REVISION=${GITHUB_SHA}"' in publish


def test_manual_container_publisher_passes_exact_source_revision() -> None:
    """The manual multi-arch publisher must preserve the same provenance contract."""
    publisher = (Path(__file__).parents[1] / "scripts" / "publish_ghcr.sh").read_text()
    assert '--build-arg QUREDDY_SOURCE_REVISION="$REVISION"' in publisher


def test_mutable_image_tags_are_promoted_only_after_signature_verification() -> None:
    """A signing failure must leave only the immutable staging tag published."""
    staged_create = WORKFLOW.index(
        'docker buildx imagetools create --tag "ghcr.io/breachsafe/qureddy:sha-'
    )
    sign = WORKFLOW.index("cosign sign --yes")
    verify = WORKFLOW.index('scripts/verify_container_signature.sh "$IMAGE@$digest"')
    promotion = WORKFLOW.index("Promote verified digest to release tags")
    mutable_promotion = WORKFLOW.index('docker buildx imagetools create --tag "$IMAGE:$tag"')

    assert staged_create < sign < verify < promotion < mutable_promotion
    assert 'for tag in "$QUREDDY_VERSION" latest' not in WORKFLOW[:promotion]


def test_docker_hub_tags_move_only_after_destination_signature_verifies() -> None:
    """A mirror-signing failure must not move Docker Hub release tags."""
    mirror = WORKFLOW[WORKFLOW.index("Promote the signed digest to Docker Hub") :]
    staging = mirror.index('--tag "$DEST_IMAGE:sha-${GITHUB_SHA::12}"')
    sign = mirror.index('cosign sign --yes "$DEST_IMAGE@$destination_digest"')
    verify = mirror.index('scripts/verify_container_signature.sh "$DEST_IMAGE@$destination_digest"')
    promotion = mirror.index('for tag in "$QUREDDY_VERSION" latest')
    mutable_tag = mirror.index('--tag "$DEST_IMAGE:$tag"')

    assert staging < sign < verify < promotion < mutable_tag
    assert "cosign copy" not in mirror


def test_all_container_signature_checks_use_the_bounded_helper() -> None:
    """Every registry verification must share the tested propagation policy."""
    assert "cosign verify" not in WORKFLOW
    assert WORKFLOW.count("scripts/verify_container_signature.sh") == 4


def test_manifest_job_checks_out_repository_before_using_its_scripts() -> None:
    """Artifact-only jobs must fetch source before invoking repository scripts."""
    manifest = WORKFLOW[WORKFLOW.index("\n  manifest:\n") :]
    checkout = manifest.index("uses: actions/checkout@")
    no_credentials = manifest.index("persist-credentials: false", checkout)
    download = manifest.index("uses: actions/download-artifact@")
    verify = manifest.index("scripts/verify_container_signature.sh")

    assert checkout < no_credentials < download < verify


def test_docker_hub_mirror_is_gated_and_parity_is_always_reported() -> None:
    """The mirror is opt-in, and a skipped mirror still reports its state.

    The signature-ordering assertions above read the workflow as text, so they
    hold for both the executed and the skipped mirror. Two of the four
    verify_container_signature.sh calls sit inside the gated step. This case
    pins the gate itself and the ungated parity step that carries the signal
    when the gate is closed.
    """
    gate = "if: ${{ vars.MIRROR_TO_DOCKERHUB == 'true' }}"
    for step in ("Log in to Docker Hub", "Promote the signed digest to Docker Hub"):
        body = WORKFLOW[WORKFLOW.index(f"- name: {step}") :]
        assert gate in body[: body.index("run: |")], f"{step} is not gated on the variable"

    parity = WORKFLOW[WORKFLOW.index("- name: Report container registry parity") :]
    assert "if: always()" in parity[: parity.index("run: |")]
    assert "GITHUB_STEP_SUMMARY" in parity
    assert "::warning title=Docker Hub mirror diverges from GHCR" in parity


def test_container_smoke_scans_public_certificates_without_mounts() -> None:
    """Keep the offline examples independent of the user's working directory."""
    smoke = WORKFLOW[: WORKFLOW.index("\n  version:\n")]
    for name in ("self_signed.pem", "ml_dsa_87.pem"):
        assert (
            f"docker run --rm --network none qureddy-container:smoke scan cert /certs/{name}"
            in smoke
        )
        sample = Path(__file__).parent / "fixtures" / "certs" / name
        boundaries = [line for line in sample.read_text().splitlines() if line.startswith("-----")]
        assert boundaries == ["-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"]


def test_docker_quick_start_runs_without_a_checkout() -> None:
    """The first example must create and clean up its own isolated TLS endpoint."""
    original = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    for readme in (original, render(original)):
        demo = readme.split("```bash\n", 1)[1].split("```", 1)[0]
        args = shlex.split(demo.replace("\\\n", " "))
        assert "demo=$(docker run" in demo
        assert "trap 'docker stop \"$demo\" >/dev/null' EXIT" in demo
        assert args.count("--pull=always") == args.count("--rm") == 2
        assert not {"--mount", "-v", "--volume", "-p", "--publish"}.intersection(args)
        assert [args[i + 1] for i, arg in enumerate(args) if arg == "--network"] == [
            "none",
            "container:$demo",
        ]
        assert "docker.io/library/caddy:latest" in args
        image = args.index("docker.io/breachsafe/qureddy:latest")
        assert args[image + 1 : image + 4] == ["scan", "tls", "localhost:443"]


def test_hub_overview_uses_the_repository_readme() -> None:
    root = Path(__file__).resolve().parents[1]
    source = (root / "README.md").read_text(encoding="utf-8")
    hub = render(source)
    assert not (root / "docs/dockerhub/README.md").exists()
    assert len(hub.encode("utf-8")) <= 25_000
    assert "https://github.com/BreachSAFE/qureddy/blob/main/README.md#contents" in hub
    assert (
        "https://github.com/BreachSAFE/qureddy/blob/main/README.md#51-prioritize-your-migration"
        in hub
    )
    assert "https://github.com/BreachSAFE/qureddy/blob/main/README.md#3-supported-scan-types" in hub
    assert source.split("```")[1::2] == hub.split("```")[1::2]
    assert (
        "https://raw.githubusercontent.com/BreachSAFE/qureddy/main/docs/images/docker-tls-rich.png"
        in hub
    )
    assert "https://github.com/BreachSAFE/qureddy/blob/main/LICENSE)" in hub
    assert (
        "https://github.com/BreachSAFE/qureddy/blob/main/docs/reports/quscore-methods.md#4-email"
        in hub
    )
    assert "https://github.com/BreachSAFE/qureddy/blob/main/README.md#2-quick-start" in hub
    assert "scan email /tests/artifacts/email/delivery.json" in hub
    assert 'src="docs/' not in hub
    assert 'href="docs/' not in hub
    assert "](docs/" not in hub
    assert "](tests/" not in hub
    assert render(hub) == hub


def test_hub_keeps_both_shells_when_compacting_the_readme() -> None:
    """Only the header badges and command-free background can leave the overview."""
    badge = "[![Release](https://img.shields.io/badge/example)](https://example.org)"
    example = "```powershell\ndocker run --rm example --version\n```"
    source = (
        f"# Demo\n\n{badge}\n\n"
        "### 1.1 Compare cryptographic exposure\n\nGallery\n\n"
        "### 4.2 NIST security categories\n\nBackground\n\n"
        f"### 4.3 Assessment coverage\n\n```bash\necho demo\n```\n\n{example}\n"
    )
    hub = render(source)
    assert "img.shields.io" not in hub
    assert "README.md#11-compare-cryptographic-exposure" in hub
    assert "Gallery" not in hub
    assert "Background" not in hub
    assert hub.split("```")[1::2] == source.split("```")[1::2]
    assert render(hub) == hub


def test_hub_limit_uses_bytes_and_never_truncates_a_command() -> None:
    example = "```sh\necho " + "é" * 12_500 + "\n```\n"
    with pytest.raises(ValueError, match="25,000 bytes"):
        render(example)
