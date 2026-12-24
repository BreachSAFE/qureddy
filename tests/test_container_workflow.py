# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Contract tests for the container publication safety boundary."""

from __future__ import annotations

from pathlib import Path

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
    """Keep the first command independent of prompts, shell variables and host files."""
    root = Path(__file__).resolve().parents[1]
    commands = []
    for doc in (root / "README.md", root / "docs/dockerhub/README.md"):
        readme = doc.read_text(encoding="utf-8")
        command = readme.split("```", 2)[1].splitlines()[1:]
        assert len(command) == 1
        assert command[0].startswith("docker run --rm --network none docker.io/breachsafe/qureddy:")
        assert " scan cert /etc/ssl/certs/ISRG_Root_X1.pem" in command[0]
        assert "$" not in command[0]
        commands.append(command[0])
    assert commands[0] == commands[1]
