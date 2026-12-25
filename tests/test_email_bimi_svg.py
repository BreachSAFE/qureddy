# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Synthetic BIMI logo bytes -> static profile decision and redacted limitation.

The message fixtures contain no logo. Keep each XML variation independent
of a renderer, a resolver and any local file or certificate.
"""

from __future__ import annotations

import pytest

from qureddy.scanners.email.bimi_svg import check_svg

_ROOT = 'xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps"'
_ART = '<rect width="40" height="40" fill="#abc"/><circle cx="20" cy="20" r="10" fill="red"/>'
_TITLE = "<title>Private Brand</title>"


def _logo(content: str = _TITLE + _ART, attributes: str = "") -> bytes:
    return f"<svg {_ROOT} {attributes}>{content}</svg>".encode()


def _expect(raw: bytes, expected: str) -> str:
    status, detail = check_svg(raw)
    assert status == expected
    assert detail
    assert "private" not in detail.lower()
    assert "<" not in detail
    assert len(detail) < 256
    return detail


def test_observed_is_explicitly_limited_to_static_checks() -> None:
    """The two rendered colors in §2.4 cannot be established from paint strings."""
    text = "<!-- logo --><title>Étoile &amp; Co.</title><desc>Private description</desc>"
    attrs = 'zoomAndPan="disable" externalResourcesRequired="false" viewBox="0 0 40 40"'
    document = _logo(text + f'<g id="brand">{_ART}</g>', attrs)
    detail = _expect(b'<?xml version="1.0" encoding="UTF-8"?>' + document, "observed")
    assert "static" in detail.lower()
    assert "grammar" in detail.lower()
    assert "render" in detail.lower()


def test_no_required_dimensions_or_viewbox_in_tiny_ps_grammar() -> None:
    _expect(_logo(), "observed")
    _expect(_logo(_TITLE + '<path d="M0 0H20V20Z" fill="white" stroke="black"/>'), "observed")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b"svg", b"html"),
        (b"http://www.w3.org/2000/svg", b"https://private.test/svg"),
        (b'version="1.2"', b'version="1.1"'),
        (b'baseProfile="tiny-ps"', b'baseProfile="tiny"'),
        (b'baseProfile="tiny-ps"', b""),
    ],
)
def test_root_profile_fields_are_required(old: bytes, new: bytes) -> None:
    _expect(_logo().replace(old, new), "invalid")


@pytest.mark.parametrize(
    "content",
    [
        "",
        _ART,
        _ART + _TITLE,
        _TITLE + _TITLE + _ART,
        "<title>  \n </title>" + _ART,
        "<g>" + _TITLE + _ART + "</g>",
        _TITLE + "<desc/>" + _ART,
        _TITLE + "<desc>   </desc>" + _ART,
        _TITLE + "<g>" + _TITLE + "</g>" + _ART,
        _TITLE + "<g><desc>Private</desc></g>" + _ART,
        _TITLE + '<path d="M1 2"><rect/></path>',
        _TITLE + "private text" + _ART,
    ],
)
def test_title_description_and_containment(content: str) -> None:
    _expect(_logo(content), "invalid")


@pytest.mark.parametrize(
    "attribute",
    [
        'x="0"',
        'y="0"',
        'focusable="true"',
        'externalResourcesRequired="true"',
        'zoomAndPan="magnify"',
        'snapshotTime="1"',
        'playbackOrder="forwardOnly"',
        'timelineBegin="onStart"',
        'onload="private()"',
        'xml:base="https://private.test/"',
        'style="fill:url(https://private.test/a)"',
        'fill="u&#114;l(https://private.test/image)"',
        'stroke="url(//private.test/logo)"',
        'stroke="https://private.test/logo"',
        'fill="url/**/(private.svg)"',
        'fill-rule="invalid"',
    ],
)
def test_prohibited_attributes_and_external_resources(attribute: str) -> None:
    _expect(_logo(attributes=attribute), "invalid")


@pytest.mark.parametrize(
    "element",
    [
        "<script>private()</script>",
        "<animate/>",
        "<set/>",
        "<switch/>",
        "<audio/>",
        "<video/>",
        "<foreignObject/>",
        '<image href="data:image/png;base64,AA=="/>',
        '<a href="https://private.test"/>',
        '<use href="private.svg#path"/>',
        '<use xmlns:x="http://www.w3.org/1999/xlink" x:href="https://private.test"/>',
        '<path xmlns="urn:private"/>',
        '<text editable="simple">Private</text>',
    ],
)
def test_disallowed_content_is_checked_even_after_unsupported_features(element: str) -> None:
    _expect(_logo(_TITLE + "<metadata>Private</metadata>" + element + _ART), "invalid")


@pytest.mark.parametrize(
    "prefix",
    [
        b"<!DOCTYPE svg>",
        b'<!DOCTYPE svg SYSTEM "https://private.test/schema">',
        b'<!DOCTYPE svg [<!ENTITY marker "Private Brand">]>',
        b'<?xml-stylesheet type="text/css" href="private.css"?>',
    ],
)
def test_dtd_and_processing_instructions_are_never_consumed(prefix: bytes) -> None:
    _expect(prefix + _logo(), "invalid")


def test_malformed_or_absent_logo_has_no_payload_diagnostics() -> None:
    for raw in (
        b"",
        b"private",
        _logo()[:-1],
        _logo() + _logo(),
        _logo().replace(b"Brand", b"&bad;"),
    ):
        _expect(raw, "invalid")


def test_resource_limits_do_not_invent_a_profile_violation() -> None:
    """A local resource limit and the draft's size recommendation are distinct."""
    _expect(_logo().ljust(32 * 1024), "observed")
    _expect(_logo().ljust(32 * 1024 + 1), "unassessed")
    _expect(_logo(_TITLE + "<g>" * 100 + _ART + "</g>" * 100), "unassessed")
    _expect(b"\x1f\x8bprivate", "unassessed")


def test_more_complex_inert_graphics_require_a_full_profile_check() -> None:
    _expect(_logo(_TITLE + "<text>Private Brand</text>"), "unassessed")
    _expect(_logo(_TITLE + '<use href="#brand"/>' + _ART), "unassessed")
    _expect(_logo('<title xml:lang="fr">Private</title>' + _ART), "unassessed")
    _expect(_logo(attributes='fill="url(#gradient)"'), "unassessed")
    _expect(b'<?xml version="1.0" encoding="iso-8859-1"?>' + _logo(), "unassessed")
