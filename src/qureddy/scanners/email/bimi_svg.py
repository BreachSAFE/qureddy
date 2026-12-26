# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved BIMI SVG -> bounded XML events -> static SVG Tiny PS observations.

draft-svg-tiny-ps-abrotman-13 §§2.1-2.4 and the BIMI Group's preferred
https://bimigroup.org/resources/SVG_PS-latest.rnc.txt define the profile.
Only plain vector shapes and groups are supported here. No rendering,
resource resolution, full grammar validation or logo ownership check.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from xml.parsers import expat

MAX_SVG_BYTES = 32 * 1024
_MAX_DEPTH = 64
_SVG = "http://www.w3.org/2000/svg}"
_LABELS = frozenset(("title", "desc"))
_CONTAINERS = frozenset(("svg", "g"))
_UNSUPPORTED = frozenset(
    (
        "metadata",
        "defs",
        "use",
        "solidColor",
        "text",
        "textArea",
        "linearGradient",
        "radialGradient",
        "stop",
    )
)
_GEOMETRY = MappingProxyType(
    {
        "path": ("d", "pathLength"),
        "rect": ("x", "y", "width", "height", "rx", "ry"),
        "circle": ("cx", "cy", "r"),
        "ellipse": ("cx", "cy", "rx", "ry"),
        "line": ("x1", "y1", "x2", "y2"),
        "polygon": ("points",),
        "polyline": ("points",),
    }
)
_ROOT_FIELDS = frozenset(("version", "baseProfile", "viewBox", "width", "height"))
_RESTRICTED = MappingProxyType(
    {
        "zoomAndPan": "disable",
        "externalResourcesRequired": "false",
        "focusable": "false",
        "snapshotTime": "none",
        "playbackOrder": "all",
        "timelineBegin": "onLoad",
        "editable": "none",
    }
)
_PAINT = frozenset(("fill", "stroke", "color", "fill-opacity", "stroke-opacity", "stroke-width"))
_PAINT_ENUM = MappingProxyType(
    {
        "fill-rule": ("inherit", "nonzero", "evenodd"),
        "stroke-linecap": ("inherit", "butt", "round", "square"),
        "stroke-linejoin": ("inherit", "miter", "round", "bevel"),
    }
)
_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")
_RESOURCE = re.compile(r"url\s*\(", re.IGNORECASE)
_URI = re.compile(r"(?:[a-zA-Z][a-zA-Z0-9+.-]*:|//)")
_LOCAL_PAINT = re.compile(r"url\(\s*#[A-Za-z_][A-Za-z0-9_.-]*\s*\)", re.IGNORECASE)


class _InvalidSVGError(ValueError):
    """Only locally defined, payload-free diagnostics can reach the caller."""


class _UnsupportedSVGError(ValueError):
    """A local processing bound does not establish a profile violation."""


def _declaration(version: str, encoding: str | None, _standalone: int) -> None:
    """Reject alternate encodings before treating the remaining bytes as UTF-8."""
    if version != "1.0" or (encoding and encoding.lower() != "utf-8"):
        raise _UnsupportedSVGError("Only UTF-8 XML 1.0 logos are supported.")


def _reject_doctype(_name: str, _system: str | None, _public: str | None, _internal: int) -> None:
    """Stop before processing the internal subset or any entity declarations."""
    raise _InvalidSVGError("The SVG contains a prohibited document type.")


def _reject_instruction(_target: str, _data: str) -> None:
    """Stylesheet instructions could introduce an additional input."""
    raise _InvalidSVGError("The SVG contains a prohibited processing instruction.")


def _check_root(name: str, fields: dict[str, str]) -> None:
    """The grammar fixes both profile fields and excludes root x and y."""
    if name != "svg" or fields.get("version") != "1.2" or fields.get("baseProfile") != "tiny-ps":
        raise _InvalidSVGError("Expected SVG version 1.2 with the tiny-ps base profile.")
    if "x" in fields or "y" in fields:
        raise _InvalidSVGError("The SVG root must omit x and y.")


def _check_resource(name: str, value: str) -> None:
    """Never interpret CSS escapes or follow any link, including a local file."""
    local = name.rpartition("}")[2].lower()
    if local.startswith("on") or local in {"base", "src", "style"}:
        raise _InvalidSVGError("The SVG contains a prohibited active attribute.")
    if _URI.match(value) or (local in {"href", "resource", "about"} and not value.startswith("#")):
        raise _InvalidSVGError("The SVG contains an external reference.")
    if "\\" in value or "/*" in value:
        raise _InvalidSVGError("The SVG contains an unsupported resource expression.")
    if _RESOURCE.search(value) and not _LOCAL_PAINT.fullmatch(value):
        raise _InvalidSVGError("The SVG contains a nonlocal paint reference.")


def _supported_field(tag: str, name: str, value: str) -> bool:
    """Validate restricted values even on elements outside the supported subset."""
    _check_resource(name, value)
    if name in _RESTRICTED:
        if value != _RESTRICTED[name]:
            raise _InvalidSVGError("A restricted SVG Tiny PS attribute has an invalid value.")
        return tag == "svg" and name != "editable"
    if name in _PAINT_ENUM and value not in _PAINT_ENUM[name]:
        raise _InvalidSVGError("A paint attribute conflicts with SVG Tiny PS.")
    return _simple_field(tag, name, value)


def _simple_field(tag: str, name: str, value: str) -> bool:
    if name == "id":
        return _ID.fullmatch(value) is not None
    if tag in _LABELS:
        return False
    if name in _ROOT_FIELDS and tag == "svg":
        return True
    if name in _PAINT or name in _PAINT_ENUM:
        return _RESOURCE.search(value) is None
    return name in _GEOMETRY.get(tag, ())


class _StaticProfile:
    """Retain only the nesting stack and flags, never title, path or body text."""

    def __init__(self) -> None:
        self.stack: list[str] = []
        self.title = False
        self.label_text = False
        self.shape = False
        self.unsupported = False

    def start(self, qualified_name: str, fields: dict[str, str]) -> None:
        """Check every nested field before deciding whether the subset is supported."""
        if len(self.stack) >= _MAX_DEPTH:
            raise _UnsupportedSVGError("The SVG exceeds the static check nesting limit.")
        if not qualified_name.startswith(_SVG):
            raise _InvalidSVGError("Expected elements in the SVG namespace.")
        tag = qualified_name.removeprefix(_SVG)
        if self.stack:
            self._child(tag)
        else:
            _check_root(tag, fields)
        for name, value in fields.items():
            if not _supported_field(tag, name, value.strip()):
                self.unsupported = True
        self.stack.append(tag)
        self.label_text = False

    def _child(self, tag: str) -> None:
        """The official RNC starts the root content with exactly one title."""
        if tag == "title":
            if self.title:
                raise _InvalidSVGError("The SVG contains multiple title elements.")
            self.title = True
        elif not self.title:
            raise _InvalidSVGError("The SVG must start with a title element.")
        self._containment(tag)
        if tag in _UNSUPPORTED:
            self.unsupported = True
        elif tag in _GEOMETRY:
            self.shape = True
        elif tag not in _LABELS and tag != "g":
            raise _InvalidSVGError("An element is outside the SVG Tiny PS grammar.")

    def _containment(self, tag: str) -> None:
        parent = self.stack[-1]
        if tag in _LABELS and parent != "svg":
            raise _InvalidSVGError("Expected a direct child of the SVG root.")
        if parent not in _CONTAINERS and parent not in _UNSUPPORTED:
            raise _InvalidSVGError("Unexpected nested SVG element.")

    def characters(self, data: str) -> None:
        """Expat can split even short labels into multiple character callbacks."""
        if not data.strip():
            return
        parent = self.stack[-1]
        if parent in _LABELS:
            self.label_text = True
        elif parent not in _UNSUPPORTED:
            raise _InvalidSVGError("Unexpected character data in the SVG.")

    def end(self, _name: str) -> None:
        """Require text in every title and optional description."""
        if self.stack.pop() in _LABELS and not self.label_text:
            raise _InvalidSVGError("The SVG title or description is empty.")


def _inspect(raw: bytes) -> _StaticProfile:
    """Use namespace-aware, inert XML events. No entity resolver is installed."""
    profile = _StaticProfile()
    parser = expat.ParserCreate(encoding="UTF-8", namespace_separator="}")
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.XmlDeclHandler = _declaration
    parser.StartDoctypeDeclHandler = _reject_doctype
    parser.ProcessingInstructionHandler = _reject_instruction
    parser.StartElementHandler = profile.start
    parser.CharacterDataHandler = profile.characters
    parser.EndElementHandler = profile.end
    parser.Parse(raw, True)
    if not profile.title:
        raise _InvalidSVGError("The SVG requires a nonempty title.")
    return profile


def check_svg(raw: bytes) -> tuple[str, str]:
    """Check an uncompressed logo offline. An observation is not a full validation."""
    if len(raw) > MAX_SVG_BYTES or raw.startswith(b"\x1f\x8b"):
        return "unassessed", "Only uncompressed SVG up to 32 KiB is supported."
    try:
        profile = _inspect(raw)
    except _InvalidSVGError as error:
        return "invalid", str(error)
    except _UnsupportedSVGError as error:
        return "unassessed", str(error)
    except expat.ExpatError:
        return "invalid", "Expected well-formed UTF-8 SVG XML."
    if profile.unsupported or not profile.shape:
        return "unassessed", "The SVG requires checks outside the supported static subset."
    return (
        "observed",
        "Supported static SVG Tiny PS checks passed. Full grammar and rendered colors were not checked.",
    )
