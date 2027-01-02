# SPDX-FileCopyrightText: 2027 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Render the same recorded TLS comparison in the README, scoring guide and masterclass."""

from __future__ import annotations

from dataclasses import dataclass
from html import escape
from pathlib import Path

from qureddy.core.quscore import QUSCORE_MAX, QUSCORE_MIN

GALLERY = Path("docs/samples/tls/policy")
MIN_PANEL_LINES, MAX_PANEL_LINES = 3, 30
LABELS = {
    "optional": "Hybrid preferred",
    "required": "Hybrid required",
    "pure": "Pure ML-KEM",
}


@dataclass(frozen=True)
class Example:
    """Public fields from one scan. Keep private runtime paths in the original bundle."""

    policy: str
    scan_id: str
    version: str
    completed_at: str
    target: str
    fingerprint: str
    method: str
    scope: str
    group: str
    control: str
    cipher: str
    signature: str
    exchange_ref: str
    control_ref: str
    leaf_ref: str
    checks: int
    findings: int
    points: dict[str, int]
    raw: int
    ceiling: int
    score: int
    rating: str
    scan_sha256: str

    @property
    def grade(self) -> str:
        """Match the score and letter in the PDF."""
        return f"{self.score} {self.rating}"


def terminal(text: str) -> bytes:
    """Typeset the original first Rich panel. Stop before any runtime paths."""
    lines = text.splitlines()
    end = next(
        (i for i, line in enumerate(lines) if line.startswith("╰") and line.endswith("╯")), -1
    )
    panel = lines[: end + 1]
    if not MIN_PANEL_LINES <= len(panel) <= MAX_PANEL_LINES or not panel[1].startswith(
        "╭─ Assessment "
    ):
        raise ValueError("Unrecognized Rich assessment panel")
    height = 32 + len(panel) * 23
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 864 {height}">',
        "<title>QuReddy CLI assessment</title>",
        '<rect width="100%" height="100%" rx="14" fill="#101b2a"/>',
        '<g font-family="Menlo,DejaVu Sans Mono,monospace" font-size="17" xml:space="preserve">',
    ]
    for i, line in enumerate(panel):
        color = "#86eadd" if "QuScore" in line or "█" in line else "#e0eaf4"
        svg.append(f'<text x="22" y="{33 + i * 23}" fill="{color}">{escape(line)}</text>')
    return ("\n".join([*svg, "</g></svg>"]) + "\n").encode()


def chart(rows: list[Example]) -> bytes:
    """One shared figure for both Markdown reading widths."""
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 336">',
        "<title>How the TLS group policy changes QuScore</title>",
        "<desc>"
        + escape(". ".join(f"{LABELS[r.policy]}, X25519 {r.control}, {r.grade}" for r in rows))
        + "</desc>",
        '<rect width="920" height="336" rx="18" fill="#0e1b2b"/>',
        '<g font-family="Inter,Arial,sans-serif" fill="#eef4fb">',
        '<text x="28" y="44" font-size="26" font-weight="bold">One TLS listener, three group policies</text>',
        f'<text x="892" y="42" font-size="17" fill="#b8cbe0" text-anchor="end">QuReddy {escape(rows[0].version)}</text>',
        '<g font-size="16" font-weight="bold" fill="#9db6ce">',
        '<text x="28" y="87">Policy and selected group</text>',
        '<text x="314" y="87">X25519 alone</text>',
        f'<text x="500" y="87">QuScore · {QUSCORE_MIN} to {QUSCORE_MAX}</text></g>',
    ]
    for i, (r, color) in enumerate(zip(rows, ("#ffcc78", "#83caff", "#71e6ca"), strict=True)):
        width = 256 * (r.score - QUSCORE_MIN) / (QUSCORE_MAX - QUSCORE_MIN)
        svg.extend(
            [
                f'<g transform="translate(0 {99 + 76 * i})">',
                '<path d="M28 0H892" stroke="#304158"/>',
                f'<text x="28" y="30" font-size="21" font-weight="bold">{LABELS[r.policy]}</text>',
                f'<text x="28" y="55" font-family="monospace" font-size="17" fill="#bad0e5">{escape(r.group)}</text>',
                f'<text x="314" y="45" fill="{color}" font-size="21">{escape(r.control)}</text>',
                '<rect x="500" y="31" width="256" height="14" rx="7" fill="#2b4057"/>',
                f'<rect x="500" y="31" width="{width:.1f}" height="14" rx="7" fill="{color}"/>',
                f'<text x="892" y="47" text-anchor="end" font-size="26" font-weight="bold" fill="{color}">{escape(r.grade)}</text></g>',
            ]
        )
    return ("\n".join([*svg, "</g></svg>"]) + "\n").encode()


def comparison(rows: list[Example], root: str) -> str:
    """Link each score to the reports from its own run."""
    a, b, _ = rows
    path = root + "samples/tls/policy"
    lines = [
        "**Would a client offering only X25519 still connect?** The first two scans",
        f"both negotiated `{a.group}`. Refusing the X25519-only client",
        f"changed the score from **{a.grade}** to **{b.grade}**.",
        "",
        f"[![TLS key exchange and the X25519 control for each policy.]({path}/comparison.svg)]({path}/comparison.svg)",
        "",
        "| Listener policy | X25519 alone | QuScore and PDF | Inspect this scan |",
        "| --- | --- | ---: | --- |",
    ]
    for r in rows:
        base = f"{path}/{r.policy}"
        lines.append(
            f"| {LABELS[r.policy]} | {r.control} | [**{r.grade}**]({base}.pdf) | "
            f"[CLI]({base}.svg) · [Page 1]({base}.png) · [CBOM]({base}.cdx.json) · [Nuclei]({base}.nuclei.jsonl) · [HTML]({base}.html) |"
        )
    lines += [
        "",
        f"[Recorded {a.completed_at[:10]} UTC]({path}/captures.json) with QuReddy {a.version}.",
        f"All three scans used the same listener, {a.signature} certificate and {a.cipher} cipher.",
        "The hybrid scores use the primary session. The pure ML-KEM score uses an alternate probe.",
    ]
    return "\n".join(lines)


def arithmetic(rows: list[Example]) -> str:
    """Show the recorded signed factors and the effect of each ceiling."""
    a, b, c = rows
    lines = [
        "| TLS lab | Signed contributions | Raw | Ceiling | QuScore |",
        "| --- | --- | ---: | ---: | ---: |",
    ]
    for r in rows:
        contributions = " ".join(f"{'+' if n >= 0 else '-'} {abs(n)}" for n in r.points.values())
        lines.append(
            f"| {LABELS[r.policy]} | {QUSCORE_MIN} {contributions} | {r.raw} | {r.ceiling} | **{r.grade}** |"
        )
    lines += [
        "",
        f"With hybrid preferred, the listener accepted X25519 alone (`{a.control_ref}`).",
        f"That cost **{abs(a.points['exposure'])} points**. The fallback ceiling reduced",
        f"the raw score of **{a.raw}** to **{a.grade}**.",
        f"Both hybrid runs earned **{b.points['pq_kex']} points** for key exchange.",
        f"The {c.group} exchange earned **{c.points['pq_kex']}**.",
    ]
    return "\n".join(lines)


def pages(rows: list[Example]) -> dict[str, tuple[str, str]]:
    """Map each owned block to one page and its Markdown."""
    a, b, c = rows
    base = "../samples/tls/policy"
    return {
        "overview": ("README.md", comparison(rows, "docs/")),
        "scores": (
            "docs/reports/quscore.md",
            f"""**What happens when the ceiling binds?** In the [three-policy lab](../masterclasses/tls-security.md#6-from-post-quantum-support-to-enforcement),
the two hybrid runs had the same exchange, protocol, cipher and leaf issuer.

{arithmetic(rows)}

[![CLI showing the {a.grade} assessment with X25519 accepted.]({base}/optional.svg)]({base}/optional.pdf)""",
        ),
        "lab": (
            "docs/masterclasses/tls-security.md",
            comparison(rows, "../") + "\n\n" + arithmetic(rows),
        ),
        "trace": (
            "docs/masterclasses/tls-security.md",
            f"""[![First page of the {c.group} report, {c.grade}.]({base}/pure.png)]({base}/pure.pdf)

1. **Exchange · `{c.exchange_ref}`.** The TLS 1.3 handshake used {c.group} for key
   establishment, {c.cipher} for records and {c.signature} for authentication.
2. **Control · `{c.control_ref}`.** The listener rejected the X25519-only client.
   A timeout would leave that question open.
3. **Certificate · `{c.leaf_ref}`.** The scanner verified the local certificate
   for `localhost`. Compare its SHA-256 fingerprint across the three PDFs.""",
        ),
        "exports": (
            "docs/reports/sample-output.md",
            f"""[![The hybrid-required CLI assessment scored {b.grade}.]({base}/required.svg)]({base}/required.pdf)

[CLI]({base}/required.svg) · [PDF page one]({base}/required.png) · [HTML]({base}/required.html) · [CBOM for Kryptonite]({base}/required.cdx.json) · [Nuclei for DefectDojo]({base}/required.nuclei.jsonl)

QuReddy {b.version} recorded **{b.findings} findings** in this hybrid-required run.
[Compare all three policies](../masterclasses/tls-security.md#6-from-post-quantum-support-to-enforcement).""",
        ),
    }
