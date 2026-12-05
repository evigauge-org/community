"""Render an Advisory into the Markdown used for proposal issues and published discussion posts.

Noise/urgency policy: KEV (known-exploited) advisories get a prominent banner; everything else is
plain. The Evigauge funnel is exactly one quiet italic footer line (FUNNEL_MARKER) — minimal by
design, per the community's "weave nudges in gradually" decision.
"""
from __future__ import annotations

from .model import Advisory

FUNNEL_MARKER = "Monitoring AI systems in production?"
_FUNNEL = (
    f"> 🔎 *{FUNNEL_MARKER} See how teams trace, audit, and catch issues like this with "
    "[Evigauge](https://evigauge.ai) — or read the [developer docs](https://www.evigauge.com/docs).*"
)


def _severity_bits(a: Advisory) -> str:
    bits = []
    if a.kev:
        bits.append("⚠️ KEV")
    if a.severity:
        bits.append(a.severity.upper())
    # Always state the CVSS so a missing score reads as "n/a", never the literal "None".
    bits.append(f"CVSS {a.cvss}" if a.cvss is not None else "CVSS n/a")
    return " · ".join(bits)


def render_title(a: Advisory) -> str:
    summary = (a.summary or "").strip()
    if len(summary) > 90:
        summary = summary[:87].rstrip() + "…"
    tail = []
    if a.cvss is not None:
        tail.append(f"CVSS {a.cvss}")
    if a.kev:
        tail.append("KEV")
    suffix = f" ({', '.join(tail)})" if tail else ""
    return f"[Advisory] {a.id} — {summary}{suffix}"


def render_body(a: Advisory) -> str:
    lines: list[str] = []
    if a.kev:
        lines.append("> ⚠️ **Known exploited** — listed in the CISA KEV catalog. Patch urgently.")
        lines.append("")
    lines.append(f"**Severity:** {_severity_bits(a)}")
    if a.identifiers:
        ids = ", ".join(f"`{v}`" for v in a.identifiers.values())
        lines.append(f"**Identifiers:** {ids}")
    lines.append("")

    lines.append("**Affected packages / systems:**")
    if a.packages:
        for eco, name, rng in a.packages:
            label = f"`{eco}:{name}`" if eco else f"`{name}`"
            lines.append(f"- {label} {rng}".rstrip())
    else:
        lines.append("- See references")
    lines.append("")

    if a.summary:
        lines.append("**Summary**")
        lines.append("")
        lines.append(a.summary)
        lines.append("")
    if a.details and a.details.strip() and a.details.strip() != a.summary.strip():
        lines.append(a.details.strip())
        lines.append("")

    lines.append("**References**")
    for ref in (a.references or ["_none provided_"]):
        lines.append(f"- {ref}")
    lines.append("")
    lines.append(_FUNNEL)
    return "\n".join(lines)
