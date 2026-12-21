"""Renders a trust-boundary delta section for THREAT_MODEL.md."""

from __future__ import annotations

from .schemas import ThreatModelChange


def render_delta(changes: list[ThreatModelChange]) -> str:
    """Return a Markdown section describing trust-boundary changes."""
    if not changes:
        return "## Trust boundary changes\n\nNo changes detected.\n"
    lines = ["## Trust boundary changes", ""]
    for c in changes:
        lines.append(f"- **{c.boundary}** ({c.change}): {c.summary or ''} [{', '.join(c.finding_ids)}]")
    return "\n".join(lines) + "\n"
