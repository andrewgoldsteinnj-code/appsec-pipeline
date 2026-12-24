"""Render the PR comment text. Nothing is posted here: posting needs a write token."""
from __future__ import annotations

import re

MAX_COMMENT = 1200
ZWSP = chr(0x200B)  # breaks an @mention so nobody is notified
HEADINGS = {"fix": "Suggested: fix", "false_positive": "Suggested: false positive",
            "needs_human": "Suggested: needs a human"}


def safe(text: str, limit: int = 200) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text))[:limit]
    text = text.replace("`", "'").replace("@", "@" + ZWSP).replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"\[([^\]]*)\]\(", r"[\1] (", text)


def render(finding: dict, verdict: str, reason: str) -> str:
    body = (f"**{HEADINGS[verdict]}** for `{safe(finding.get('rule', 'unknown'), 80)}` "
            f"in `{safe(finding.get('path', '?'), 120)}:{safe(finding.get('line', '?'), 8)}`\n\n"
            f"{safe(reason, 300)}\n\n"
            "_This is a model's suggestion. A person decides. Nothing was dismissed automatically._")
    return body[:MAX_COMMENT]
