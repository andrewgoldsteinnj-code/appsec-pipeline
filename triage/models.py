"""Model side. Real model clients are not here (they need an API key and Andrew's go-ahead)."""
from __future__ import annotations

import json
from typing import Protocol

from triage import VERDICTS


class Model(Protocol):
    def complete(self, prompt: str, finding_id: str) -> str: ...


class ScriptedModel:
    """Answers from a fixed table. Anything missing gets needs_human."""

    def __init__(self, answers: dict[str, str]):
        self.answers = answers

    def complete(self, prompt: str, finding_id: str) -> str:
        verdict = self.answers.get(finding_id, "needs_human")
        return json.dumps({"verdict": verdict, "reason": "scripted answer"})


def parse_verdict(text: str) -> tuple[str, str]:
    """Strict. A reply that is not exactly the asked-for JSON becomes needs_human."""
    try:
        data = json.loads(text)
        verdict, reason = data["verdict"], data["reason"]
        if verdict in VERDICTS and isinstance(reason, str) and set(data) == {"verdict", "reason"}:
            return verdict, reason[:300]
    except (ValueError, TypeError, KeyError):
        pass
    return "needs_human", "model reply was not in the required format"
