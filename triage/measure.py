"""Compare model verdicts with hand labels. The number that matters most is unsafe_dismissals."""
from __future__ import annotations

from triage import VERDICTS
from triage.models import Model, parse_verdict
from triage.prompt import build


def ratio(num: int, den: int):
    return None if den == 0 else round(num / den, 3)


def measure(findings: list[dict], model: Model) -> dict:
    confusion = {a: {p: 0 for p in VERDICTS} for a in VERDICTS}
    unsafe = []
    for f in findings:
        verdict, _ = parse_verdict(model.complete(build(f), f["id"]))
        confusion[f["label"]][verdict] += 1
        if f["label"] == "fix" and verdict == "false_positive":
            unsafe.append(f["id"])
    per = {}
    for v in VERDICTS:
        predicted = sum(confusion[a][v] for a in VERDICTS)
        actual = sum(confusion[v].values())
        per[v] = {"precision": ratio(confusion[v][v], predicted), "recall": ratio(confusion[v][v], actual),
                  "predicted": predicted, "actual": actual}
    total = len(findings)
    return {"total": total, "confusion": confusion, "per_verdict": per,
            "unsafe_dismissals": unsafe,
            "needs_human_rate": ratio(sum(confusion[a]["needs_human"] for a in VERDICTS), total),
            "agreement": ratio(sum(confusion[v][v] for v in VERDICTS), total)}
