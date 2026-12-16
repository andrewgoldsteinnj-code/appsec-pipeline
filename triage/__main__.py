"""python -m triage measure LABELLED.json --answers ANSWERS.json [--max-unsafe 0]"""
from __future__ import annotations

import argparse
import json
import sys

from triage.measure import measure
from triage.models import ScriptedModel


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="triage")
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("measure")
    m.add_argument("labelled")
    m.add_argument("--answers", required=True, help="scripted model answers: {finding id: verdict}")
    m.add_argument("--max-unsafe", type=int, default=0)
    args = ap.parse_args(argv)
    with open(args.labelled, encoding="utf-8") as fh:
        findings = json.load(fh)["findings"]
    with open(args.answers, encoding="utf-8") as fh:
        answers = json.load(fh)
    result = measure(findings, ScriptedModel(answers))
    print(json.dumps(result, indent=2))
    unsafe = len(result["unsafe_dismissals"])
    if unsafe > args.max_unsafe:
        print(f"FAIL: {unsafe} real finding(s) dismissed as false positive (limit {args.max_unsafe})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
