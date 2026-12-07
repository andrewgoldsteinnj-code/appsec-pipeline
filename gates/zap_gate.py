"""CI threshold for an OWASP ZAP baseline scan (appsec-pipeline DECISIONS D10).

Usage: python3 zap_gate.py zap.json

Reads the JSON report from `zap-baseline.py -J`.
- block (exit 1): any High-risk alert (riskcode 3), or a risk code it doesn't
  know; also a report with no scanned site, because then nothing was tested;
- report only (exit 0): Medium, Low and Informational alerts, and any alert
  ZAP itself marks as a false positive (confidence 0);
- exit 2: the report is missing or malformed. Fail closed. Stdlib only.
"""
from __future__ import annotations

import json
import sys

RISK = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH"}
BLOCKING_RISK = {"3"}
FALSE_POSITIVE = "0"  # ZAP's confidence scale: 0 false positive, 1 low, 2 medium, 3 high, 4 confirmed


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: zap_gate.py ZAP_JSON", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as fh:
            report = json.load(fh)
        if not isinstance(report, dict) or not isinstance(report.get("site"), list):
            raise ValueError("unexpected report shape")
        sites = report["site"]
        if not all(isinstance(s, dict) and isinstance(s.get("alerts", []), list) for s in sites):
            raise ValueError("unexpected site shape")
    except Exception as exc:
        print(f"FAIL: could not read ZAP report: {exc}", file=sys.stderr)
        return 2

    if not sites:
        print("BLOCK  ZAP reported no sites, so the target was never scanned.")
        return 1

    blocking = reported = 0
    for site in sites:
        for alert in site.get("alerts", []):
            if not isinstance(alert, dict):
                alert = {}
            risk = str(alert.get("riskcode", ""))
            confidence = str(alert.get("confidence", ""))
            name = alert.get("name") or alert.get("alert") or "?"
            instances = alert.get("instances") or [{}]
            first = instances[0] if isinstance(instances[0], dict) else {}
            where = f"{first.get('method', '')} {first.get('uri', site.get('@name', '?'))}".strip()
            line = f"{RISK.get(risk, 'UNKNOWN')} [{alert.get('pluginid', '?')}] {name} x{alert.get('count', '?')} {where}"
            if confidence == FALSE_POSITIVE:
                reported += 1
                print(f"REPORT {line} (ZAP marked it a false positive)")
            elif risk in BLOCKING_RISK or risk not in RISK:
                blocking += 1
                print(f"BLOCK  {line}")
            else:
                reported += 1
                print(f"REPORT {line}")
    if blocking:
        print(f"{blocking} blocking ZAP alert(s). Fix them before merging.")
        return 1
    print("No blocking ZAP alerts." if not reported else f"{reported} non-blocking alert(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
