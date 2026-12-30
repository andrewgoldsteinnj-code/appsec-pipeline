"""The page's "move the line" controls, checked against what the page says they do.

These controls exist only on the page. The real gates have no such options, so the parity tests cannot
cover them, and a deliberate-edit run (scripts/mutate_web_copy.py) showed that: removing CRITICAL from the
Semgrep "top" group, or ignoring the "middle" line, passed every test.

So each control is checked here against a small model written from the wording on the page, one finding at
a time, over every combination of the controls. The models do not share code with web/gates.js.
"""
from __future__ import annotations

import itertools
import json
from pathlib import Path

import pytest

import web_support as ws

needs_node = pytest.mark.skipif(ws.NODE is None, reason="node is not installed (CI fails a test for that, see test_web_page.py)")


# ---- one finding per report -----------------------------------------------------------------------------

def osv_report(severity, fixed: bool) -> str:
    vuln = {"id": "SAMPLE-1", "database_specific": {"severity": severity} if severity else {}}
    if fixed:
        vuln["affected"] = [{"package": {"name": "sample-lib"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]
    entry = {"package": {"name": "sample-lib", "version": "1.0.0"}, "vulnerabilities": [vuln]}
    return json.dumps({"results": [{"packages": [entry]}]})


def semgrep_report(severity) -> str:
    result = {"check_id": "sample.rules.x", "path": "a.py", "start": {"line": 1}, "end": {"line": 1}, "extra": {"severity": severity, "message": "m"}}
    return json.dumps({"results": [result], "errors": []})


def zap_report(risk, confidence) -> str:
    alert = {"alert": "Sample alert", "pluginid": "1", "riskcode": risk, "confidence": confidence, "instances": [], "count": "1"}
    return json.dumps({"site": [{"@name": "http://localhost:8080", "alerts": [alert]}]})


def blocked(answer: dict) -> bool:
    return "block" in answer["kinds"]


# ---- the models, from the page's wording ------------------------------------------------------------------

OSV_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def osv_model(severity, fixed, line, unknown_blocks, need_fix) -> bool:
    """"Block from this severity up", "A finding with no readable severity blocks", "Block only when a fixed release exists"."""
    if need_fix and not fixed:
        return False
    if severity is None:
        return unknown_blocks
    return OSV_RANK[severity] >= OSV_RANK[line]


SEMGREP_TOP = {"ERROR", "HIGH", "CRITICAL"}
SEMGREP_MIDDLE = {"WARNING", "MEDIUM"}
SEMGREP_LOW = {"INFO", "LOW"}


def semgrep_model(severity: str, line, unknown_blocks) -> bool:
    """"ERROR, HIGH and CRITICAL", "Also WARNING and MEDIUM", "Also INFO and LOW", "A severity the gate does not know blocks"."""
    sev = severity.upper()  # the gate upper-cases and does not strip, so " Warning " is a severity it does not know
    if sev in SEMGREP_TOP:
        return True
    if sev in SEMGREP_MIDDLE:
        return line in ("middle", "low")
    if sev in SEMGREP_LOW:
        return line == "low"
    return unknown_blocks


def zap_model(risk: str, confidence: str, line: str, false_positives_count: bool) -> bool:
    """"Block from this risk up", "Alerts ZAP marked as false positives count too". A risk code ZAP does not define
    blocks, as in DECISIONS D10."""
    if confidence == "0" and not false_positives_count:
        return False
    if risk not in ("0", "1", "2", "3"):
        return True
    return int(risk) >= int(line)


# ---- the grids --------------------------------------------------------------------------------------------

OSV_CASES = [(sev, fixed) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", None) for fixed in (True, False)]
SEMGREP_SEVERITIES = ["ERROR", "HIGH", "CRITICAL", "WARNING", "MEDIUM", "INFO", "LOW", "error", " Warning ", "EXPERIMENT", ""]
ZAP_CASES = [(risk, conf) for risk in ("3", "2", "1", "0", "9") for conf in ("2", "0")]


@needs_node
def test_osv_controls_do_what_the_page_says():
    texts = [osv_report(sev, fixed) for sev, fixed in OSV_CASES]
    for line, unknown_blocks, need_fix in itertools.product(("CRITICAL", "HIGH", "MEDIUM", "LOW"), (True, False), (True, False)):
        opts = {"blockFrom": line, "unknownBlocks": unknown_blocks, "needFix": need_fix}
        for (sev, fixed), answer in zip(OSV_CASES, ws.run_js("osv", texts, opts)):
            assert blocked(answer) == osv_model(sev, fixed, line, unknown_blocks, need_fix), (sev, fixed, opts)
            assert answer["exit"] == (1 if blocked(answer) else 0), (sev, fixed, opts)


@needs_node
def test_semgrep_controls_do_what_the_page_says():
    texts = [semgrep_report(sev) for sev in SEMGREP_SEVERITIES]
    for line, unknown_blocks in itertools.product(("top", "middle", "low"), (True, False)):
        opts = {"blockFrom": line, "unknownBlocks": unknown_blocks}
        for sev, answer in zip(SEMGREP_SEVERITIES, ws.run_js("semgrep", texts, opts)):
            assert blocked(answer) == semgrep_model(sev, line, unknown_blocks), (sev, opts)
            assert answer["exit"] == (1 if blocked(answer) else 0), (sev, opts)


@needs_node
def test_zap_controls_do_what_the_page_says():
    texts = [zap_report(risk, conf) for risk, conf in ZAP_CASES]
    for line, false_positives_count in itertools.product(("3", "2", "1", "0"), (True, False)):
        opts = {"blockFrom": line, "falsePositivesCount": false_positives_count}
        for (risk, conf), answer in zip(ZAP_CASES, ws.run_js("zap", texts, opts)):
            assert blocked(answer) == zap_model(risk, conf, line, false_positives_count), (risk, conf, opts)
            assert answer["exit"] == (1 if blocked(answer) else 0), (risk, conf, opts)


@needs_node
def test_zap_with_no_scanned_site_blocks_only_while_the_switch_says_so():
    text = json.dumps({"site": []})
    for blocks in (True, False):
        (answer,) = ws.run_js("zap", [text], {"noSiteBlocks": blocks})
        assert answer["exit"] == (1 if blocks else 0), blocks


# ---- the one-finding reports are real reports, not something only the copy accepts ------------------------

@needs_node
def test_the_one_finding_reports_read_the_same_in_python_at_todays_line(tmp_path: Path):
    for gate, texts in (
        ("osv", [osv_report(sev, fixed) for sev, fixed in OSV_CASES]),
        ("semgrep", [semgrep_report(sev) for sev in SEMGREP_SEVERITIES]),
        ("zap", [zap_report(risk, conf) for risk, conf in ZAP_CASES] + [json.dumps({"site": []})]),
    ):
        assert ws.differences(gate, texts, ws.run_js(gate, texts), tmp_path) == []
