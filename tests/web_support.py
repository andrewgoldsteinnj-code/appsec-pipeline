"""Shared helpers for the tests of the browser page (web/). Not a test file.

The page runs a JavaScript copy of the three gate scripts. These helpers run the real Python gates
in this process, run the copy with node, and make the reports the two are compared on.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import random
import shutil
import subprocess
from pathlib import Path

from gates import osv_gate, semgrep_gate, zap_gate

ROOT = Path(__file__).resolve().parent.parent
# scripts/mutate_web_copy.py points this at a copy with a deliberate edit in it.
WEB = Path(os.environ.get("APPSEC_WEB_DIR") or ROOT / "web")
NODE = shutil.which("node")
GATES = {"osv": osv_gate, "semgrep": semgrep_gate, "zap": zap_gate}
FAIL_PREFIX = {
    "osv": "FAIL: could not read OSV report:",
    "semgrep": "FAIL: could not read Semgrep report:",
    "zap": "FAIL: could not read ZAP report:",
}


# The jobs that fail in each situation. A job that is skipped or never blocks is not in the list.
FAILED_JOBS = {
    "clean": [],
    "old-dependency": ["deps"],
    "risky-code": ["sast"],
    "warnings-only": [],
    "web-alert": ["dast"],
    "unknown-severity": ["deps", "sast"],
    "scanner-broke": ["deps", "sast"],
    "everything": ["secrets", "deps", "sast", "dast"],
}


def run_python(gate: str, text: str, workdir: Path) -> dict:
    """What the real gate script prints and returns for a report with this text."""
    path = workdir / "report.json"
    path.write_text(text, encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    crashed = False
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = GATES[gate].main([str(path)])
        except Exception:  # a gate that crashes ends the step with exit 1
            code, crashed = 1, True
    return {"exit": code, "out": out.getvalue(), "err": err.getvalue(), "crashed": crashed}


def run_js(gate: str, texts: list, opts: dict | None = None) -> list[dict]:
    """What the page's copy answers for each text, in one node run. gate may also be "pipeline"."""
    job = {"gate": gate, "cases": texts, "opts": opts or {}}
    done = subprocess.run([NODE, str(WEB / "parity-check.js")], input=json.dumps(job), capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


def js_today() -> dict:
    """The line the page's copy uses when it is given no options."""
    code = "process.stdout.write(JSON.stringify(require(process.argv[1]).TODAY))"
    done = subprocess.run([NODE, "-e", code, str(WEB / "gates.js")], capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


def printed(answer: dict) -> str:
    """The JavaScript answer as the text a script would have printed to stdout."""
    return "".join(line + "\n" for line in answer["out"])


def differences(gate: str, texts: list[str], js: list[dict], workdir: Path) -> list[str]:
    """Where the page's copy and the Python gate disagree. Empty means they agree on every text."""
    bad = []
    for text, mine in zip(texts, js):
        theirs = run_python(gate, text, workdir)
        problem = None
        if theirs["exit"] != mine["exit"]:
            problem = f"exit {theirs['exit']} in Python, {mine['exit']} in the copy"
        elif theirs["crashed"] != mine["crashed"]:
            problem = f"crashed {theirs['crashed']} in Python, {mine['crashed']} in the copy"
        elif theirs["out"] != printed(mine):
            problem = f"printed {theirs['out']!r} in Python, {printed(mine)!r} in the copy"
        elif theirs["crashed"]:
            pass  # Python ends with a traceback here and the page says so in its own words
        elif theirs["err"].startswith(FAIL_PREFIX[gate]):
            # The reason after the prefix is the JSON library's own wording, which differs between the two.
            if len(mine["err"]) != 1 or not mine["err"][0].startswith(FAIL_PREFIX[gate]):
                problem = f"error text {theirs['err']!r} in Python, {mine['err']!r} in the copy"
        elif theirs["err"] != "".join(line + "\n" for line in mine["err"]):
            problem = f"error text {theirs['err']!r} in Python, {mine['err']!r} in the copy"
        if problem:
            bad.append(f"{problem}: {text[:300]}")
    return bad


# ---- reports to compare on -----------------------------------------------------------------------
#
# Each maker builds one report as Python data. `scale` sets how often it plants a value of the wrong
# type: 0 gives reports of the right shape only (the gates then show blocking and reporting), 1 gives
# a hostile mix (the gates then fail closed or crash, and the copy has to do the same).

JUNK = [None, True, False, 0, 3, -2, 2.5, "", "text", "a'b", ["x", "y"], [], {}, {"k": 1}, [None], [[1]], "\u00e9\u00fc",
        ["\u00e9\u00a0\u2003\x85\u200b\ufeff\x1f\x7f", {"k\u00a0": "it's", "q": 'say "hi" it\'s'}, "a\tb\n\\c"]]
SIMPLE = [None, True, False, 0, 3, -2, 2.5, "", "text", "a'b", "\u00e9\u00fc", "x y", "a.b.c"]
# Spaces and control characters that Python's strip() removes and JavaScript's trim() does not, and the reverse.
ODD_SPACE = ["\u0085", "\x1f", "\x1c", "\u00a0", "\u2003", "\u3000", "\ufeff", "\u180e", "\u200b"]


def pick(rng: random.Random, options):
    """One option, as a fresh copy. The pools hold lists and dicts, and a value that is shared between cases
    can be changed by one case and then show up changed in the next, or be put inside itself."""
    return copy.deepcopy(options[rng.randrange(len(options))])


def maybe(rng: random.Random, p: float) -> bool:
    return rng.random() < p


class Mood:
    """Random choices with one knob for how often a value has the wrong type."""

    def __init__(self, rng: random.Random, scale: float):
        self.rng, self.scale = rng, scale

    def bad(self, p: float) -> bool:
        return self.rng.random() < p * self.scale

    def junk_or(self, value, p: float = 0.08):
        return pick(self.rng, JUNK) if self.bad(p) else value


def osv_report(mood: Mood) -> object:
    rng = mood.rng
    names = ["sample-lib", "Sample_Lib", "sample.lib", "SAMPLE--lib", "other-lib", "caf\u00e9", "lib2"]
    # The last two sort differently by UTF-16 unit and by code point.
    ids = [f"V{i}" for i in range(1, 7)] + ["\uff5e1", "\U0001f6001"]
    aliases = ids + ["CVE-1", "CVE-2", "GHSA-1", "GHSA-2", "PYSEC-9"]
    severities = ["LOW", "MEDIUM", "MODERATE", "HIGH", "CRITICAL", "high", " High ", "moderate", "", None, 7, "UNKNOWN", "weird", True,
                  "\u0085HIGH", "\u2003medium", "\ufeffHIGH", "\x1fCRITICAL", "low\u3000", "\u00a0Moderate"]
    scores = ["9.8", "9", "7.0", "7.5", "6.9", "4.0", "3.9", "0.1", "0", "abc", None, 7.5, 9, 1, " 8 ", "1e1", "7_5", "inf", "-inf", "nan",
              "+5", ".5", "5.", True, False, [], "0x10", "1__0", "", "9.0", "8.999", "6.99", "\u00a07", "7\u2003", "\ufeff7", "\u0661"]
    fixed_versions = ["1.0.1", "2.3", "0", "", 5, None, "1.0.1"]
    range_types = ["ECOSYSTEM", "SEMVER", "GIT", "ecosystem", None, "", 3, "ECOSYSTEM", "SEMVER"]

    def affected_for(name):
        out = []
        for _ in range(rng.randrange(0, 3)):
            pname = name if maybe(rng, 0.75) else pick(rng, names)
            events = [{"introduced": "0"}]
            for _ in range(rng.randrange(0, 3)):
                kind = rng.randrange(6)
                if kind <= 2:
                    events.append({"fixed": pick(rng, fixed_versions)})
                elif kind == 3:
                    events.append({"last_affected": "1.0.0"})
                elif kind == 4 and mood.bad(0.3):
                    events.append(pick(rng, ["fixed", "not-it", 5, None, ["fixed"], []]))
                else:
                    events.append({"introduced": "0.5"})
            ranges = [{"type": pick(rng, range_types), "events": events}]
            if mood.bad(0.1):
                ranges.append(pick(rng, JUNK))
            out.append({"package": {"name": pname, "ecosystem": "PyPI"}, "ranges": ranges})
        if mood.bad(0.05):
            out.append(pick(rng, JUNK))
        return out

    def vuln_for(name):
        v = {"id": pick(rng, ids)}
        if maybe(rng, 0.7):
            v["aliases"] = [pick(rng, aliases) for _ in range(rng.randrange(0, 4))]
        if maybe(rng, 0.85):
            v["affected"] = affected_for(name)
        if maybe(rng, 0.6):
            v["database_specific"] = {"severity": pick(rng, severities)}
        elif mood.bad(0.1):
            v["database_specific"] = pick(rng, JUNK)
        if maybe(rng, 0.03):
            del v["id"]
        if maybe(rng, 0.03):
            v["id"] = pick(rng, [3, None, "id with space", "caf\u00e9-1"])
        return v

    def package_entry():
        name = pick(rng, names) if maybe(rng, 0.97) else pick(rng, SIMPLE)
        pkg = {"name": name, "version": mood.junk_or(pick(rng, ["1.0.0", "2.19.0", "0.1", "10"]), 0.05)}
        entry = {"package": pkg}
        vulns = [vuln_for(name) for _ in range(rng.randrange(0, 5))]
        if maybe(rng, 0.9):
            entry["vulnerabilities"] = vulns
        if maybe(rng, 0.6):
            groups = []
            for _ in range(rng.randrange(0, 3)):
                members = [pick(rng, ids + ["nope"]) for _ in range(rng.randrange(0, 3))]
                groups.append({"ids": members, "max_severity": pick(rng, scores)})
            entry["groups"] = groups
        if mood.bad(0.04):
            entry["groups"] = pick(rng, JUNK)
        if mood.bad(0.03):
            entry["vulnerabilities"] = pick(rng, JUNK)
        if mood.bad(0.03):
            entry["package"] = pick(rng, JUNK)
        return entry

    def result_entry():
        packages = [package_entry() for _ in range(rng.randrange(0, 4))]
        entry = {"source": {"path": "/sample/lock", "type": "lockfile"}, "packages": packages}
        if mood.bad(0.04):
            entry["packages"] = pick(rng, JUNK)
        return entry

    if mood.bad(0.02):
        return pick(rng, JUNK)
    if mood.bad(0.03):
        return {"results": pick(rng, JUNK)}
    if mood.bad(0.01):
        return {"other": []}
    results = [result_entry() for _ in range(rng.randrange(0, 3))]
    if mood.bad(0.03):
        results.append(pick(rng, JUNK))
    return {"results": results}


def semgrep_report(mood: Mood) -> object:
    rng = mood.rng
    severities = ["ERROR", "WARNING", "INFO", "HIGH", "MEDIUM", "LOW", "CRITICAL", "error", "Warning", " ERROR", "", None, 5, "EXPERIMENT", "info",
                  "\u0085error", "\u2003Warning", "\ufeffINFO", "\u00a0high", "ss", "\u00df", "\u0131nfo", "\ufb01x"]
    rules = ["sample.rules.a.b", "a.b.c.d", "plain", "trailing.", ".leading", "caf\u00e9.rule", None, 12, "x y.z w", "", ".", "a..b"]
    paths = ["app/main.py", "static/render.js", "", None, 7, "caf\u00e9/\u00fc.py", "a b/c'd.py"]

    def result():
        extra = {"severity": pick(rng, severities), "message": "m"}
        r = {"check_id": pick(rng, rules), "path": pick(rng, paths), "start": {"line": pick(rng, [1, 42, 0, None, "7", 2.5, True]), "col": 1}, "extra": extra}
        if maybe(rng, 0.05):
            del r["check_id"]
        if maybe(rng, 0.05):
            del r["path"]
        if mood.bad(0.05):
            r["start"] = pick(rng, JUNK)
        if maybe(rng, 0.05):
            del r["start"]
        if mood.bad(0.05):
            r["extra"] = pick(rng, JUNK)
        if maybe(rng, 0.04):
            del r["extra"]
        return r

    def error_entry():
        kind = rng.randrange(6)
        if kind == 0:
            return {"level": "error", "message": pick(rng, ["boom", "caf\u00e9", None, 3])}
        if kind == 1:
            return {"level": "warn", "message": "just a warning"}
        if kind == 2:
            return {"message": "no level"}
        if kind == 3:
            return {"level": pick(rng, ["ERROR", "error ", None, 5]), "message": "odd level"}
        return pick(rng, JUNK)

    if mood.bad(0.02):
        return pick(rng, JUNK)
    if mood.bad(0.04):
        return {"results": pick(rng, JUNK)}
    if mood.bad(0.01):
        return {"errors": []}
    report = {"version": "1.188.0", "results": [result() for _ in range(rng.randrange(0, 6))]}
    if maybe(rng, 0.9):
        report["errors"] = [error_entry() for _ in range(rng.randrange(0, 3))] if maybe(rng, 0.2) else []
    if mood.bad(0.05):
        report["errors"] = pick(rng, JUNK)
    if mood.bad(0.03):
        report["results"].append(pick(rng, JUNK))
    return report


def zap_report(mood: Mood) -> object:
    rng = mood.rng
    risks = ["0", "1", "2", "3", "3", "3", "", 3, 2, None, "x", "3.0", "03", True, "4", "-1"]
    confidences = ["0", "1", "2", "3", "4", "", 0, 3, None, "x", False, "2", "3"]
    names = ["PII Disclosure", "Missing Header", "caf\u00e9 alert", "", None, 5, "a'b"]
    uris = ["http://localhost:8080/", "http://localhost:8080/a b", "", None, 4, "http://127.0.0.1/\u00e9"]

    def alert():
        a = {"pluginid": pick(rng, ["10020", "10062", 7, None, ""]), "riskcode": pick(rng, risks), "confidence": pick(rng, confidences), "count": pick(rng, ["1", "12", 3, None, ""])}
        label = rng.randrange(4)
        if label == 0:
            a["name"] = pick(rng, names)
        elif label == 1:
            a["alert"] = pick(rng, names)
        elif label == 2:
            a["name"] = pick(rng, names)
            a["alert"] = pick(rng, names)
        if maybe(rng, 0.8):
            a["instances"] = [{"uri": pick(rng, uris), "method": pick(rng, ["GET", "POST", "", None, 3])} for _ in range(rng.randrange(0, 3))]
            if mood.bad(0.1):
                a["instances"].insert(0, pick(rng, JUNK))
        elif mood.bad(0.25):
            a["instances"] = pick(rng, JUNK)
        for key in ("riskcode", "confidence", "count", "pluginid"):
            if maybe(rng, 0.04):
                a.pop(key, None)
        return a

    def site():
        s = {"@name": pick(rng, ["http://localhost:8080", "", None, 9, "http://127.0.0.1:3000"])}
        if maybe(rng, 0.97):
            s["alerts"] = [alert() if not mood.bad(0.04) else pick(rng, JUNK) for _ in range(rng.randrange(0, 5))]
        if mood.bad(0.03):
            s["alerts"] = pick(rng, JUNK)
        if maybe(rng, 0.02):
            s.pop("@name", None)
        return s

    if mood.bad(0.02):
        return pick(rng, JUNK)
    if mood.bad(0.03):
        return {"site": pick(rng, JUNK)}
    if mood.bad(0.01):
        return {"alerts": []}
    sites = [site() for _ in range(rng.randrange(0, 3))]
    if mood.bad(0.03):
        sites.append(pick(rng, JUNK))
    return {"@programName": "ZAP", "site": sites}


MAKERS = {"osv": osv_report, "semgrep": semgrep_report, "zap": zap_report}


def make_texts(gate: str, count: int, seed: int, scale: float = 1.0) -> list[str]:
    """`count` report texts for one gate. Same seed and scale give the same texts."""
    rng = random.Random(seed)
    mood = Mood(rng, scale)
    texts = []
    for _ in range(count):
        report = MAKERS[gate](mood)
        texts.append(json.dumps(report, ensure_ascii=maybe(rng, 0.5)))
    return texts
