"""Deliberate-edit experiment on web/gates.js (DECISIONS D20).

A comparison that always agrees proves little unless it can fail. This makes one small wrong edit at a
time in a temporary copy of web/ and runs tests/test_web_parity.py and tests/test_web_options.py against
that copy. An edit the tests fail on is caught. One they pass on survived, and has to be listed in
EQUIVALENT with the reason it changes nothing a visitor can see, or it is a gap in the tests.

Before the edits it runs the same tests on an unedited copy. If those fail, nothing after means anything,
so it stops. A catch is a failed comparison, or a copy that stopped working (node exited with an error).
Any other kind of failure in the test run is reported as an error and counts against the run, so a broken
test cannot pass for a catch.

Usage: python3 scripts/mutate_web_copy.py            # run every edit (a few minutes)
       python3 scripts/mutate_web_copy.py --list     # list the edits
       python3 scripts/mutate_web_copy.py NAME ...   # run only these edits
Exits 1 if an edit survived that is not listed as equivalent, a listed one was caught, or an edit no
longer applies. The repo's own web/ is never changed. Needs node. Stdlib only.
"""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
TARGET = "gates.js"

# (name, text that must occur exactly once in gates.js, what to put there instead)
EDITS: list[tuple[str, str, str]] = [
    # OSV-Scanner gate
    ("osv-low-ranks-with-unknown", "LOW: 0, MEDIUM: 1", "LOW: -1, MEDIUM: 1"),
    ("osv-moderate-not-medium", 'if (text === "MODERATE") return "MEDIUM";', 'if (false) return "MEDIUM";'),
    ("osv-critical-needs-over-9", "if (score >= 9.0)", "if (score > 9.0)"),
    ("osv-high-needs-over-7", "if (score >= 7.0)", "if (score > 7.0)"),
    ("osv-medium-needs-over-4", "if (score >= 4.0)", "if (score > 4.0)"),
    ("osv-zero-score-is-low", "if (score > 0)", "if (score >= 0)"),
    ("osv-unreadable-score-is-low", 'if (score === null) return "UNKNOWN";', 'if (score === null) return "LOW";'),
    ("osv-git-ranges-count", 'new Set(["ECOSYSTEM", "SEMVER"])', 'new Set(["ECOSYSTEM", "SEMVER", "GIT"])'),
    ("osv-dot-kept-in-names", 'return str(name).replace(/[-_.]+/g, "-").toLowerCase();', 'return str(name).replace(/[-_]+/g, "-").toLowerCase();'),
    ("osv-names-case-sensitive", 'return str(name).replace(/[-_.]+/g, "-").toLowerCase();', 'return str(name).replace(/[-_.]+/g, "-");'),
    ("osv-alias-union-reversed", "parent.set(find(a), rb);", "parent.set(rb, find(a));"),
    ("osv-ids-unsorted", "ids: sorted(Array.from(ids.get(r))),", "ids: Array.from(ids.get(r)),"),
    ("osv-fixes-unsorted", "fixed: sorted(Array.from(fixed.get(r))),", "fixed: Array.from(fixed.get(r)),"),
    ("osv-findings-unsorted", "return sorted(Array.from(ids.keys())).map(", "return Array.from(ids.keys()).map("),
    ("osv-fix-not-needed", "if (o.needFix && f.fixed.length === 0) return false;", "if (false && f.fixed.length === 0) return false;"),
    ("osv-unknown-never-blocks", 'if (f.severity === "UNKNOWN") return o.unknownBlocks;', 'if (f.severity === "UNKNOWN") return false;'),
    ("osv-line-is-strict", "return RANK[f.severity] >= RANK[o.blockFrom];", "return RANK[f.severity] > RANK[o.blockFrom];"),
    ("osv-summary-typo", "Upgrade, then rerun.", "Upgrade then rerun."),
    ("osv-block-prefix-one-space", '"BLOCK  " + osvLine(f)', '"BLOCK " + osvLine(f)'),
    ("osv-severity-not-stripped", 'const text = strip(truthy(value) ? str(value) : "").toUpperCase();', 'const text = (truthy(value) ? str(value) : "").toUpperCase();'),
    ("osv-severity-case-kept", 'const text = strip(truthy(value) ? str(value) : "").toUpperCase();', 'const text = strip(truthy(value) ? str(value) : "");'),
    ("osv-higher-wins-ties-the-other-way", "return RANK[a] >= RANK[b] ? a : b;", "return RANK[a] > RANK[b] ? a : b;"),
    # Semgrep gate
    ("semgrep-critical-reported", 'new Set(["ERROR", "HIGH", "CRITICAL"])', 'new Set(["ERROR", "HIGH"])'),
    ("semgrep-low-unknown", 'new Set(["INFO", "LOW"])', 'new Set(["INFO"])'),
    ("semgrep-severity-case-kept", 'str(get(orElse(get(r, "extra", null), {}), "severity", "")).toUpperCase()', 'str(get(orElse(get(r, "extra", null), {}), "severity", ""))'),
    ("semgrep-rule-cut-at-first-dot", 'whole.lastIndexOf(".") + 1', 'whole.indexOf(".") + 1'),
    ("semgrep-warn-level-is-error", 'get(e, "level", null) === "error"', 'get(e, "level", null) !== "error"'),
    ("semgrep-scan-error-exits-1", "if (scanErrors.length) return result(2, lines);", "if (scanErrors.length) return result(1, lines);"),
    ("semgrep-empty-message-swapped", 'results.length === 0 ? "No blocking Semgrep findings."', 'results.length === 1 ? "No blocking Semgrep findings."'),
    ("semgrep-empty-severity-printed-blank", '(sev || "UNKNOWN")', "sev"),
    ("semgrep-unknown-never-blocks", 'if (SEMGREP_LOW.has(sev)) return o.blockFrom === "low";\n    return o.unknownBlocks;', 'if (SEMGREP_LOW.has(sev)) return o.blockFrom === "low";\n    return false;'),
    ("semgrep-middle-line-ignored", 'return o.blockFrom === "middle" || o.blockFrom === "low";', 'return o.blockFrom === "low";'),
    # ZAP gate
    ("zap-false-positive-is-confidence-1", 'if (confidence === "0" && !o.falsePositivesCount) return false;', 'if (confidence === "1" && !o.falsePositivesCount) return false;'),
    ("zap-line-is-strict", "return Number(risk) >= Number(o.blockFrom);", "return Number(risk) > Number(o.blockFrom);"),
    ("zap-unknown-risk-passes", "if (!hasOwn(ZAP_RISK, risk)) return true;", "if (!hasOwn(ZAP_RISK, risk)) return false;"),
    ("zap-no-site-passes", "const blocks = o.noSiteBlocks;", "const blocks = !o.noSiteBlocks;"),
    ("osv-line-ignored", "return RANK[f.severity] >= RANK[o.blockFrom];", 'return RANK[f.severity] >= RANK["HIGH"];'),
    ("osv-unknown-switch-ignored", 'if (f.severity === "UNKNOWN") return o.unknownBlocks;', 'if (f.severity === "UNKNOWN") return true;'),
    ("semgrep-low-line-ignored", 'if (SEMGREP_LOW.has(sev)) return o.blockFrom === "low";', 'if (SEMGREP_LOW.has(sev)) return false;'),
    ("semgrep-unknown-switch-ignored", 'if (SEMGREP_LOW.has(sev)) return o.blockFrom === "low";\n    return o.unknownBlocks;', 'if (SEMGREP_LOW.has(sev)) return o.blockFrom === "low";\n    return true;'),
    ("zap-line-ignored", "return Number(risk) >= Number(o.blockFrom);", "return Number(risk) >= 3;"),
    ("zap-false-positives-always-counted", 'if (confidence === "0" && !o.falsePositivesCount) return false;', "if (false) return false;"),
    ("zap-no-site-switch-ignored", "const blocks = o.noSiteBlocks;", "const blocks = true;"),
    ("zap-where-not-stripped", 'const where = strip(str(get(first, "method", "")) + " " + str(get(first, "uri", get(site, "@name", "?"))));', 'const where = str(get(first, "method", "")) + " " + str(get(first, "uri", get(site, "@name", "?")));'),
    ("zap-count-default-blank", '" x" + str(get(alert, "count", "?"))', '" x" + str(get(alert, "count", ""))'),
    ("zap-alert-before-name", 'orElse(get(alert, "name", null), orElse(get(alert, "alert", null), "?"))', 'orElse(get(alert, "alert", null), orElse(get(alert, "name", null), "?"))'),
    ("zap-false-positive-note-reworded", "(ZAP marked it a false positive)", "(ZAP marked it as a false positive)"),
    # Python habits the gates rely on
    ("py-zero-is-true", 'x === false || x === 0 || x === "") return false;', 'x === false || x === "") return false;'),
    ("py-true-is-not-a-number", 'if (typeof x === "boolean") return x ? 1 : 0;', 'if (typeof x === "boolean") return null;'),
    ("py-other-script-digits-unread", "const s = asciiDigits(strip(x));", "const s = strip(x);"),
    ("py-score-trimmed-the-javascript-way", "const s = asciiDigits(strip(x));", "const s = asciiDigits(x.trim());"),
    ("py-double-underscore-allowed", r"/^[+-]?(?:\d(?:_?\d)*(?:\.(?:\d(?:_?\d)*)?)?|\.\d(?:_?\d)*)(?:[eE][+-]?\d(?:_?\d)*)?$/", r"/^[+-]?(?:\d(?:_*\d)*(?:\.(?:\d(?:_*\d)*)?)?|\.\d(?:_*\d)*)(?:[eE][+-]?\d(?:_*\d)*)?$/"),
    ("py-sorted-by-utf16", "return list.slice().sort(compareCodePoints);", "return list.slice().sort();"),
    ("py-string-contains-nothing", "if (typeof container === \"string\") return container.includes(needle);", 'if (typeof container === "string") return false;'),
    ("py-list-contains-nothing", "return container.some((item) => item === needle);", "return false;"),
    ("py-string-has-no-characters", 'if (typeof x === "string") return Array.from(x);', 'if (typeof x === "string") return [];'),
    ("py-control-characters-printed-raw", "else if (ch !== \" \" && NOT_PRINTABLE.test(ch)) {", "else if (false) {"),
    ("py-get-reads-inherited-keys", "return hasOwn(obj, key) ? obj[key] : fallback;", "return obj[key] === undefined ? fallback : obj[key];"),
    # The whole run
    ("run-sbom-can-fail", 'byId.sbom.status = "pass";', 'byId.sbom.status = "fail";'),
    ("run-web-scan-always-on", "if (inputs.dast) {", "if (true) {"),
    ("run-web-scan-inverted", "if (inputs.dast) {", "if (!inputs.dast) {"),
    ("run-secret-inverted", 'byId.secrets.status = inputs.secrets ? "fail" : "pass";', 'byId.secrets.status = inputs.secrets ? "pass" : "fail";'),
    # The moved lines
    ("line-any-option-accepted", "ALLOWED[gate][key].includes(value)", "true"),
    ("line-non-boolean-accepted", 'if (typeof value === "boolean") out[key] = value;', "out[key] = value;"),
]

# Edits that change nothing the page can show, and why.
EQUIVALENT = {
    "osv-higher-wins-ties-the-other-way": "equal ranks mean equal labels, so which side wins a tie returns the same text",
    "py-get-reads-inherited-keys": "the gates only ask for fixed keys such as id and aliases, and none is a name every object inherits",
}


def apply(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise ValueError(f"expected exactly one match, found {text.count(old)}: {old[:70]!r}")
    return text.replace(old, new)


PYTEST = [sys.executable, "-m", "pytest", "tests/test_web_parity.py", "tests/test_web_options.py", "-x", "-q", "-p", "no:cacheprovider", "--no-header"]
# What a failure looks like when the comparison did its job: an assert, or node dying on the edited copy.
CATCHES = {"AssertionError", "CalledProcessError", "RuntimeError"}


def run_tests(web_copy: pathlib.Path) -> tuple[int, str]:
    # COLUMNS is wide so pytest does not cut "AssertionError" short in its summary line.
    env = dict(os.environ, APPSEC_WEB_DIR=str(web_copy), COLUMNS="400")
    done = subprocess.run(PYTEST, cwd=ROOT, env=env, capture_output=True, text=True)
    return done.returncode, done.stdout


def first_failure(output: str) -> tuple[str, str]:
    """(test name, exception type) of the first failure in a pytest -q run, or ("the run failed", "")."""
    found = re.search(r"^(?:FAILED|ERROR) (\S+)(?: - ([\w.]+))?", output, re.M)
    if not found:
        return "the run failed", ""
    kind = (found.group(2) or "").split(".")[-1]  # pytest prints "subprocess.CalledProcessError"
    return found.group(1).split("::")[-1], kind


def control_run() -> bool:
    """The unedited page files must pass, or a failure under an edit says nothing about the edit."""
    with tempfile.TemporaryDirectory() as tmp:
        copy = pathlib.Path(tmp) / "web"
        shutil.copytree(WEB, copy)
        code, output = run_tests(copy)
    if code != 0:
        name, kind = first_failure(output)
        print(f"The control run failed on the unedited copy ({name}, {kind or 'no error type'}). Fix that first.", file=sys.stderr)
    return code == 0


def run_one(name: str, old: str, new: str) -> tuple[str, str]:
    """("survived" | "caught" | "error", test that failed and how)."""
    with tempfile.TemporaryDirectory() as tmp:
        copy = pathlib.Path(tmp) / "web"
        shutil.copytree(WEB, copy)
        path = copy / TARGET
        path.write_text(apply(path.read_text(encoding="utf-8"), old, new), encoding="utf-8")
        code, output = run_tests(copy)
    if code == 0:
        return "survived", ""
    test, kind = first_failure(output)
    return ("caught" if kind in CATCHES else "error"), f"{test}, {kind or 'no error type'}"


def main(argv: list[str]) -> int:
    names = [e[0] for e in EDITS]
    if len(set(names)) != len(names):
        print("two edits share a name", file=sys.stderr)
        return 2
    if argv == ["--list"]:
        print("\n".join(names))
        return 0
    unknown = [a for a in argv if a not in names]
    if unknown:
        print("no such edit: " + ", ".join(unknown), file=sys.stderr)
        return 2
    chosen = [e for e in EDITS if not argv or e[0] in argv]
    if not control_run():
        return 2
    print("control run on the unedited copy: passed\n")
    caught = survived = 0
    bad = []
    for name, old, new in chosen:
        try:
            verdict, by = run_one(name, old, new)
        except ValueError as exc:
            print(f"BROKEN    {name}: {exc}")
            bad.append(name)
            continue
        if verdict == "caught":
            caught += 1
            print(f"caught    {name}  ({by})")
            if name in EQUIVALENT:
                bad.append(name)
                print(f"          ... but it is listed as equivalent: {EQUIVALENT[name]}")
        elif verdict == "error":
            bad.append(name)
            print(f"ERROR     {name}  ({by})  <- the test run broke, which is not a catch")
        else:
            survived += 1
            if name in EQUIVALENT:
                print(f"survived  {name}  (equivalent: {EQUIVALENT[name]})")
            else:
                bad.append(name)
                print(f"SURVIVED  {name}  <- a gap in the tests")
        sys.stdout.flush()
    listed = sum(1 for n, *_ in chosen if n in EQUIVALENT and n not in bad)
    print(f"\n{len(chosen)} edits: {caught} caught, {survived} survived ({listed} of them listed as equivalent), {len([b for b in bad])} to look at")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
