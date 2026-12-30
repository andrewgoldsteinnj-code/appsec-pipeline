"""The page's JavaScript copy of the gates must answer exactly like the Python gates (DECISIONS D20).

The page cannot call the Python scripts, so it carries a copy. A copy can drift, so every test here
runs the real Python gate and the copy on the same report text and compares what they print and how
they exit. The reports are the 16 samples, thousands of generated reports (some of the right shape,
some with values of the wrong type planted in them), and mutated samples.

These tests need node. In CI a missing node fails a test instead of skipping these.
"""
import copy
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

import web_support as ws

needs_node = pytest.mark.skipif(ws.NODE is None, reason="node is not installed (CI fails a test for that, see test_web_page.py)")
GATES = ("osv", "semgrep", "zap")
SCRIPTS = {gate: ws.ROOT / "gates" / f"{gate}_gate.py" for gate in GATES}
CASES = 3000


def check(gate: str, texts: list[str], opts: dict | None = None) -> list[dict]:
    js = ws.run_js(gate, texts, opts)
    with tempfile.TemporaryDirectory() as tmp:
        bad = ws.differences(gate, texts, js, Path(tmp))
    assert bad == [], f"{len(bad)} of {len(texts)} differ; the first: {bad[0] if bad else ''}"
    return js


def exits(js: list[dict]) -> dict:
    out: dict = {}
    for answer in js:
        out[answer["exit"]] = out.get(answer["exit"], 0) + 1
    return out


# ---- the samples, through the real scripts ---------------------------------------------------------

@needs_node
@pytest.mark.parametrize("gate", GATES)
def test_samples_through_the_script_itself(gate):
    files = sorted((ws.WEB / "samples").glob(f"{gate}-*.json"))
    assert files
    js = ws.run_js(gate, [f.read_text(encoding="utf-8") for f in files])
    for path, mine in zip(files, js):
        done = subprocess.run([sys.executable, str(SCRIPTS[gate]), str(path)], capture_output=True, text=True)
        assert done.returncode == mine["exit"], path.name
        assert done.stdout == ws.printed(mine), path.name
        if done.returncode == 2 and done.stderr:
            assert done.stderr.startswith(ws.FAIL_PREFIX[gate]), path.name
            assert mine["err"] and mine["err"][0].startswith(ws.FAIL_PREFIX[gate]), path.name
        else:
            assert mine["err"] == [], path.name


# ---- generated reports --------------------------------------------------------------------------------

@needs_node
@pytest.mark.parametrize("scale", [0.0, 0.2, 1.0])
@pytest.mark.parametrize("gate", GATES)
def test_generated_reports_agree(gate, scale):
    texts = ws.make_texts(gate, CASES, seed=20261230, scale=scale)
    js = check(gate, texts)
    seen = exits(js)
    # If the generator stopped reaching these paths, agreeing would prove little.
    if scale == 0.0:
        assert seen.get(0, 0) >= 100 and seen.get(1, 0) >= 100, seen
    if scale == 1.0:
        assert seen.get(2, 0) >= 100, seen
        if gate != "osv":
            assert sum(1 for a in js if a["crashed"]) >= 20


def mutants(text: str, rng: random.Random, count: int):
    base = json.loads(text)
    pool = ["HIGH", "CRITICAL", "LOW", "MEDIUM", "ERROR", "WARNING", "INFO", "", "3", "2", "1", "0", "9.9", "fixed", "x"] + [
        s for s in _strings(base)]
    for _ in range(count):
        doc = copy.deepcopy(base)
        for _ in range(rng.randrange(1, 4)):
            spots = list(_spots(doc))
            if not spots:
                break
            container, key = spots[rng.randrange(len(spots))]
            action = rng.randrange(4)
            if action == 0:
                if isinstance(container, dict):
                    del container[key]
                else:
                    container.pop(key)
            elif action == 1:
                container[key] = ws.pick(rng, ws.JUNK)
            else:
                container[key] = ws.pick(rng, pool)
        yield json.dumps(doc)


def test_the_value_pools_are_never_changed_and_cases_repeat():
    """A value shared between cases once got changed by one case and put inside itself in the next, and a test
    passed or failed depending on which tests ran before it. Cases must come out the same however they are run."""
    pools = (ws.JUNK, ws.SIMPLE, ws.ODD_SPACE)
    before = copy.deepcopy(pools)
    first = {gate: ws.make_texts(gate, 400, seed=9, scale=1.0) for gate in GATES}
    sample = (ws.WEB / "samples" / "osv-high-with-fix.json").read_text(encoding="utf-8")
    mutated = list(mutants(sample, random.Random(1230), 400))
    assert pools == before
    again = {gate: ws.make_texts(gate, 400, seed=9, scale=1.0) for gate in GATES}
    assert again == first
    assert list(mutants(sample, random.Random(1230), 400)) == mutated


def _spots(node):
    if isinstance(node, dict):
        for key in list(node):
            yield node, key
            yield from _spots(node[key])
    elif isinstance(node, list):
        for index in range(len(node)):
            yield node, index
            yield from _spots(node[index])


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


@needs_node
@pytest.mark.parametrize("gate", GATES)
def test_mutated_samples_agree(gate):
    rng = random.Random(1230)
    texts: list[str] = []
    for path in sorted((ws.WEB / "samples").glob(f"{gate}-*.json")):
        texts += list(mutants(path.read_text(encoding="utf-8"), rng, 400))
    check(gate, texts)


# ---- the lines the page lets a visitor move ---------------------------------------------------------------

LADDER = {
    "osv": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
    "semgrep": ["top", "middle", "low"],
    "zap": ["3", "2", "1", "0"],
}


def blocks(answer: dict) -> int:
    return sum(1 for k in answer["kinds"] if k == "block")


@needs_node
@pytest.mark.parametrize("gate", GATES)
def test_todays_line_is_what_the_copy_does_with_no_options(gate):
    texts = ws.make_texts(gate, 1500, seed=5, scale=0.2)
    assert ws.run_js(gate, texts) == ws.run_js(gate, texts, ws.js_today()[gate])


@needs_node
@pytest.mark.parametrize("gate", GATES)
def test_a_lower_line_never_blocks_less(gate):
    texts = ws.make_texts(gate, 1500, seed=6, scale=0.2)
    runs = [ws.run_js(gate, texts, {"blockFrom": rung}) for rung in LADDER[gate]]
    for case, answers in enumerate(zip(*runs)):
        counts = [blocks(a) for a in answers]
        assert counts == sorted(counts), (case, counts, texts[case][:300])
        for a in answers:
            if a["exit"] in (0, 1) and not a["crashed"]:
                assert (a["exit"] == 1) == (blocks(a) > 0)


@needs_node
@pytest.mark.parametrize(
    "gate,option,blocks_more",
    [
        ("osv", "unknownBlocks", True),
        ("osv", "needFix", False),
        ("semgrep", "unknownBlocks", True),
        ("zap", "falsePositivesCount", True),
        ("zap", "noSiteBlocks", True),
    ],
)
def test_a_switch_only_moves_in_one_direction(gate, option, blocks_more):
    """Set the way that blocks more, the copy blocks at least as much as with the switch set the other way."""
    texts = ws.make_texts(gate, 1500, seed=7, scale=0.2)
    blocking_side = ws.run_js(gate, texts, {option: blocks_more})
    other_side = ws.run_js(gate, texts, {option: not blocks_more})
    for a, b in zip(blocking_side, other_side):
        if a["crashed"] or b["crashed"] or a["exit"] == 2 or b["exit"] == 2:
            assert a["exit"] == b["exit"]
        else:
            assert blocks(a) >= blocks(b)


@needs_node
def test_options_that_are_not_allowed_are_ignored():
    text = (ws.WEB / "samples" / "osv-high-with-fix.json").read_text(encoding="utf-8")
    today = ws.run_js("osv", [text])
    for junk in ({"blockFrom": "NOPE"}, {"blockFrom": 3}, {"unknownBlocks": "yes"}, {"needFix": None}, {"extra": True}, [], "x", 7):
        assert ws.run_js("osv", [text], junk) == today, junk


# ---- whole runs ---------------------------------------------------------------------------------------------

@needs_node
def test_each_situation_gives_the_outcome_the_page_promises():
    # tests/test_web_samples.py checks the same table against the real gates.
    meta = json.loads((ws.WEB / "samples.json").read_text(encoding="utf-8"))
    cases = []
    for sc in meta["scenarios"]:
        read = lambda sid: (ws.WEB / "samples" / f"{sid}.json").read_text(encoding="utf-8")  # noqa: E731
        cases.append({"secrets": sc["secrets"], "dast": sc["dast"], "osv": read(sc["osv"]), "semgrep": read(sc["semgrep"]), "zap": read(sc["zap"])})
    runs = ws.run_js("pipeline", cases)
    for sc, run, case in zip(meta["scenarios"], runs, cases):
        assert run["failed"] == ws.FAILED_JOBS[sc["id"]], sc["id"]
        assert run["verdict"] == ("fail" if run["failed"] else "pass"), sc["id"]
        status = dict(s.split(":") for s in run["statuses"])
        assert status["sbom"] == "pass"
        assert status["dast"] == ("skipped" if not case["dast"] else status["dast"])
        assert list(status) == ["secrets", "deps", "sast", "sbom", "dast"]


@needs_node
def test_a_job_that_fails_never_hides_another():
    text = lambda sid: (ws.WEB / "samples" / f"{sid}.json").read_text(encoding="utf-8")  # noqa: E731
    everything = {"secrets": True, "dast": True, "osv": text("osv-high-with-fix"), "semgrep": text("semgrep-planted"), "zap": text("zap-high")}
    assert ws.run_js("pipeline", [everything])[0]["failed"] == ["secrets", "deps", "sast", "dast"]
    for key in ("secrets", "dast"):
        one_off = dict(everything, **{key: False})
        assert key not in ws.run_js("pipeline", [one_off])[0]["failed"]


def test_this_file_runs_the_real_gate_scripts():
    # The scripts the comparison relies on are the ones in gates/, the ones the workflow renders in.
    for gate, path in SCRIPTS.items():
        assert path.is_file(), gate
    assert os.environ.get("APPSEC_WEB_DIR") or ws.WEB == ws.ROOT / "web"
