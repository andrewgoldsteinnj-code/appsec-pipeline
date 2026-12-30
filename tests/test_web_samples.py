"""Tests for the sample reports of the browser page (web/, DECISIONS D20).

The page holds 16 hand-written reports and 8 situations built from them. These tests run the real
Python gates on every sample, so what the page says about a sample (its title and note) cannot drift
from what the gate does with it.
"""
import copy
import json
import re
import tempfile
from pathlib import Path

import pytest

import web_support as ws
from web_support import FAILED_JOBS
from scripts import make_web_samples as gen

# What the real gates do with each sample: (exit code, BLOCK lines, REPORT lines).
# The titles in web/samples.json count the same things, so change both together.
EXPECTED = {
    "osv-broken": (2, 0, 0),
    "osv-clean": (0, 0, 0),
    "osv-high-with-fix": (1, 2, 2),
    "osv-reported-only": (0, 0, 3),
    "osv-unknown-severity": (1, 1, 0),
    "semgrep-clean": (0, 0, 0),
    "semgrep-planted": (1, 2, 3),
    "semgrep-scan-error": (2, 0, 0),
    "semgrep-unknown-severity": (1, 1, 0),
    "semgrep-warnings-only": (0, 0, 4),
    "zap-broken": (2, 0, 0),
    "zap-clean": (0, 0, 2),
    "zap-false-positive-high": (0, 0, 2),
    "zap-high": (1, 2, 2),
    "zap-mediums": (0, 0, 4),
    "zap-no-site": (1, 1, 0),
}

@pytest.fixture(scope="module")
def sources():
    return gen.load()


def gate_of(sample_id: str) -> str:
    return sample_id.split("-")[0]


def test_sources_have_no_problems(sources):
    assert gen.problems(*sources) == []


def test_samples_js_is_current(sources):
    assert gen.TARGET.read_text(encoding="utf-8") == gen.render(*sources), "run: python3 scripts/make_web_samples.py"


def test_check_flag_agrees(sources):
    assert gen.main(["--check"]) == 0


def test_generator_catches_bad_sources(sources):
    meta, files = sources
    broken = copy.deepcopy(files)
    broken["osv-clean"] = "not json\n"
    assert any("not valid JSON" in p for p in gen.problems(meta, broken))
    unlisted = dict(files, **{"osv-extra": "{}\n"})
    assert any("not listed" in p for p in gen.problems(meta, unlisted))
    missing = {k: v for k, v in files.items() if k != "zap-clean"}
    assert any("no file" in p for p in gen.problems(meta, missing))
    non_ascii = dict(files, **{"osv-clean": '{"a": "caf\u00e9"}\n'})
    assert any("ASCII" in p for p in gen.problems(meta, non_ascii))
    swapped = copy.deepcopy(meta)
    swapped["scenarios"][0]["osv"] = "zap-clean"
    assert any("not a osv sample" in p for p in gen.problems(swapped, files))


def test_every_sample_has_an_expected_result(sources):
    assert set(EXPECTED) == set(sources[1])


@pytest.mark.parametrize("sample_id", sorted(EXPECTED))
def test_real_gate_result_matches_the_table(sample_id, sources):
    with tempfile.TemporaryDirectory() as tmp:
        got = ws.run_python(gate_of(sample_id), sources[1][sample_id], Path(tmp))
    lines = got["out"].splitlines()
    counts = (got["exit"], sum(x.startswith("BLOCK") for x in lines), sum(x.startswith("REPORT") for x in lines))
    assert counts == EXPECTED[sample_id]
    assert not got["crashed"]


def test_every_situation_has_an_expected_outcome(sources):
    assert set(FAILED_JOBS) == {s["id"] for s in sources[0]["scenarios"]}


@pytest.mark.parametrize("situation", sorted(FAILED_JOBS))
def test_situation_outcome_with_the_real_gates(situation, sources):
    meta, files = sources
    sc = next(s for s in meta["scenarios"] if s["id"] == situation)
    failed = []
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        if sc["secrets"]:
            failed.append("secrets")
        if ws.run_python("osv", files[sc["osv"]], work)["exit"] != 0:
            failed.append("deps")
        if ws.run_python("semgrep", files[sc["semgrep"]], work)["exit"] != 0:
            failed.append("sast")
        if sc["dast"] and ws.run_python("zap", files[sc["zap"]], work)["exit"] != 0:
            failed.append("dast")
    assert failed == FAILED_JOBS[situation]


def test_samples_say_they_are_made_up(sources):
    for sample_id, text in sources[1].items():
        data = json.loads(text)
        assert data["note"].startswith("SAMPLE:"), sample_id
        for url in re.findall(r"https?://[^\"\s]+", text):
            assert url.startswith("http://localhost:8080"), (sample_id, url)


def test_osv_samples_use_made_up_names(sources):
    for sample_id, text in sources[1].items():
        if gate_of(sample_id) != "osv":
            continue
        report = json.loads(text)
        results = report["results"] if isinstance(report["results"], list) else []
        for result in results:
            for entry in result["packages"]:
                assert entry["package"]["name"].startswith("sample-"), sample_id
                for vuln in entry["vulnerabilities"]:
                    assert vuln["id"].startswith("SAMPLE-"), sample_id
                    assert all(a.startswith("SAMPLE-") for a in vuln.get("aliases", [])), sample_id
                    for affected in vuln["affected"]:
                        assert affected["package"]["name"].startswith("sample-"), sample_id


def test_semgrep_samples_use_made_up_rules(sources):
    for sample_id, text in sources[1].items():
        if gate_of(sample_id) != "semgrep":
            continue
        for result in json.loads(text)["results"]:
            assert result["check_id"].startswith("sample.rules."), sample_id


def test_titles_and_notes_are_plain(sources):
    for gate in sources[0]["gates"].values():
        for sample in gate["samples"]:
            for field in ("title", "note"):
                assert sample[field].strip() == sample[field] and sample[field], sample["id"]
    for sc in sources[0]["scenarios"]:
        assert sc["title"] and sc["note"], sc["id"]
