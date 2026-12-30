"""The deliberate-edit experiment (scripts/mutate_web_copy.py) must still apply to web/gates.js.

The experiment itself takes minutes, so it is not part of the test run. This keeps it from rotting:
every edit has to find its text exactly once, and the list of harmless edits has to name real edits.
"""
from scripts import mutate_web_copy as mutate

import web_support as ws


def test_every_edit_applies_exactly_once():
    source = (ws.ROOT / "web" / mutate.TARGET).read_text(encoding="utf-8")
    for name, old, new in mutate.EDITS:
        assert source.count(old) == 1, name
        assert old != new, name
        assert mutate.apply(source, old, new) != source, name


def test_edit_names_are_unique_and_the_harmless_list_is_real():
    names = [name for name, _, _ in mutate.EDITS]
    assert len(names) == len(set(names))
    assert set(mutate.EQUIVALENT) <= set(names)
    assert all(reason.strip() for reason in mutate.EQUIVALENT.values())


def test_the_experiment_covers_every_part_of_the_copy():
    names = " ".join(name for name, _, _ in mutate.EDITS)
    for part in ("osv-", "semgrep-", "zap-", "py-", "run-", "line-"):
        assert part in names, part


def test_a_broken_test_run_does_not_count_as_a_catch():
    """The first time this ran, a test that crashed on its own was counted as catching every edit."""
    name, kind = mutate.first_failure("FAILED tests/test_web_parity.py::test_a[osv] - ValueError: Circular reference detected")
    assert (name, kind) == ("test_a[osv]", "ValueError")
    assert kind not in mutate.CATCHES
    for line in (
        "FAILED tests/test_web_parity.py::test_a[osv-0.0] - AssertionError: 3 differences",
        "FAILED tests/test_web_parity.py::test_b[zap] - subprocess.CalledProcessError: Command returned non-zero exit status 1.",
    ):
        assert mutate.first_failure(line)[1] in mutate.CATCHES
    assert mutate.first_failure("no failure line here") == ("the run failed", "")
