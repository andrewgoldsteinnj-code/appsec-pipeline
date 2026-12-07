"""Checks on jenkins/Jenkinsfile (DECISIONS D12). Plain text parsing."""
import pathlib
import re

import pytest

from scripts import render

ROOT = pathlib.Path(__file__).resolve().parent.parent
JENKINSFILE = ROOT / "jenkins" / "Jenkinsfile"
WORKFLOW = ROOT / ".github" / "workflows" / "appsec.yml"
STEPS = sorted((ROOT / "steps").glob("*.sh"))
PINS = ["GITLEAKS_VERSION", "GITLEAKS_SHA256", "OSV_SCANNER_VERSION", "OSV_SCANNER_SHA256",
        "SEMGREP_IMAGE", "SYFT_VERSION", "SYFT_SHA256", "ZAP_IMAGE"]


def test_committed_jenkinsfile_matches_the_source():
    assert JENKINSFILE.read_text() == render.render(render.JENKINS_SOURCE.read_text(), groovy=True)


def test_render_check_passes():
    assert render.main(["--check"]) == 0


@pytest.mark.parametrize("pin", PINS)
def test_pins_match_the_workflow(pin):
    wf = re.search(rf"^\s+{pin}: \"?([^\"\s]+)\"?$", WORKFLOW.read_text(), re.M)
    jf = re.search(rf"^\s+{pin} = '([^']+)'$", JENKINSFILE.read_text(), re.M)
    assert wf and jf and wf.group(1) == jf.group(1), pin


def test_stages_mirror_the_workflow_jobs():
    jobs = set(re.findall(r"^  ([\w-]+):\n    if:", WORKFLOW.read_text(), re.M))
    stages = set(re.findall(r"^    stage\('([\w-]+)'\)", JENKINSFILE.read_text(), re.M))
    assert jobs <= stages and stages - jobs == {"prepare"}


def test_options_match_the_workflow_inputs_and_defaults():
    wf = WORKFLOW.read_text()
    jf = JENKINSFILE.read_text()
    inputs = re.findall(r"^      ([\w-]+):\n        description: .*\n        type: \w+\n        default: (.*)$", wf, re.M)
    for name, default in inputs:
        if name == "sbom-retention-days":  # Jenkins keeps artifacts by its own build retention
            continue
        env = name.upper().replace("-", "_")
        m = re.search(rf"^    {env} = '([^']*)'$", jf, re.M)
        assert m, env
        assert m.group(1) == default.strip('"'), env


@pytest.mark.parametrize("step", STEPS, ids=lambda p: p.name)
def test_every_step_script_is_in_both_pipelines(step):
    for target in (WORKFLOW, JENKINSFILE):
        assert f"@@FILE steps/{step.name}@@" in (render.SOURCE if target == WORKFLOW else render.JENKINS_SOURCE).read_text()


@pytest.mark.parametrize("gate", ["osv_gate.py", "semgrep_gate.py", "zap_gate.py"])
def test_every_gate_is_written_in_unindented(gate):
    """writeFile text is taken as is; an indented Python file would not run."""
    assert f"\n@@FILE gates/{gate}@@\n" in render.JENKINS_SOURCE.read_text()


def test_sh_steps_never_interpolate():
    """Groovy double quotes would put values into shell commands (command injection)."""
    text = JENKINSFILE.read_text()
    assert not re.search(r"\bsh\s*\(?\s*\"", text)
    assert not re.search(r"\bsh\s*\(?\s*script:\s*\"", text)
    assert text.count("sh '") > 10


def test_multi_line_scripts_run_in_bash_with_errexit():
    for m in re.finditer(r"sh '''(.*)$", JENKINSFILE.read_text(), re.M):
        assert m.group(1) == "#!/bin/bash -e"


def test_every_gate_stage_records_failure_and_continues():
    text = JENKINSFILE.read_text()
    assert text.count("catchError(buildResult: 'FAILURE', stageResult: 'FAILURE')") == 5


def test_every_stage_but_prepare_has_a_timeout():
    text = JENKINSFILE.read_text()
    assert text.count("options { timeout(time:") == 5


def test_render_refuses_backslashes_and_triple_quotes_for_groovy(tmp_path):
    for i, bad in enumerate(["echo a\\.b\n", "x = '''y'''\n"]):
        (tmp_path / f"bad{i}.sh").write_text(bad)
        with pytest.raises(ValueError):
            render.render(f"  @@FILE bad{i}.sh@@\n", root=tmp_path, groovy=True)
        render.render(f"  @@FILE bad{i}.sh@@\n", root=tmp_path)  # fine for YAML
