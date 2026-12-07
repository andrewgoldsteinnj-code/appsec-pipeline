"""Checks on scripts/check.sh, the local entry point. Runs the real script in bash
on throwaway git repos, with only the `tests` stage so no network or Docker is used."""
import pathlib
import re
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECK = ROOT / "scripts" / "check.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "appsec.yml"
PINS = ["GITLEAKS_VERSION", "GITLEAKS_SHA256", "OSV_SCANNER_VERSION", "OSV_SCANNER_SHA256",
        "SEMGREP_IMAGE", "SYFT_VERSION", "SYFT_SHA256"]


@pytest.fixture
def repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "scripts").mkdir()
    shutil.copy(CHECK, tmp_path / "scripts" / "check.sh")
    return tmp_path


def run(repo, *args, env_file=None):
    if env_file is not None:
        (repo / ".appsec-check.env").write_text(env_file)
    return subprocess.run(["bash", "scripts/check.sh", *args], cwd=repo, capture_output=True, text=True)


@pytest.mark.parametrize("pin", PINS)
def test_pins_match_the_workflow(pin):
    wf = re.search(rf"^\s+{pin}: \"?([^\"\s]+)\"?$", WORKFLOW.read_text(), re.M)
    sh = re.search(rf'^{pin}="([^"]+)"$', CHECK.read_text(), re.M)
    assert wf and sh and wf.group(1) == sh.group(1), pin


def test_script_parses_and_is_executable():
    assert subprocess.run(["bash", "-n", str(CHECK)]).returncode == 0
    assert CHECK.stat().st_mode & 0o111


def test_passing_stage_prints_pass_summary(repo):
    r = run(repo, "--only", "tests", env_file='CHECK_TESTS="true"\n')
    assert r.returncode == 0
    assert "PASS     tests" in r.stdout and "RESULT: PASS" in r.stdout


def test_failing_stage_fails_loudly(repo):
    r = run(repo, "--only", "tests", env_file='CHECK_TESTS="echo boom; false"\n')
    assert r.returncode == 1
    assert "FAIL     tests" in r.stdout and "RESULT: FAIL" in r.stdout and "boom" in r.stdout


def test_no_test_command_is_a_failure_not_a_pass(repo):
    r = run(repo, "--only", "tests")
    assert r.returncode == 1 and "No test command found" in r.stdout


def test_skip_is_shown_as_skipped(repo):
    r = run(repo, "--only", "tests,sast", "--skip", "sast", env_file='CHECK_TESTS="true"\n')
    assert r.returncode == 0 and "SKIPPED  sast" in r.stdout


def test_unknown_stage_and_option_are_errors(repo):
    assert run(repo, "--only", "nope").returncode == 2
    assert run(repo, "--bogus").returncode == 2


def test_missing_docker_fails_sast(repo):
    # A PATH holding only the tools the script itself needs, with no docker.
    bindir = repo / "bin"
    bindir.mkdir()
    for tool in ["bash", "git", "mktemp", "sha256sum", "cut", "dirname", "mkdir", "rm", "cat", "tee",
                 "date", "sed", "python3", "env", "grep", "tr", "printf"]:
        p = shutil.which(tool)
        if p:
            (bindir / tool).symlink_to(p)
    r = subprocess.run([str(bindir / "bash"), "scripts/check.sh", "--only", "sast"], cwd=repo,
                       capture_output=True, text=True, env={"PATH": str(bindir), "HOME": str(repo)})
    assert r.returncode == 1 and "FAIL     sast" in r.stdout


def test_hook_install_and_uninstall(repo):
    assert run(repo, "--install-hook").returncode == 0
    hook = repo / ".git" / "hooks" / "pre-push"
    assert hook.exists() and "scripts/check.sh" in hook.read_text() and hook.stat().st_mode & 0o111
    assert run(repo, "--uninstall-hook").returncode == 0
    assert not hook.exists()


def test_hook_does_not_overwrite_someone_elses_hook(repo):
    hook = repo / ".git" / "hooks" / "pre-push"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n")
    assert run(repo, "--install-hook").returncode == 1
    assert "mine" in hook.read_text()
    assert run(repo, "--uninstall-hook").returncode == 0
    assert hook.exists()
