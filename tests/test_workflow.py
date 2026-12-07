"""Checks on the reusable workflow itself. Plain text parsing, no YAML dependency."""
import os
import textwrap
import pathlib
import re
import stat
import subprocess

import pytest

from scripts import render

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "appsec.yml"
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
SHA_PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def run_block(step_name: str) -> str:
    """The `run: |` script of the step called `step_name` in appsec.yml, dedented."""
    lines = WORKFLOW.read_text().splitlines()
    starts = [i for i, l in enumerate(lines) if l.strip() == f"- name: {step_name}"]
    assert len(starts) == 1, f"expected one step named {step_name!r}"
    i = starts[0] + 1
    while not lines[i].strip().startswith("run: |"):
        i += 1
    key_indent = len(lines[i]) - len(lines[i].lstrip())
    body = []
    for line in lines[i + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= key_indent:
            break
        body.append(line)
    indent = min(len(l) - len(l.lstrip()) for l in body if l.strip())
    return "\n".join(l[indent:] for l in body) + "\n"


# --- render -----------------------------------------------------------------

def test_committed_workflow_matches_the_source_and_gates():
    assert WORKFLOW.read_text() == render.render(render.SOURCE.read_text())


@pytest.mark.parametrize("gate", ["osv_gate.py", "semgrep_gate.py", "zap_gate.py"])
def test_gate_text_in_the_workflow_is_the_tested_gate(gate):
    text = WORKFLOW.read_text()
    source = (ROOT / "gates" / gate).read_text()
    # every non-blank gate line appears, in order, inside the workflow
    pos = 0
    for line in source.splitlines():
        if line.strip():
            pos = text.index(line, pos) + len(line)


def test_render_refuses_a_marker_outside_the_repo(tmp_path):
    with pytest.raises(ValueError):
        render.render("  @@FILE ../../etc/passwd@@\n", root=ROOT)


def test_render_refuses_a_file_containing_the_heredoc_terminator(tmp_path):
    (tmp_path / "bad.py").write_text("x = 1\nGATE_EOF\n")
    with pytest.raises(ValueError):
        render.render("  @@FILE bad.py@@\n", root=tmp_path)


# --- hygiene ----------------------------------------------------------------

def test_there_are_workflows():
    assert WORKFLOW in WORKFLOWS


@pytest.mark.parametrize("wf", WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_commit_sha(wf):
    for line in wf.read_text().splitlines():
        m = re.match(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", line)
        if m and not m.group(1).startswith("./"):
            assert SHA_PIN.match(m.group(1)), f"{wf.name}: not pinned to a full SHA: {m.group(1)}"


@pytest.mark.parametrize("wf", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_token_is_read_only(wf):
    text = wf.read_text()
    assert re.search(r"^permissions:\s*$\n\s+contents:\s*read\s*$", text, re.M)
    assert not re.search(r":\s*write\b", text), f"{wf.name}: grants a write permission"
    assert "write-all" not in text and "pull_request_target" not in text


@pytest.mark.parametrize("wf", WORKFLOWS, ids=lambda p: p.name)
def test_checkout_does_not_keep_the_token(wf):
    lines = wf.read_text().splitlines()
    for i, line in enumerate(lines):
        if "uses: actions/checkout@" in line:
            window = "\n".join(lines[i : i + 5])
            assert "persist-credentials: false" in window, f"{wf.name} line {i + 1}"


def test_every_job_has_a_timeout():
    text = WORKFLOW.read_text()
    jobs = re.findall(r"^  ([\w-]+):\n    if:", text, re.M)
    assert set(jobs) == {"secret-scan", "dependency-scan", "sast", "sbom", "dast"}
    assert text.count("timeout-minutes:") == len(jobs)


def test_inputs_never_expand_inside_a_script():
    """`${{ inputs.x }}` inside run: is script injection; inputs go through env."""
    in_run = False
    for line in WORKFLOW.read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith("run:"):
            in_run = True
            run_indent = len(line) - len(line.lstrip())
            assert "${{" not in stripped, line
            continue
        if in_run and stripped and len(line) - len(line.lstrip()) <= run_indent:
            in_run = False
        if in_run:
            assert "${{" not in line, f"expression inside a script: {line.strip()}"


def test_every_download_is_checksum_verified():
    text = WORKFLOW.read_text()
    downloads = re.findall(r"curl -sSfLO", text)
    assert len(downloads) == 3  # gitleaks, osv-scanner, syft
    assert text.count("sha256sum -c -") == len(downloads)
    for name in ("GITLEAKS_SHA256", "OSV_SCANNER_SHA256", "SYFT_SHA256"):
        assert re.search(rf"{name}: [0-9a-f]{{64}}$", text, re.M), name


def test_semgrep_image_is_pinned_by_digest():
    m = re.search(r"SEMGREP_IMAGE: (\S+)", WORKFLOW.read_text())
    assert m and re.fullmatch(r"semgrep/semgrep@sha256:[0-9a-f]{64}", m.group(1))


def test_zap_image_is_pinned_by_digest():
    m = re.search(r"ZAP_IMAGE: (\S+)", WORKFLOW.read_text())
    assert m and re.fullmatch(r"ghcr\.io/zaproxy/zaproxy@sha256:[0-9a-f]{64}", m.group(1))


def test_zap_runs_silent_and_dast_is_opt_in():
    """-silent stops ZAP fetching add-on updates at run time, which would undo the pin."""
    text = WORKFLOW.read_text()
    assert '-z "-silent"' in text
    assert re.search(r"^      dast:\n.*\n        type: boolean\n        default: false$", text, re.M)


def test_semgrep_metrics_are_off():
    text = WORKFLOW.read_text()
    assert "--metrics=off" in text and "SEMGREP_SEND_METRICS=off" in text


# --- input handling, run as real bash against a stub scanner ------------------

def stub(tmp_path, name):
    """A fake tool that records its arguments and writes an empty JSON report."""
    path = tmp_path / name
    path.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/args.txt"\necho "{\\"results\\": []}"\n')
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def run_step(tmp_path, step, **env):
    full = dict(os.environ, RUNNER_TEMP=str(tmp_path), GITHUB_WORKSPACE=str(tmp_path), **env)
    return subprocess.run(["bash", "-e", "-c", run_block(step)], cwd=tmp_path, env=full,
                          capture_output=True, text=True)


def osv_args(tmp_path, lockfiles):
    stub(tmp_path, "osv-scanner")
    result = run_step(tmp_path, "Scan dependencies", OSV_LOCKFILES=lockfiles)
    args = (tmp_path / "args.txt").read_text().split("\n") if result.returncode == 0 else None
    return result, args


def test_osv_scans_recursively_by_default(tmp_path):
    result, args = osv_args(tmp_path, "")
    assert result.returncode == 0, result.stdout + result.stderr
    assert args[:4] == ["scan", "source", "--format", "json"] and args[4:6] == ["-r", "."]


def test_osv_takes_one_lockfile_per_line(tmp_path):
    result, args = osv_args(tmp_path, "requirements.txt:requirements-lock.txt\n  package-lock.json  \n\n")
    assert result.returncode == 0, result.stdout + result.stderr
    assert args[4:8] == ["--lockfile", "requirements.txt:requirements-lock.txt", "--lockfile", "package-lock.json"]


@pytest.mark.parametrize("bad", ["--help", "ok.txt\n-r", "  --config=x"])
def test_osv_refuses_lockfile_entries_that_look_like_flags(tmp_path, bad):
    result, _ = osv_args(tmp_path, bad)
    assert result.returncode == 2 and "may not start with '-'" in result.stdout


def test_osv_scanner_error_fails_the_job(tmp_path):
    bad = tmp_path / "osv-scanner"
    bad.write_text("#!/bin/bash\nexit 128\n")
    bad.chmod(0o755)
    result = run_step(tmp_path, "Scan dependencies", OSV_LOCKFILES="")
    assert result.returncode == 1 and "exit code 128" in result.stdout


@pytest.mark.parametrize("bad", [
    "--dangerously-allow-arbitrary-code-execution-from-rules",
    "p/default -e",
    "p/default; rm -rf /",
    "rules/../../x.txt",
    "",
])
def test_semgrep_refuses_configs_that_are_not_packs_or_rule_files(tmp_path, bad):
    docker = tmp_path / "docker"  # must never be reached
    docker.write_text("#!/bin/bash\nexit 99\n")
    docker.chmod(0o755)
    result = run_step(tmp_path, "Semgrep scan", SEMGREP_CONFIGS=bad, SEMGREP_IMAGE="unused",
                      PATH=f"{tmp_path}:{os.environ['PATH']}")
    assert result.returncode == 2, result.stdout + result.stderr


def test_semgrep_passes_each_config_with_its_own_flag(tmp_path):
    docker = tmp_path / "docker"
    docker.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/args.txt"\n'
                      'echo "{\\"results\\": [], \\"errors\\": []}" > "$GITHUB_WORKSPACE/.semgrep-out.json"\n')
    docker.chmod(0o755)
    result = run_step(tmp_path, "Semgrep scan", SEMGREP_CONFIGS="p/python p/security-audit rules/local.yml",
                      SEMGREP_IMAGE="img", PATH=f"{tmp_path}:{os.environ['PATH']}")
    assert result.returncode == 0, result.stdout + result.stderr
    args = (tmp_path / "args.txt").read_text().split("\n")
    assert args[args.index("scan") + 1 : args.index("scan") + 7] == [
        "--config", "p/python", "--config", "p/security-audit", "--config", "rules/local.yml"]
    assert (tmp_path / "semgrep.json").exists()


# --- DAST input handling, run as real bash with stub docker and curl --------------

def dast_stubs(tmp_path, up=True):
    """docker writes an empty ZAP report; curl succeeds or fails to reach the target."""
    docker = tmp_path / "docker"
    docker.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$RUNNER_TEMP/args.txt"\n'
                      'echo \'{"site": []}\' > "$RUNNER_TEMP/zap-wrk/zap.json"\nexit 2\n')
    curl = tmp_path / "curl"
    curl.write_text(f"#!/bin/bash\nexit {0 if up else 7}\n")
    sleep = tmp_path / "sleep"
    sleep.write_text("#!/bin/bash\nexit 0\n")
    for f in (docker, curl, sleep):
        f.chmod(0o755)
    return {"PATH": f"{tmp_path}:{os.environ['PATH']}", "ZAP_IMAGE": "img"}


def zap_step(tmp_path, target="http://127.0.0.1:8080/", start="", up=True):
    return run_step(tmp_path, "ZAP baseline scan", DAST_TARGET=target, DAST_START=start, **dast_stubs(tmp_path, up))


@pytest.mark.parametrize("target", ["http://127.0.0.1:8080/", "http://localhost:3000", "https://localhost/app/x.html"])
def test_dast_scans_a_local_target(tmp_path, target):
    result = zap_step(tmp_path, target)
    assert result.returncode == 0, result.stdout + result.stderr
    args = (tmp_path / "args.txt").read_text().split("\n")
    assert args[args.index("-t") + 1] == target and "-silent" in args
    assert (tmp_path / "zap.json").exists()


@pytest.mark.parametrize("target", [
    "http://example.com/", "https://127.0.0.1.example.com/", "http://10.0.0.5:8080/",
    "file:///etc/passwd", "-t http://localhost/", "http://localhost/ -z x", "",
])
def test_dast_refuses_targets_that_are_not_local(tmp_path, target):
    result = zap_step(tmp_path, target)
    assert result.returncode == 2 and not (tmp_path / "args.txt").exists(), result.stdout


@pytest.mark.parametrize("start", ["../x.sh", "-x.sh", "scripts/serve.py", "a b.sh", "scripts/x.sh; id", "/etc/x.sh"])
def test_dast_refuses_start_values_that_are_not_repo_scripts(tmp_path, start):
    result = zap_step(tmp_path, start=start)
    assert result.returncode == 2 and not (tmp_path / "args.txt").exists(), result.stdout


def test_dast_runs_the_start_script(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "serve.sh").write_text("echo started > \"$RUNNER_TEMP/started\"\nexec /bin/sleep 30\n")
    result = zap_step(tmp_path, start="scripts/serve.sh")
    assert result.returncode == 0, result.stdout + result.stderr
    assert (tmp_path / "started").read_text().strip() == "started"


def test_dast_fails_when_the_start_script_dies(tmp_path):
    """Seen in a local Jenkins run: the port was taken, the app died, another server answered."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "serve.sh").write_text("echo address already in use; exit 1\n")
    result = zap_step(tmp_path, start="scripts/serve.sh")
    assert result.returncode == 1 and "exited before the scan finished" in result.stdout


def test_dast_fails_when_the_target_never_answers(tmp_path):
    result = zap_step(tmp_path, up=False)
    assert result.returncode == 1 and "never answered" in result.stdout
    assert not (tmp_path / "args.txt").exists()


def test_dast_zap_error_fails_the_job(tmp_path):
    env = dast_stubs(tmp_path)
    (tmp_path / "docker").write_text("#!/bin/bash\nexit 3\n")
    result = run_step(tmp_path, "ZAP baseline scan", DAST_TARGET="http://127.0.0.1:8080/", DAST_START="", **env)
    assert result.returncode == 1 and "exit code 3" in result.stdout


# --- examples -----------------------------------------------------------------

EXAMPLES = sorted((ROOT / "examples").glob("*.yml"))


@pytest.mark.parametrize("ex", EXAMPLES, ids=lambda p: p.name)
def test_examples_call_the_pipeline_with_a_placeholder_sha_and_pin_everything_else(ex):
    text = ex.read_text()
    assert "uses: andrewgoldsteinnj-code/appsec-pipeline/.github/workflows/appsec.yml@<sha>" in text
    assert re.search(r"^permissions:\s*$\n\s+contents:\s*read\s*$", text, re.M)
    for line in text.splitlines():
        m = re.match(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", line)
        if m and "appsec-pipeline" not in m.group(1):
            assert SHA_PIN.match(m.group(1)), f"{ex.name}: {m.group(1)}"


def test_examples_only_use_inputs_the_pipeline_has():
    declared = set(re.findall(r"^      ([\w-]+):\n        description:", WORKFLOW.read_text(), re.M))
    for ex in EXAMPLES:
        block = ex.read_text().split("appsec.yml@<sha>", 1)[1]
        used = set(re.findall(r"^      ([\w-]+):", block, re.M))
        assert used <= declared, f"{ex.name}: unknown inputs {used - declared}"


def sast_gate_block() -> str:
    """The `run: |` script of the sast job's gate step (the step name repeats in every job)."""
    lines = WORKFLOW.read_text().splitlines()
    start = lines.index("  sast:")
    i = next(n for n in range(start, len(lines)) if lines[n].strip() == "- name: Apply the blocking threshold")
    while not lines[i].strip().startswith("run: |"):
        i += 1
    key_indent = len(lines[i]) - len(lines[i].lstrip())
    body = []
    for line in lines[i + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= key_indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body))


def gate_step(tmp_path, gate_body, summary=True):
    """Run the rendered 'Apply the blocking threshold' step of the sast job against a fake gate."""
    gate = tmp_path / "fake_gate.py"
    gate.write_text(gate_body)
    env = dict(os.environ, RUNNER_TEMP=str(tmp_path), GATE_TITLE="Fake", GATE_PY=str(gate),
               GATE_REPORT=str(tmp_path / "r.json"))
    env.pop("GITHUB_STEP_SUMMARY", None)
    if summary:
        env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "summary.md")
    result = subprocess.run(["bash", "-e", "-c", sast_gate_block()], cwd=tmp_path,
                            env=env, capture_output=True, text=True)
    return result, tmp_path / "summary.md"


def test_gate_step_passes_the_exit_code_through_and_writes_a_summary(tmp_path):
    ok, summary = gate_step(tmp_path, "print('No blocking findings.')\n")
    assert ok.returncode == 0 and "No blocking findings." in ok.stdout
    assert summary.read_text().startswith("### Fake: pass")
    bad, summary = gate_step(tmp_path, "import sys\nprint('BLOCK high x')\nsys.exit(1)\n")
    assert bad.returncode == 1 and "BLOCK high x" in bad.stdout
    assert "### Fake: FAIL" in summary.read_text() and "BLOCK high x" in summary.read_text()


def test_gate_step_keeps_a_gate_error_code_and_works_without_a_summary_file(tmp_path):
    result, summary = gate_step(tmp_path, "import sys\nsys.exit(2)\n", summary=False)
    assert result.returncode == 2 and not summary.exists()


def test_gate_summary_is_capped_and_cannot_close_its_own_fence(tmp_path):
    body = "print('~~~ ' + 'x' * 20000)\n"
    _, summary = gate_step(tmp_path, body)
    text = summary.read_text()
    assert len(text) < 6300 and text.count("~~~") == 2


def rules_step(tmp_path, rules, text=None):
    if text is not None:
        (tmp_path / "zap-rules.tsv").write_text(text)
    env = dast_stubs(tmp_path)
    return run_step(tmp_path, "ZAP baseline scan", DAST_TARGET="http://127.0.0.1:8080/", DAST_START="",
                    DAST_RULES=rules, **env)


def test_dast_rules_file_is_copied_in_and_passed_with_dash_c(tmp_path):
    text = "# comment\n\n10096\tIGNORE\t(timestamps in our docs are public)\n10049 IGNORE (cache headers, static site)\n"
    result = rules_step(tmp_path, "zap-rules.tsv", text)
    assert result.returncode == 0, result.stdout + result.stderr
    args = (tmp_path / "args.txt").read_text().split("\n")
    assert args[args.index("-c") + 1] == "zap-rules.tsv"
    assert "Ignoring 2 ZAP rule(s)" in result.stdout
    assert (tmp_path / "zap-wrk" / "zap-rules.tsv").read_text() == text


def test_no_rules_input_means_no_dash_c(tmp_path):
    zap_step(tmp_path)
    assert "-c" not in (tmp_path / "args.txt").read_text().split("\n")


@pytest.mark.parametrize("text", [
    "10096\tFAIL\t(promote)\n",           # only IGNORE is accepted
    "10096\tIGNORE\n",                    # no reason
    "10096\tIGNORE\t()\n",                # empty reason
    "10096\tWARN\t(x)\n",
    "abc\tIGNORE\t(x)\n",
    "10096\tIGNORE\t(x)\nnot a rule\n",
])
def test_dast_rules_refuses_bad_lines(tmp_path, text):
    result = rules_step(tmp_path, "zap-rules.tsv", text)
    assert result.returncode == 2 and not (tmp_path / "args.txt").exists(), result.stdout


@pytest.mark.parametrize("path", ["../rules.tsv", "-c", "/etc/passwd", "a b.tsv", "missing.tsv"])
def test_dast_rules_refuses_paths_that_are_not_repo_files(tmp_path, path):
    result = rules_step(tmp_path, path)
    assert result.returncode == 2 and not (tmp_path / "args.txt").exists(), result.stdout
