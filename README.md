# AppSec pipeline

A reusable security pipeline for GitHub repositories, built by Andrew Goldstein with Claude Code. One GitHub Actions workflow, called from each repo's CI, runs four checks and an opt-in DAST scan. A Jenkinsfile runs the same stages with the same tools, pins and gates (see [Jenkins](#jenkins)).

| Job | Tool | Blocks the build when |
|---|---|---|
| `secret-scan` | gitleaks 8.30.1, full git history | any finding |
| `dependency-scan` | OSV-Scanner 2.7.1 | a high or critical finding that has a fixed release, or one with no known severity that has a fix (fail closed) |
| `sast` | Semgrep 1.188.0, in its official image pinned by digest | an ERROR, HIGH or CRITICAL finding, an unknown severity, or a scan error |
| `sbom` | Syft 1.57.2, CycloneDX JSON | never; uploads the SBOM as an artifact |
| `dast` (opt-in) | OWASP ZAP 2.17.1 baseline (passive) scan, in its official image pinned by digest | a High-risk alert, an unknown risk level, or a scan that reached no site |

Everything is free and works on public repos, and on private repos on GitHub Free. No third-party actions (only `actions/checkout` and `actions/upload-artifact`, pinned to commit SHAs), no paid services, no accounts, no write token. Each binary is a pinned release whose sha256 is checked before it runs. The blocking thresholds are the ones the Identity Lab already uses (its DECISIONS D14 and D20), now in one place.

## Use it

1. This repo is public, so any repo can call the workflow with no setting to change. (If you fork it and make your fork private, set Settings > Actions > General > Access to "Accessible from repositories owned by the user". DECISIONS D1)
2. In the calling repo's CI, add a job. Pin the ref to a full commit SHA you have reviewed:

```yaml
permissions:
  contents: read

jobs:
  appsec:
    uses: andrewgoldsteinnj-code/appsec-pipeline/.github/workflows/appsec.yml@<full-commit-sha>
    with:
      osv-lockfiles: "requirements.txt:requirements-lock.txt"
      semgrep-configs: "p/python p/security-audit"
```

A ready-made caller is in [`examples/`](examples/).

### Inputs

| Input | Default | Notes |
|---|---|---|
| `secret-scan` | `true` | Uses the caller's `.gitleaks.toml` and `.gitleaksignore` if present. |
| `dependency-scan` | `true` | Fails if no lockfile is found. Turn it off for a repo with no dependencies. |
| `osv-lockfiles` | empty | One per line, in OSV-Scanner's `--lockfile` form. Empty scans the repo recursively. Entries starting with `-` are refused. |
| `sast` | `true` | |
| `semgrep-configs` | `p/default` | Space-separated. Only registry packs (`p/...`, `r/...`) or a `.yml` rule file in the repo; anything else is refused before Semgrep runs. |
| `sbom` | `true` | |
| `sbom-retention-days` | `14` | Artifacts count against the free plan's 500 MB of storage. |
| `dast` | `false` | Turn on for a repo that serves a web app. |
| `dast-target` | `http://127.0.0.1:8080/` | Only `http(s)` on `localhost` or `127.0.0.1`; anything else is refused before ZAP runs. |
| `dast-rules` | empty | A file in the repo that silences single ZAP rules. Each line: rule id, tab, `IGNORE`, tab, reason in brackets, like `10096<TAB>IGNORE<TAB>(public timestamps)`. Only `IGNORE` is accepted and every line needs a reason; the job prints how many rules it ignored. High-risk alerts still block unless their rule is ignored here, so review this file like code (DECISIONS D14). |
| `dast-start` | empty | A `.sh` file in the repo that builds and serves the app, run with bash in the background. It must keep running (end it with `exec`); the job fails if it exits before the scan ends. |

### DAST

The `dast` job checks out the repo, runs `dast-start`, waits up to two minutes for `dast-target` to answer, then runs `zap-baseline.py` against it. The baseline scan spiders the app and inspects the responses; it sends no attacks. ZAP runs with `-silent`, so it uses only what is in the pinned image and fetches no add-on updates. The gate blocks on High alerts and prints the rest (DECISIONS D10, D11).

## AI triage harness (not wired into the workflow)

`triage/` is the testable half of the "agent triages, human merges" idea (DECISIONS D19). It builds the prompt, reads a model's answer strictly, renders a PR comment and measures answers against a hand-labelled set. It has no model client, no API key and posts nothing.

    python -m triage measure triage/labelled/synthetic.json --answers triage/labelled/scripted_answers.json

- The prompt puts scanner and repo text in one JSON block marked as data; a finding that contains the end marker is neutralised.
- A reply that is not exactly `{"verdict", "reason"}` counts as `needs_human`.
- The number to watch is `unsafe_dismissals`: a real finding called a false positive. The command exits 1 if there are more than `--max-unsafe` (default 0).
- The 24 labelled findings are **synthetic, on fictional code, and labelled by Claude, not by a person**. The scripted answers are wrong on purpose in four places (one unsafe dismissal). The result (agreement 0.875, false-positive precision 0.875) shows the harness works. It says nothing about any real model or about real repos.

To go live (see NEXT.md): a real labelled set from real repos, a model client with an API key and a spend cap, and a job with `pull-requests: write` on same-repo PRs. None of that is here.

## Run it locally before every push

`scripts/check.sh` runs the same stages, pins and gates on your machine, so you know the result before anything is pushed:

```
scripts/check.sh                 # tests, secrets, deps, sast; prints a PASS/FAIL line per stage
scripts/check.sh --with-sbom     # also build the SBOM
scripts/check.sh --skip sast     # leave a stage out; the summary says SKIPPED
scripts/check.sh --install-hook  # run it on every git push (skip once with git push --no-verify)
```

Run it before every push or PR and paste the summary block into the PR body. Any FAIL exits 1. It needs bash, git, curl, python3 and Docker (Semgrep runs in its pinned image); a missing Docker is a FAIL, not a silent pass. Tools are downloaded once, sha256-checked, into `~/.cache/appsec-check/`. Per-repo settings (test command, lockfiles, Semgrep packs) go in `.appsec-check.env`. The file is rendered from `src/check.sh.in` like the workflow, so edit that and run `python3 scripts/render.py`; to adopt it elsewhere, copy `scripts/check.sh` and write that repo's `.appsec-check.env`. It does not run DAST.

## Jenkins

[`jenkins/Jenkinsfile`](jenkins/Jenkinsfile) is the same pipeline for Jenkins: stages `secret-scan`, `dependency-scan`, `sast`, `sbom` and `dast`, with the same tool versions, checksums, image digests, step scripts and gates (DECISIONS D12). Copy it into a repo as its `Jenkinsfile` and set the options at the top of its `environment` block; they have the same names and defaults as the workflow inputs.

It needs a Linux agent with bash, curl, tar, sha256sum, python3 and a docker CLI with access to a daemon, plus the Pipeline and Git plugins. Every stage runs even when an earlier one fails, and any failure fails the build. The SBOM is archived as a build artifact.

Tested on Jenkins 2.580.3 (LTS, JDK 21) in Docker on Dec 6: a clean copy of a small Node demo app passed, and a copy with a planted secret, vulnerable dependencies, `shell=True` and a page with a test card number failed in all four gate stages. Details in PROGRESS.md.

## Try the gates in a browser

`web/` is a page that runs a JavaScript copy of the three gate scripts (DECISIONS D20). You pick a situation, such as an old dependency or a scan that broke, or edit a sample scanner report, and it shows what each gate prints, how it exits, and which of the five jobs fail. You can also move the blocking line on the page to see what it would change. Every report on it is a hand-written sample, and it makes no network requests.

```
python3 -m http.server --bind 127.0.0.1 --directory web 8080     # then open http://127.0.0.1:8080/
```

The page's copy is checked against the Python gates by tests that run both on the same reports and fail on any difference, and by a script that edits the copy wrongly on purpose to see whether the tests notice. [web/README.md](web/README.md) has the files, those results and where the copy differs from the Python.

## How it is built

A called workflow runs in the caller's checkout, so it can't read scripts from this repo. The gates in [`gates/`](gates/) and the step scripts in [`steps/`](steps/) are written into the workflow and the Jenkinsfile at render time: edit [`src/appsec.yml.in`](src/appsec.yml.in), [`src/Jenkinsfile.in`](src/Jenkinsfile.in), a step or a gate, then run `python3 scripts/render.py`. A test fails if either committed file is stale (DECISIONS D2, D12).

```
pip install -r requirements-dev.txt
python3 scripts/render.py --check
pytest -q
```

The tests cover the gates (thresholds, aliases, fail-closed cases), the render step, the Jenkinsfile (same pins as the workflow, single-quoted `sh` steps, every step script present), workflow hygiene (SHA pins, read-only token, no persisted credentials, checksums, timeouts, no `${{ }}` inside scripts), and the input handling, by running the real step scripts in bash against stub scanners. This repo's own CI runs the pipeline on itself. The tests for the browser page (`tests/test_web_*.py`) run its copy of the gates with node, so they are skipped on a machine without node and fail in CI if node is missing.

## Adoption

These are the PRs to open in each repo, after this one merges and step 1 above is done. None are opened yet. Each was dry-run locally with the real tools and passed (see PROGRESS.md).

| Repo | Change | Notes |
|---|---|---|
| agent-identity-lab | Replace `secret-scan`, `dependency-scan` and `sast` with one `appsec` job ([example](examples/agent-identity-lab.yml)). Remove `scripts/osv_gate.py`, `scripts/semgrep_gate.py`, their tests, `requirements-sast*.txt`, and the two CI checks in `test_repo_hygiene.py` that look for them. | Picks up the Semgrep severity fix (DECISIONS D4). Update its DECISIONS D14 and D20 to point here. |

Cost: each run is about four extra jobs, five with DAST. Private repos on GitHub Free get 2,000 Actions minutes a month, billed per job rounded up to the minute, so a push costs roughly 4 to 6 minutes across the pipeline. Every job has a timeout.

## Known limits

- **Public on purpose.** GitHub doesn't let a public repo call a workflow from a private one, so this repo is public so that public repos can use it. Anything in its history is public too.
- **No CodeQL, no rulesets, no required checks.** CodeQL and branch rulesets need a paid plan on private repos. Nothing stops a merge with a red pipeline except the reviewer.
- **Semgrep rules aren't pinned.** Registry packs are fetched at run time, so a rule update can change results between runs. The image itself is pinned.
- **Dependabot can't update the scanners.** It updates action SHAs but not the binary versions, checksums or the Semgrep digest; those are bumped by hand (DECISIONS D6). And it edits the rendered workflow, so its PRs need the change copied into `src/` and a re-render.
- **No AI triage yet.** The original idea has an agent triage findings and comment on PRs, with precision measured. That needs a write token and a model API, so it is in NEXT.md.
- **DAST is a baseline only.** Passive rules from the release add-on, no active attacks, no login. ZAP's beta passive rules don't run because `-silent` stops the add-on download (D11). The rules file can silence single rules but not promote them: only `IGNORE` is accepted (D14).
- **The `dast` job can't install anything first.** `dast-start` runs with the tools the runner already has. A repo that needs a specific Node or Python version has to handle it in that script.
- **Jenkins was tested once, locally.** One Jenkins version, one agent (the controller itself, running as root with the Docker socket mounted). Gitleaks needs the full history, so the Jenkins checkout must not be shallow. With Docker run through a socket from a containerized agent, the workspace path must be the same inside and outside the container. The test setup used a wrapper around `docker` that is not in this repo.
- **`scripts/check.sh` copies drift.** Each adopting repo holds its own copy, with the pins inside it. Re-copy it when the pins here change (DECISIONS D6 pins are still bumped by hand). It covers tests, secrets, deps, SAST and the SBOM, not DAST.
- **The GitHub Actions `dast` job hasn't run on GitHub.** Its step script was run locally with the real ZAP image (PROGRESS.md), but not on a GitHub runner.
- **Findings are logs and a job summary, not issues.** Results print in the job log, the gate output is copied to each job's summary page on GitHub (not in Jenkins), and the SBOM is an artifact. Code scanning alerts (SARIF upload) need GitHub Advanced Security on private repos.
- **AI triage is a harness only.** No model client, no workflow job, no comments posted. Its labelled set is synthetic and labelled by Claude (D19).
- **The browser page runs a copy of the gates, not the gates.** It is JavaScript beside the Python, kept honest by tests and not by sharing code, and it differs in a few small ways that `web/README.md` lists (the wording of a JSON error, the NaN and Infinity words, how large numbers print). It runs the gates only, never gitleaks, OSV-Scanner, Semgrep, Syft or ZAP, and its reports are hand-written samples, so it says nothing about what a scanner would find in your repo. Its moved-line controls are a what-if on the page; the real gates do not take them (D20).

Built with Claude Code and reviewed by Andrew Goldstein.
