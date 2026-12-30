# Progress

## 2026-12-05: v0.1
- Reusable workflow `.github/workflows/appsec.yml` with four jobs: gitleaks, OSV-Scanner, Semgrep and a Syft SBOM. Rendered from `src/appsec.yml.in` and `gates/`.
- Gates taken from agent-identity-lab (D14, D20). The Semgrep gate now handles Semgrep's newer severity names (D4).
- 73 tests: gates, render, workflow hygiene, input handling (real step scripts run in bash against stub scanners), examples.
- Dry run, locally, with the real pinned tools and a stand-in runner that executes each job's `run:` steps:
  - Clean on all four repos with the inputs in `examples/`: no secrets in any history, no OSV findings, 0 Semgrep findings.
  - Blocks a planted AWS key (gitleaks, exit 1), PyYAML 5.3 and requests 2.19.0 (3 blocking OSV findings), and `subprocess.call(..., shell=True)` (Semgrep ERROR).
  - Fails closed on a repo with no lockfile (OSV exit 128) and on inputs that look like flags.
  - With `p/default`, a small Node demo app gets 2 MEDIUM `dependabot-missing-cooldown` findings, which the old gate blocked. That is how D4 was found.
- Self-test CI calls the workflow on this repo.

## 2026-12-06: v0.2, DAST and Jenkins
- `dast` job: OWASP ZAP 2.17.1 baseline scan, pinned by digest, run with `-silent`, gated by `gates/zap_gate.py` (DECISIONS D10, D11). Opt-in, local targets only.
- `jenkins/Jenkinsfile`: the same five stages, pins and gates (D12). Step scripts moved into `steps/` and are rendered into both files.
- 144 tests (was 73): the ZAP gate, DAST input handling run as real bash against stub docker and curl, and the Jenkinsfile (render, matching pins, single-quoted `sh`, every step script in both).
- ZAP, run directly with the rendered workflow step against a small Node demo app served by its own `scripts/serve.mjs`: 0 blocking, 2 Medium (`frame-ancestors` not set, `X-Frame-Options` missing), 1 Info. Against a planted page with a test card number and password hashes: 3 High (PII Disclosure, Hash Disclosure MD5 Crypt and BCrypt), blocked.
- Jenkins, run for real: Jenkins LTS (2.580.3, JDK 21) in Docker with the Pipeline and Git plugins, jobs from local git copies of a small Node demo app, Semgrep and ZAP through the host's Docker daemon.
  - Clean copy: SUCCESS in 30 s. 5 commits scanned, no leaks; no known vulnerabilities in `package-lock.json`; 0 Semgrep findings with the TypeScript packs; SBOM archived; ZAP 0 blocking. This copy served the prebuilt site with `python3 -m http.server` because the test agent had no Node.
  - Planted copy: FAILURE, with every gate stage failing and the SBOM stage still running: gitleaks found a fake AWS key in history, OSV blocked 13 findings (PyYAML 5.3, requests 2.19.0 and its pinned dependencies), Semgrep blocked `shell=True`, ZAP blocked the 3 High alerts.
  - Local-only workarounds, not in the repo: the sandbox reaches the internet only through an egress proxy with its own CA, so the Jenkins image had the CA added and a `docker` wrapper added proxy settings to containers. Jenkins ran as root with `/var/run/docker.sock` mounted and `JENKINS_HOME` at the same path inside and out, so `docker run -v` paths matched.
  - Found by the first Jenkins run: a server left running on port 8080 answered in place of the app, and the scan passed on the wrong site. The ZAP step now fails if `dast-start` exits before the scan ends.
- Not run: the GitHub Actions jobs on GitHub (CI was not used this session). The `dast` job's step scripts were run locally as above.

## 2026-12-07: local check
- `scripts/check.sh` (rendered from `src/check.sh.in`, DECISIONS D13): tests, secrets, deps, sast, optional sbom; PASS/FAIL summary; `--install-hook` for pre-push. 160 tests (was 144).
- Run on this repo: tests, gitleaks (3 commits, no leaks), OSV (requirements-dev.txt, none), Semgrep (212 rules, 0 findings): all PASS. In the sandbox Semgrep needed a docker wrapper for the egress proxy CA; the wrapper is not in the repo. Without Docker running, the sast stage FAILs as designed.

## 2026-12-07: job summary and ZAP rules file (D14)
- `steps/run_gate.sh`: the three gates now also write to the job summary on GitHub. Same exit codes. Rendered into the workflow and the Jenkinsfile.
- `dast-rules` input (and `DAST_RULES` in Jenkins): IGNORE-only rules file with a reason on every line. 17 new tests run the real step in bash (177 pass).
- Not run on GitHub (Actions billing). The summary step's real bash behavior is tested locally.

## 2026-12-16: portfolio wording cleanup
- Removed billing talk and sandbox detail from the README.

## 2026-12-16: AI triage harness (D19)
- `triage/` (prompt, models, measure, comment, CLI), 24 synthetic labelled findings, scripted answers. Suite is at 193 passing, up from 174 (19 new, some parametrised).
- Broke it on purpose: loosen reply parsing (caught), remove the end-marker cleanup (caught), remove the mention escape (caught), stop counting unsafe dismissals (3 tests failed).
- Not built: model client, API key use, workflow job, comment posting, real labelled set.

## 2026-12-30: browser page for the gates (D20)
- `web/`: a static page with a JavaScript copy of the three gates, 16 hand-written sample reports in 8 situations, and "move the line" controls that start at today's line. No dependency, no request, no storage, strict content security policy. The gates, `steps/`, `src/` and the rendered files are unchanged.
- Suite is at 338 passing, up from 193 (145 new, many parametrised). The copy and the Python agree on the 16 samples, 27,000 generated reports and 6,400 changed samples. Separate runs of 160,000 more generated reports also showed no difference.
- Fuzzing found differences the first tests missed, all fixed in the copy and kept in the generator: Python's `float()` reads digits of any script, `repr()` escapes non-printing characters, `strip()` removes characters that `trim()` keeps, and Python sorts by code point where JavaScript sorts by UTF-16.
- A bug in my own tests: values in the generator's pools were shared between cases, so one case could change them (once, put a list inside itself) and a test passed or failed depending on what ran before it. `pick` now returns copies, and a test checks the pools are untouched and the cases repeat.
- Deliberate-edit experiment: 64 small wrong edits to the copy, one at a time. 62 caught. 2 pass and are listed as harmless with the reason. The first run called two Semgrep what-if edits caught, but only because of the shared-values bug; the corrected run showed no test covered them, so `tests/test_web_options.py` was added (every combination of the controls against a written model) and seven more edits aimed at the controls. The script now runs a control first and counts only a failed comparison or a dead copy as a catch.
- Moved the stray AI-triage bullet above the credit line in the README, and added `/web/` to CODEOWNERS.
- Not done: this change has not run on a GitHub runner yet, only here. The CI guard fails a test if the runner has no node, so a skipped comparison would show up. Hosting the page on the portfolio site is a separate PR in that repo.
