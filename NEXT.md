# Next

Ideas that are out of scope for v0.1. Each one needs Andrew's go-ahead.

- **AI triage, remaining part (D9, D19).** The harness is built. What is left: A separate, opt-in job that reads the gate output and asks a model to sort each finding into "fix", "false positive" or "needs a human", then comments on the PR. Needs a `pull-requests: write` token and a model API key as a secret, so it would run only on PRs from the same repo, never on forks. Measure precision against a hand-labelled set of findings from real repos before trusting it.
- **Stale pin check.** A weekly scheduled job that compares the pinned gitleaks, OSV-Scanner, Syft and Semgrep versions with their latest releases and fails (or opens an issue, which needs a write token) when one is behind.
- **zizmor** for GitHub Actions security findings in callers' workflows. Free; a new tool, so it needs approval.
- **Pin Semgrep rules.** Download the rule packs at a fixed version into the repo, or keep a local rules file, so results don't change between runs.
- **License check.** OSV-Scanner's `--licenses` allowlist, reported, not blocking at first.
- **Go public with the first public caller** (DECISIONS D1), then add SARIF upload and a ruleset on main, which are free on public repos.
- **Promote ZAP rules** (set a rule to FAIL). Today the rules file only accepts IGNORE (D14).
- **Authenticated and active DAST.** A context file for logged-in scans, and `zap-full-scan.py` against a disposable local build. Active scanning sends attacks, so local targets only, and it needs its own threshold.
- **Run Node apps in the `dast` job.** The start script uses whatever the runner has. A `dast-node-version` input would need `actions/setup-node`, a new pinned action.
- **Jenkins agent image.** A pinned agent image with bash, curl, python3 and the docker CLI, so callers don't build their own.
- **Real scanner reports on the gate page.** The sample reports on `web/` are hand-written. Once a public repo has a clean run, add one real report per scanner, after checking each holds nothing private, and say which run it came from.
- **One source for the gate logic.** The page's copy of the gates is written by hand and checked against the Python by tests (D20). A copy made from the Python, or one shared source, would remove the drift risk. It needs a build step or a new tool, so it needs approval.
