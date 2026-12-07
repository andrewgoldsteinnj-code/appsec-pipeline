# AppSec pipeline: rules for Claude Code

Read DECISIONS.md before starting work. Log finished work in PROGRESS.md.

## Rules
- Build fresh. No code, configs or client details from any company or college.
- No secrets ever. Never commit keys, tokens or .env files.
- Edit `src/appsec.yml.in`, `src/Jenkinsfile.in`, `steps/` and `gates/`, never `.github/workflows/appsec.yml` or `jenkins/Jenkinsfile` by hand. Run `python3 scripts/render.py` after.
- Free tools only. Ask Andrew before adding any tool, action, dependency or anything that costs money.
- No third-party actions, no write permissions, no `pull_request_target`.
- Don't change other repos' workflows from here. List adoption changes in the README.
- The README lists known limits and says it was built with Claude Code and reviewed by Andrew Goldstein.
- Small and done beats big. New ideas go in NEXT.md.

## Workflow
- Work on a feature branch and open a draft PR. Never push to main.
- Tests must pass before finishing (a Stop hook runs `pytest -q`).
- Before every push or PR, run `scripts/check.sh` and paste its summary block into the PR description. GitHub Actions may be unavailable, so don't rely on it. `scripts/check.sh --install-hook` runs it on every push.
- Dev tools: `pip install -r requirements-dev.txt`.
