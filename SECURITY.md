# Security

Report a problem by opening an issue on this repo. Don't post a working exploit or a secret in a public issue.

## What this repo does to keep the pipeline itself safe
- Actions pinned to full commit SHAs; scanner binaries pinned by version and sha256; the Semgrep image pinned by digest.
- Every workflow token is `contents: read`; checkouts don't keep the token (`persist-credentials: false`).
- Caller inputs reach scripts through environment variables only and are checked before use (DECISIONS D7).
- No secrets are used or needed. No data leaves the runner except: downloads of the pinned tools, Semgrep rule packs from the Semgrep registry (metrics off), and OSV's vulnerability API, which receives package names and versions.
- `tests/test_workflow.py` checks all of the above.

## Changing a tool version
Take the new checksum or digest from the project's own release page, put it in `src/appsec.yml.in` with a comment saying where it came from, re-render, and list the change in the PR. Andrew approves any new tool before it goes in.

## Known issues
None open.
