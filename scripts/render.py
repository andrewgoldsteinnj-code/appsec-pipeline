"""Render the pipeline files from their sources (DECISIONS D2, D12).

  src/appsec.yml.in  -> .github/workflows/appsec.yml  (GitHub Actions)
  src/Jenkinsfile.in -> jenkins/Jenkinsfile           (Jenkins)
  src/check.sh.in    -> scripts/check.sh              (local check, no CI needed)

A called workflow runs in the caller's checkout, so it can't read files from this
repo. The gates and step scripts are therefore written in at render time: each
`@@FILE path@@` line becomes that file's text at the marker's indentation. Both
outputs take the same files, so the two pipelines run the same code.

Usage: python3 scripts/render.py          # write both files
       python3 scripts/render.py --check  # exit 1 if a committed file is stale
Stdlib only.
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src" / "appsec.yml.in"
TARGET = ROOT / ".github" / "workflows" / "appsec.yml"
JENKINS_SOURCE = ROOT / "src" / "Jenkinsfile.in"
JENKINS_TARGET = ROOT / "jenkins" / "Jenkinsfile"
CHECK_SOURCE = ROOT / "src" / "check.sh.in"
CHECK_TARGET = ROOT / "scripts" / "check.sh"
MARKER = re.compile(r"^(?P<indent>[ ]*)@@FILE (?P<path>[\w./-]+)@@$")
HEREDOC_END = "GATE_EOF"
# In the Jenkinsfile, files land inside Groovy triple-single-quoted strings.
# Groovy still reads backslash escapes there, and three quotes end the string,
# so neither may appear in a file that goes in.
GROOVY_UNSAFE = ("\\", "'" * 3)


def render(source: str, root: pathlib.Path = ROOT, groovy: bool = False) -> str:
    out = []
    for line in source.splitlines():
        m = MARKER.match(line)
        if not m:
            out.append(line)
            continue
        path = (root / m["path"]).resolve()
        if root.resolve() not in path.parents:
            raise ValueError(f"marker points outside the repo: {m['path']}")
        body = path.read_text(encoding="utf-8")
        if HEREDOC_END in body:
            raise ValueError(f"{m['path']} contains the heredoc terminator {HEREDOC_END}")
        if groovy and any(bad in body for bad in GROOVY_UNSAFE):
            raise ValueError(f"{m['path']} contains a backslash or three single quotes, which Groovy would change")
        for inner in body.splitlines():
            out.append(m["indent"] + inner if inner.strip() else "")
    return "\n".join(out) + "\n"


def outputs() -> list[tuple[pathlib.Path, str]]:
    return [
        (TARGET, render(SOURCE.read_text(encoding="utf-8"))),
        (JENKINS_TARGET, render(JENKINS_SOURCE.read_text(encoding="utf-8"), groovy=True)),
        (CHECK_TARGET, render(CHECK_SOURCE.read_text(encoding="utf-8"))),
    ]


def main(argv: list[str]) -> int:
    if argv not in ([], ["--check"]):
        print(__doc__, file=sys.stderr)
        return 2
    stale = 0
    for target, text in outputs():
        name = target.relative_to(ROOT)
        if argv == ["--check"]:
            if not target.exists() or target.read_text(encoding="utf-8") != text:
                print(f"{name} is stale. Run: python3 scripts/render.py")
                stale = 1
            else:
                print(f"{name} is up to date.")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            if target == CHECK_TARGET:
                target.chmod(0o755)
            print(f"wrote {name}")
    return stale


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
