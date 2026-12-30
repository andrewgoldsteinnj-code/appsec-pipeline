# Try the gates in a browser

A static page that runs a JavaScript copy of the three gate scripts. Pick a situation, or edit the scanner reports, and see what each gate prints, how it exits, and which of the five jobs fail. It makes no requests, keeps nothing, and every report on it is a hand-written sample. DECISIONS D20 has the reasons.

Run it locally:

    python3 -m http.server 8080 --bind 127.0.0.1 --directory web

then open http://127.0.0.1:8080/. Opening `index.html` from disk also works.

## Files

| File | What it is |
|---|---|
| `index.html`, `style.css`, `app.js` | The page. `app.js` puts text on the page with `textContent` and `setAttribute` only, never as markup. |
| `gates.js` | The copy of `gates/osv_gate.py`, `gates/semgrep_gate.py` and `gates/zap_gate.py`, plus a function that runs the five jobs. Also loads in node. |
| `samples.json`, `samples/*.json` | The 16 sample reports and the 8 situations built from them. Edit these. |
| `samples.js` | Generated from the two above by `python3 scripts/make_web_samples.py`. Do not edit by hand. A test fails if it is stale. |
| `parity-check.js` | Run by the tests with node, never by the page. |

## What the page adds to the gates

Two things are the page's own, not the pipeline's. Both are labelled that way on the page.

- **A reason beside each finding**, such as "Blocks: severity HIGH is at or above the line and a fixed release exists."
- **"Move the line" controls**, to see what a different threshold would do. The page starts at the line the pipeline has today (DECISIONS D3, D4, D10) and says so when it is moved. The real gates do not take these options.

## How the copy is kept honest

The page cannot call Python, so it carries a copy, and a copy can drift. These tests hold it to the real Python gates, and for the controls the Python does not have, to a written model. The comparisons run the gate and the copy on the same report text and fail on any difference in the printed lines or the exit code:

- `tests/test_web_parity.py`: the 16 samples through the gate scripts themselves; 27,000 generated reports (9,000 of the right shape only, 9,000 with an occasional value of the wrong type, and 9,000 where wrong-typed values are common, so the gates often fail closed or crash); and 6,400 changed samples, each with a field deleted or replaced. It also checks that a lower line never blocks less, that each switch moves in one direction, that options the page does not allow are ignored, and what each situation does to the five jobs.
- `tests/test_web_options.py`: the "move the line" controls, one finding at a time over every combination, against a small model written from the wording on the page. The real gates have no such options, so the parity tests cannot check them.
- `tests/test_web_samples.py`: what the real gates do with each sample, so a sample's title cannot drift from its behaviour, and that every sample says it is made up.
- `tests/test_web_page.py`: the content security policy, no inline script or style, no call that writes markup, makes a request or keeps data, no address except the link to this repo, every id and label present, the controls start at today's line, and the page's own limits text.

Those tests need node. In CI a missing node fails a test, so the comparison cannot be skipped by accident.

### Deliberate edits

`python3 scripts/mutate_web_copy.py` makes one small wrong edit at a time to a temporary copy of `gates.js` (a threshold moved by one, a sort order swapped, a switch ignored) and runs the parity and options tests against it. It first runs the tests on an unedited copy, and it counts as a catch only a failed comparison or a copy that stopped working, so a broken test cannot pass for a catch. It takes about five minutes and is not part of the test run; a test only checks that every edit still applies.

On the last run there were 64 edits: 62 were caught and 2 passed the tests. The 2 are listed in the script with the reason each changes nothing a visitor can see (a tie between equal severities, and a lookup of keys that no report uses and every object inherits).

The first full run found two edits to the move-the-line controls that no test noticed, because the parity tests only run at today's line. That is why `tests/test_web_options.py` exists.

## Where the copy differs from the Python, on purpose

- The text after "FAIL: could not read ... report:" is the browser's own JSON error, not Python's. The tests compare the part before it.
- Python's JSON reader also accepts the words NaN, Infinity and -Infinity. The browser's does not, so a report containing them is unreadable here and readable there.
- Numbers print the way JavaScript prints them. `1.0` prints as `1` (Python: `1.0`), `1e16` as `10000000000000000` (Python: `1e+16`), a number too large for a float as `Infinity` (Python: `inf`), and an integer above 2^53 loses its last digits.
- JSON nested thousands of levels deep can be refused by Python and read by the browser. The depth where Python gives up depends on its version.
- Characters are classified by the browser's Unicode tables, Python's by its own. They agree except for characters added to Unicode very recently.

What the copy reproduces on purpose, because the fuzzing found it: `float()` reads digits of any script (an Arabic-Indic digit in a score), `str.strip()` removes some control characters that `trim()` keeps, strings sort by code point, and `repr()` escapes non-printing characters.

## Limits

- It runs the gates only. It does not run gitleaks, OSV-Scanner, Semgrep, Syft or ZAP, so it says nothing about what a scanner would find in a repo.
- The sample reports follow the field names each gate reads. They are hand-written, not scanner output, and leave out fields the gates ignore.
- The secret and web-scan switches stand in for jobs that do not read a report here. gitleaks blocks on any finding, and the web scan is off unless a repo turns it on.
- One page, one browser tab. Nothing is saved, so a reload starts again.

Built with Claude Code.
