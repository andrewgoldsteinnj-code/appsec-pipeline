"""Tests for the browser page itself (web/, DECISIONS D20): what it may load, what it may call, and what it says.

The page must run only in the browser. Its content security policy forbids every request, and these
tests check that the page's own files stay inside that: no inline script or style, no calls that
write markup, make requests or keep data, and no address that is not the repo's own link.
"""
import os
import re
from html.parser import HTMLParser

import pytest

import web_support as ws

WEB = ws.WEB
INDEX = (WEB / "index.html").read_text(encoding="utf-8")
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; base-uri 'none'; form-action 'none'"
OWN_LINK = "https://github.com/andrewgoldsteinnj-code/appsec-pipeline"
GATES = ("osv", "semgrep", "zap")

# Files of the page that are code or text; samples.js and samples.json carry sample reports, which
# hold http://localhost:8080 addresses on purpose.
PAGE_FILES = ["index.html", "app.js", "gates.js", "style.css", "parity-check.js"]
ALL_TEXT_FILES = PAGE_FILES + ["samples.js", "samples.json", "README.md"]

BANNED = [
    r"\.innerHTML", r"\.outerHTML", r"insertAdjacentHTML", r"document\.write", r"createContextualFragment", r"DOMParser",
    r"\beval\s*\(", r"new\s+Function", r"\bimport\s*\(",
    r"\bfetch\s*\(", r"XMLHttpRequest", r"WebSocket", r"sendBeacon", r"postMessage", r"window\.open",
    r"\blocalStorage\b", r"\bsessionStorage\b", r"\bindexedDB\b", r"document\.cookie", r"\bnavigator\b", r"\blocation\b",
    r"\bsetTimeout\b", r"\bsetInterval\b",
]


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids = []
        self.labels_for = set()
        self.wrapped = set()
        self.controls = []
        self.scripts = []
        self.links = []
        self.anchors = []
        self.style_tags = 0
        self.inline_style = 0
        self.handlers = []
        self.selected = {}
        self.checked = {}
        self.options = {}
        self.buttons = []
        self._label_depth = 0
        self._script = None
        self._select = None
        self._option = None
        self._button = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.append(a["id"])
        if "style" in a:
            self.inline_style += 1
        self.handlers += [k for k in a if k.startswith("on")]
        if tag == "style":
            self.style_tags += 1
        if tag == "script":
            self._script = {"attrs": a, "body": ""}
            self.scripts.append(self._script)
        if tag == "link":
            self.links.append(a)
        if tag == "a":
            self.anchors.append(a.get("href", ""))
        if tag == "label":
            self._label_depth += 1
            if "for" in a:
                self.labels_for.add(a["for"])
        if tag in ("input", "select", "textarea"):
            self.controls.append((tag, a))
            if self._label_depth and "id" in a:
                self.wrapped.add(a["id"])
            if tag == "input" and a.get("type") == "checkbox" and "id" in a:
                self.checked[a["id"]] = "checked" in a
        if tag == "select":
            self._select = a.get("id")
            self.options[self._select] = []
        if tag == "option" and self._select:
            self._option = {"value": a.get("value"), "text": "", "selected": "selected" in a}
            self.options[self._select].append(self._option)
        if tag == "button":
            self._button = {"id": a.get("id"), "text": ""}
            self.buttons.append(self._button)

    def handle_endtag(self, tag):
        if tag == "script":
            self._script = None
        if tag == "label":
            self._label_depth -= 1
        if tag == "select":
            self._select = None
        if tag == "option":
            self._option = None
        if tag == "button":
            self._button = None

    def handle_data(self, data):
        if self._script is not None:
            self._script["body"] += data
        if self._option is not None:
            self._option["text"] += data
        if self._button is not None:
            self._button["text"] += data


@pytest.fixture(scope="module")
def page():
    p = Page()
    p.feed(INDEX)
    return p


def test_content_security_policy_forbids_every_request():
    metas = re.findall(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)">', INDEX)
    assert metas == [CSP]


def test_scripts_and_styles_are_all_local_files(page):
    assert page.style_tags == 0 and page.inline_style == 0
    assert page.handlers == []
    assert [s["attrs"].get("src") for s in page.scripts] == ["gates.js", "samples.js", "app.js"]
    assert all(s["body"].strip() == "" for s in page.scripts)
    assert [(l.get("rel"), l.get("href")) for l in page.links] == [("stylesheet", "style.css")]
    for name in ("gates.js", "samples.js", "app.js", "style.css"):
        assert (WEB / name).is_file()
    assert "javascript:" not in INDEX.lower()


def test_the_only_link_out_is_the_repo(page):
    assert page.anchors == [OWN_LINK]


@pytest.mark.parametrize("name", PAGE_FILES)
def test_no_address_in_the_page_files_except_the_repo_link(name):
    text = (WEB / name).read_text(encoding="utf-8")
    found = re.findall(r"https?:[^\s\"'<>)]*", text)
    allowed = [OWN_LINK] if name == "index.html" else []
    assert found == allowed


@pytest.mark.parametrize("name", ["app.js", "gates.js"])
@pytest.mark.parametrize("pattern", BANNED)
def test_scripts_do_not_call_what_the_policy_forbids(name, pattern):
    text = (WEB / name).read_text(encoding="utf-8")
    assert re.search(pattern, text) is None, f"{name} uses {pattern}"


def test_page_script_puts_text_in_with_text_nodes_only():
    text = (WEB / "app.js").read_text(encoding="utf-8")
    assert "textContent" in text and "append(" in text
    assert "setAttribute" in text
    # el() is the one place a node is built, and it never takes markup.
    assert "createElement" in text and "innerHTML" not in text


def test_ids_are_unique_and_every_id_the_script_asks_for_exists(page):
    assert len(page.ids) == len(set(page.ids))
    js = (WEB / "app.js").read_text(encoding="utf-8")
    asked = set(re.findall(r'\$\("([a-z-]+)"\)', js))
    suffixes = re.findall(r'\$\(gate \+ "(-[a-z]+)"\)', js)
    assert suffixes, "the script builds ids from the gate name"
    for gate in GATES:
        asked |= {gate + s for s in suffixes}
    asked |= set(re.findall(r'"((?:osv|semgrep|zap)-[a-z]+)"', js))
    assert asked <= set(page.ids), sorted(asked - set(page.ids))


def test_every_control_has_a_label_and_every_button_has_text(page):
    for tag, a in page.controls:
        if a.get("type") == "hidden":
            continue
        assert a.get("id") in page.labels_for | page.wrapped or "aria-label" in a, (tag, a)
    assert page.labels_for <= set(page.ids)
    assert all(b["text"].strip() for b in page.buttons)
    assert all(b["id"] for b in page.buttons)


def test_the_page_says_what_it_is_and_what_it_is_not():
    flat = re.sub(r"\s+", " ", INDEX)
    for phrase in [
        "made-up sample",
        "No server runs, nothing leaves your browser",
        "a JavaScript copy of the three gate scripts",
        "kept honest by a test that runs both on the same reports",
        "not the Python itself",
        "It does not run gitleaks, OSV-Scanner, Semgrep, Syft or ZAP",
        "are this page's own, and are not part of the pipeline",
        "Built with Claude Code.",
    ]:
        assert phrase in flat, phrase
    assert "reviewed by" not in flat.lower()


def test_decisions_the_page_points_to_exist():
    decisions = (ws.ROOT / "DECISIONS.md").read_text(encoding="utf-8")
    for number in (3, 4, 10):
        assert f"DECISIONS D{number}" in INDEX
        assert re.search(rf"^## D{number}[: ]", decisions, re.M), number


def test_moved_line_controls_start_at_the_line_the_pipeline_has_today(page):
    if ws.NODE is None:
        pytest.skip("node is not installed")
    today = ws.js_today()
    first = {gate: [o for o in page.options[f"{gate}-from"] if o["selected"]] for gate in GATES}
    assert [o["value"] for o in first["osv"]] == [today["osv"]["blockFrom"]]
    assert [o["value"] for o in first["semgrep"]] == [today["semgrep"]["blockFrom"]]
    assert [o["value"] for o in first["zap"]] == [today["zap"]["blockFrom"]]
    assert page.checked["osv-unknown"] is today["osv"]["unknownBlocks"]
    assert page.checked["osv-needfix"] is today["osv"]["needFix"]
    assert page.checked["semgrep-unknown"] is today["semgrep"]["unknownBlocks"]
    assert page.checked["zap-fp"] is today["zap"]["falsePositivesCount"]
    assert page.checked["zap-nosite"] is today["zap"]["noSiteBlocks"]
    # The words "the pipeline today" sit on exactly the option that is today's line.
    for gate in GATES:
        labelled = [o["value"] for o in page.options[f"{gate}-from"] if "the pipeline today" in o["text"]]
        assert labelled == [today[gate]["blockFrom"]]


def test_the_two_switches_start_off_the_way_the_pipeline_has_them(page):
    # A repo runs the secret scan whether or not anything is in the history, and the web scan is off unless asked for.
    assert "secrets" in page.checked and "dast" in page.checked


@pytest.mark.parametrize("name", ALL_TEXT_FILES)
def test_plain_ascii_and_no_dashes_in_the_page_files(name):
    raw = (WEB / name).read_bytes()
    assert raw.isascii(), name
    text = raw.decode("ascii")
    assert "\u2014" not in text and "\u2013" not in text, name
    assert not re.search(r"\w\s--\s\w", text), name


def test_samples_js_loads_in_node_when_available():
    if ws.NODE is None:
        pytest.skip("node is not installed")
    import subprocess
    code = ("const vm=require('vm');const fs=require('fs');vm.runInThisContext(fs.readFileSync(process.argv[1],'utf8'));"
            "const s=globalThis.AppsecSamples;process.stdout.write(JSON.stringify([Object.keys(s.reports).length,s.scenarios.length]))")
    done = subprocess.run([ws.NODE, "-e", code, str(WEB / "samples.js")], capture_output=True, text=True, check=True)
    assert done.stdout == "[16,8]"


def test_node_is_present_in_ci():
    if os.environ.get("CI"):
        assert ws.NODE, "CI must have node, or the parity tests would be skipped without anyone noticing"
