"use strict";
/*
 * A JavaScript copy of the three gate scripts in gates/ (osv_gate.py, semgrep_gate.py, zap_gate.py).
 *
 * Each gate takes the text of a scanner's JSON report and answers like the Python script does: the
 * lines it prints, and its exit code (0 pass, 1 blocked, 2 could not read the report). A repo test
 * runs the Python and this copy on the sample reports and on thousands of generated reports and fails
 * on any difference (tests/test_web_parity.py, DECISIONS D20).
 *
 * The page adds two things the scripts do not have, so it can answer "what if the line were elsewhere":
 * an options object per gate, and a reason for each finding line. With the default options (TODAY) the
 * answer is the pipeline's. Any other option is the page's own and is not a setting of the pipeline.
 *
 * Python habits the scripts rely on are copied by the small helpers at the top (what counts as false,
 * what str() prints, what `x in y` and `.get` do to the wrong type), so odd reports end the same way.
 */
(function (root) {
  const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

  // ---- Python behaviour the gates rely on ----------------------------------------------------

  function isDict(x) {
    return x !== null && typeof x === "object" && !Array.isArray(x);
  }

  function typeName(x) {
    if (x === null || x === undefined) return "NoneType";
    if (typeof x === "boolean") return "bool";
    if (typeof x === "number") return Number.isInteger(x) ? "int" : "float";
    if (typeof x === "string") return "str";
    if (Array.isArray(x)) return "list";
    return "dict";
  }

  function truthy(x) {
    if (x === null || x === undefined || x === false || x === 0 || x === "") return false;
    if (Array.isArray(x)) return x.length > 0;
    if (isDict(x)) return Object.keys(x).length > 0;
    return true;
  }

  function orElse(x, fallback) {
    return truthy(x) ? x : fallback;
  }

  // dict.get: any other type has no .get
  function get(obj, key, fallback) {
    if (!isDict(obj)) throw new TypeError("'" + typeName(obj) + "' object has no attribute 'get'");
    return hasOwn(obj, key) ? obj[key] : fallback;
  }

  // for x in value: a list gives its items, a string its characters, a dict its keys
  function iter(x) {
    if (Array.isArray(x)) return x;
    if (typeof x === "string") return Array.from(x);
    if (isDict(x)) return Object.keys(x);
    throw new TypeError("'" + typeName(x) + "' object is not iterable");
  }

  // needle in container
  function contains(needle, container) {
    if (isDict(container)) return hasOwn(container, needle);
    if (typeof container === "string") return container.includes(needle);
    if (Array.isArray(container)) return container.some((item) => item === needle);
    throw new TypeError("argument of type '" + typeName(container) + "' is not iterable");
  }

  // container[key]
  function index(container, key) {
    if (isDict(container)) {
      if (!hasOwn(container, key)) throw new TypeError("KeyError: " + key);
      return container[key];
    }
    throw new TypeError("'" + typeName(container) + "' object is not subscriptable with a string");
  }

  function unhashable(x) {
    if (Array.isArray(x) || isDict(x)) throw new TypeError("unhashable type: '" + typeName(x) + "'");
  }

  // Python's repr() of a string escapes what str.isprintable() rejects: the categories Other and Separator, bar the plain space.
  const NOT_PRINTABLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}]/u;
  function reprStr(s) {
    const quote = s.includes("'") && !s.includes('"') ? '"' : "'";
    let out = quote;
    for (const ch of s) {
      const code = ch.codePointAt(0);
      if (ch === "\\") out += "\\\\";
      else if (ch === quote) out += "\\" + quote;
      else if (ch === "\n") out += "\\n";
      else if (ch === "\r") out += "\\r";
      else if (ch === "\t") out += "\\t";
      else if (ch !== " " && NOT_PRINTABLE.test(ch)) {
        if (code < 0x100) out += "\\x" + code.toString(16).padStart(2, "0");
        else if (code < 0x10000) out += "\\u" + code.toString(16).padStart(4, "0");
        else out += "\\U" + code.toString(16).padStart(8, "0");
      } else out += ch;
    }
    return out + quote;
  }

  function repr(x) {
    if (typeof x === "string") return reprStr(x);
    if (Array.isArray(x)) return "[" + x.map(repr).join(", ") + "]";
    if (isDict(x)) return "{" + Object.keys(x).map((k) => reprStr(k) + ": " + repr(x[k])).join(", ") + "}";
    return str(x);
  }

  // str(x). Numbers print the way JavaScript prints them, which matches Python for ordinary values.
  function str(x) {
    if (x === null || x === undefined) return "None";
    if (x === true) return "True";
    if (x === false) return "False";
    if (typeof x === "number") return String(x);
    if (typeof x === "string") return x;
    return repr(x);
  }

  // Python's str.strip() with no argument
  const SPACE = "\\t-\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
  const STRIP_RE = new RegExp("^[" + SPACE + "]+|[" + SPACE + "]+$", "g");
  function strip(s) {
    return s.replace(STRIP_RE, "");
  }

  // Python's float() reads decimal digits of any script (the Unicode category Nd), so turn them into 0 to 9 first.
  // Characters of that category come in unbroken runs of ten, starting at zero.
  const DECIMAL = /\p{Nd}/u;
  function asciiDigits(s) {
    return s.replace(/\p{Nd}/gu, (ch) => {
      const cp = ch.codePointAt(0);
      if (cp < 128) return ch;
      let start = cp;
      while (start > 0 && DECIMAL.test(String.fromCodePoint(start - 1))) start -= 1;
      return String((cp - start) % 10);
    });
  }

  // float(x), or null where Python would raise
  const FLOAT_RE = /^[+-]?(?:\d(?:_?\d)*(?:\.(?:\d(?:_?\d)*)?)?|\.\d(?:_?\d)*)(?:[eE][+-]?\d(?:_?\d)*)?$/;
  function toFloat(x) {
    if (typeof x === "boolean") return x ? 1 : 0;
    if (typeof x === "number") return x;
    if (typeof x === "string") {
      const s = asciiDigits(strip(x));
      if (/^[+-]?(?:inf|infinity)$/i.test(s)) return s[0] === "-" ? -Infinity : Infinity;
      if (/^[+-]?nan$/i.test(s)) return NaN;
      if (!FLOAT_RE.test(s)) return null;
      return Number(s.replace(/_/g, ""));
    }
    return null;
  }

  // sorted() on strings compares code points
  function compareCodePoints(a, b) {
    const x = Array.from(a, (c) => c.codePointAt(0));
    const y = Array.from(b, (c) => c.codePointAt(0));
    const n = Math.min(x.length, y.length);
    for (let i = 0; i < n; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
    return x.length === y.length ? 0 : x.length < y.length ? -1 : 1;
  }
  function sorted(list) {
    return list.slice().sort(compareCodePoints);
  }

  // ---- options -------------------------------------------------------------------------------

  const OSV_FROM = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const SEMGREP_FROM = ["top", "middle", "low"];
  const ZAP_FROM = ["3", "2", "1", "0"];

  // What the pipeline does today (DECISIONS D3, D4, D10).
  const TODAY = Object.freeze({
    osv: Object.freeze({ blockFrom: "HIGH", unknownBlocks: true, needFix: true }),
    semgrep: Object.freeze({ blockFrom: "top", unknownBlocks: true }),
    zap: Object.freeze({ blockFrom: "3", falsePositivesCount: false, noSiteBlocks: true }),
  });

  const ALLOWED = {
    osv: { blockFrom: OSV_FROM },
    semgrep: { blockFrom: SEMGREP_FROM },
    zap: { blockFrom: ZAP_FROM },
  };

  function settle(gate, opts) {
    const base = TODAY[gate];
    const out = Object.assign({}, base);
    if (!isDict(opts)) return out;
    for (const key of Object.keys(base)) {
      if (!hasOwn(opts, key)) continue;
      const value = opts[key];
      if (typeof base[key] === "boolean") {
        if (typeof value === "boolean") out[key] = value;
      } else if (ALLOWED[gate][key].includes(value)) {
        out[key] = value;
      }
    }
    return out;
  }

  function isToday(gate, o) {
    return Object.keys(TODAY[gate]).every((k) => o[k] === TODAY[gate][k]);
  }

  function result(exit, lines, err) {
    return { exit: exit, lines: lines, err: err || [], crashed: false };
  }

  function crash(lines, error) {
    return { exit: 1, lines: lines, err: ["Traceback: " + error.message], crashed: true };
  }

  // ---- OSV-Scanner: gates/osv_gate.py ------------------------------------------------------------

  const RANK = { UNKNOWN: -1, LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
  const RELEASE_RANGES = new Set(["ECOSYSTEM", "SEMVER"]);

  function normName(name) {
    return str(name).replace(/[-_.]+/g, "-").toLowerCase();
  }

  function label(value) {
    const text = strip(truthy(value) ? str(value) : "").toUpperCase();
    if (text === "MODERATE") return "MEDIUM";
    return hasOwn(RANK, text) ? text : "UNKNOWN";
  }

  function fromScore(value) {
    const score = toFloat(value);
    if (score === null) return "UNKNOWN";
    if (score >= 9.0) return "CRITICAL";
    if (score >= 7.0) return "HIGH";
    if (score >= 4.0) return "MEDIUM";
    if (score > 0) return "LOW";
    return "UNKNOWN";
  }

  function higher(a, b) {
    return RANK[a] >= RANK[b] ? a : b;
  }

  function fixes(vuln, pkg) {
    const out = new Set();
    for (const affected of iter(orElse(get(vuln, "affected", null), []))) {
      const named = get(orElse(get(affected, "package", null), {}), "name", "");
      if (normName(named) !== normName(pkg)) continue;
      for (const rng of iter(orElse(get(affected, "ranges", null), []))) {
        const type = get(rng, "type", null);
        unhashable(type);
        if (!RELEASE_RANGES.has(type)) continue;
        for (const event of iter(orElse(get(rng, "events", null), []))) {
          if (contains("fixed", event)) out.add(str(index(event, "fixed")));
        }
      }
    }
    return out;
  }

  function packageFindings(entry) {
    const pkg = orElse(get(entry, "package", null), {});
    const name = str(get(pkg, "name", "?"));
    const version = str(get(pkg, "version", "?"));
    const vulns = orElse(get(entry, "vulnerabilities", null), []);

    // Union-find over ids and aliases, so alias entries become one finding.
    const parent = new Map();
    function find(x) {
      if (!parent.has(x)) parent.set(x, x);
      while (parent.get(x) !== x) {
        parent.set(x, parent.get(parent.get(x)));
        x = parent.get(x);
      }
      return x;
    }
    function union(a, b) {
      const rb = find(b);
      parent.set(find(a), rb);
    }

    for (const v of iter(vulns)) {
      const vid = str(get(v, "id", "?"));
      find(vid);
      for (const alias of iter(orElse(get(v, "aliases", null), []))) union(vid, str(alias));
    }

    const severity = new Map();
    const fixed = new Map();
    const ids = new Map();
    for (const v of iter(vulns)) {
      const vid = str(get(v, "id", "?"));
      const rootId = find(vid);
      if (!ids.has(rootId)) ids.set(rootId, new Set());
      ids.get(rootId).add(vid);
      const sev = label(get(orElse(get(v, "database_specific", null), {}), "severity", null));
      severity.set(rootId, higher(severity.has(rootId) ? severity.get(rootId) : "UNKNOWN", sev));
      if (!fixed.has(rootId)) fixed.set(rootId, new Set());
      for (const f of fixes(v, name)) fixed.get(rootId).add(f);
    }

    for (const group of iter(orElse(get(entry, "groups", null), []))) {
      const members = [];
      for (const i of iter(orElse(get(group, "ids", null), []))) {
        const s = str(i);
        if (parent.has(s)) members.push(s);
      }
      if (members.length) {
        const rootId = find(members[0]);
        const score = fromScore(get(group, "max_severity", null));
        severity.set(rootId, higher(severity.has(rootId) ? severity.get(rootId) : "UNKNOWN", score));
      }
    }

    return sorted(Array.from(ids.keys())).map((r) => ({
      package: name,
      version: version,
      ids: sorted(Array.from(ids.get(r))),
      severity: severity.has(r) ? severity.get(r) : "UNKNOWN",
      fixed: sorted(Array.from(fixed.get(r))),
    }));
  }

  function osvFindings(report) {
    const out = [];
    for (const res of iter(orElse(get(report, "results", null), []))) {
      for (const entry of iter(orElse(get(res, "packages", null), []))) {
        for (const f of packageFindings(entry)) out.push(f);
      }
    }
    return out;
  }

  function osvLine(f) {
    const fix = f.fixed.length ? f.fixed.join(", ") : "no fix yet";
    return f.package + " " + f.version + ": " + f.ids.join(" / ") + " [" + f.severity + "] fixed in: " + fix;
  }

  function osvBlocks(f, o) {
    if (o.needFix && f.fixed.length === 0) return false;
    if (f.severity === "UNKNOWN") return o.unknownBlocks;
    return RANK[f.severity] >= RANK[o.blockFrom];
  }

  function osvWhy(f, o, blocks) {
    const fix = f.fixed.length ? "a fixed release exists (" + f.fixed.join(", ") + ")" : "no fixed release exists yet";
    if (blocks) {
      if (f.severity === "UNKNOWN") return "Blocks: no severity is known and " + fix + ", and the gate fails closed on a severity it cannot read.";
      return "Blocks: severity " + f.severity + " is at or above the line and " + fix + ".";
    }
    if (o.needFix && f.fixed.length === 0) return "Reported only: no fixed release yet, so upgrading cannot clear it. It goes on the known-issues list.";
    if (f.severity === "UNKNOWN") return "Reported only: no severity is known, and this line does not block on that.";
    return "Reported only: severity " + f.severity + " is below the line.";
  }

  function osv(text, opts) {
    const o = settle("osv", opts);
    let found;
    try {
      const report = JSON.parse(text);
      if (!isDict(report) || !Array.isArray(get(report, "results", []))) throw new Error("unexpected report shape");
      found = osvFindings(report);
    } catch (e) {
      return result(2, [], ["FAIL: could not read OSV report: " + e.message]);
    }
    const flags = found.map((f) => osvBlocks(f, o));
    const lines = [];
    found.forEach((f, i) => {
      if (flags[i]) lines.push({ text: "BLOCK  " + osvLine(f), kind: "block", why: osvWhy(f, o, true) });
    });
    found.forEach((f, i) => {
      if (!flags[i]) lines.push({ text: "REPORT " + osvLine(f), kind: "report", why: osvWhy(f, o, false) });
    });
    const blocking = flags.filter(Boolean).length;
    const reported = found.length - blocking;
    if (blocking) {
      const message = isToday("osv", o)
        ? blocking + " blocking finding(s): high, critical or unknown severity with a fix. Upgrade, then rerun."
        : blocking + " blocking finding(s) under the line you set. The real gate would word this differently.";
      lines.push({ text: message, kind: "summary" });
      return result(1, lines);
    }
    if (reported) {
      lines.push({ text: reported + " non-blocking finding(s). Add them to the known issues in SECURITY.md (or wherever this repo lists them).", kind: "summary" });
    } else {
      lines.push({ text: "No known vulnerabilities in the scanned lockfile.", kind: "summary" });
    }
    return result(0, lines);
  }

  // ---- Semgrep: gates/semgrep_gate.py ------------------------------------------------------------

  const SEMGREP_TOP = new Set(["ERROR", "HIGH", "CRITICAL"]);
  const SEMGREP_MIDDLE = new Set(["WARNING", "MEDIUM"]);
  const SEMGREP_LOW = new Set(["INFO", "LOW"]);

  function semgrepBlocks(sev, o) {
    if (SEMGREP_TOP.has(sev)) return true;
    if (SEMGREP_MIDDLE.has(sev)) return o.blockFrom === "middle" || o.blockFrom === "low";
    if (SEMGREP_LOW.has(sev)) return o.blockFrom === "low";
    return o.unknownBlocks;
  }

  function semgrepWhy(sev, o, blocks) {
    if (blocks) {
      if (SEMGREP_TOP.has(sev)) return "Blocks: " + sev + " is the top of Semgrep's scale (ERROR, HIGH or CRITICAL).";
      if (SEMGREP_MIDDLE.has(sev) || SEMGREP_LOW.has(sev)) return "Blocks: " + sev + " is below the top, and the line you set blocks it.";
      return "Blocks: the severity is not one the gate knows, so it fails closed.";
    }
    if (SEMGREP_MIDDLE.has(sev) || SEMGREP_LOW.has(sev)) return "Reported only: " + sev + " is below the line. A real one goes on the known-issues list, a false positive gets a reasoned nosemgrep.";
    return "Reported only: the severity is not one the gate knows, and the line you set does not block on that.";
  }

  function semgrep(text, opts) {
    const o = settle("semgrep", opts);
    let results;
    let errors;
    try {
      const report = JSON.parse(text);
      if (!isDict(report) || !Array.isArray(get(report, "results", null))) throw new Error("unexpected report shape");
      results = report.results;
      errors = orElse(get(report, "errors", null), []);
    } catch (e) {
      return result(2, [], ["FAIL: could not read Semgrep report: " + e.message]);
    }

    const lines = [];
    try {
      const scanErrors = iter(errors).filter((e) => !isDict(e) || get(e, "level", null) === "error");
      for (const e of scanErrors) {
        lines.push({ text: "SCAN ERROR: " + str(isDict(e) ? get(e, "message", null) : e), kind: "error", why: "The scan itself hit an error, so nothing can be trusted. The gate fails closed." });
      }
      if (scanErrors.length) return result(2, lines);

      let blocking = 0;
      for (const r of results) {
        const sev = str(get(orElse(get(r, "extra", null), {}), "severity", "")).toUpperCase();
        const where = str(get(r, "path", null)) + ":" + str(get(orElse(get(r, "start", null), {}), "line", null));
        const whole = str(get(r, "check_id", "?"));
        const rule = whole.slice(whole.lastIndexOf(".") + 1);
        if (semgrepBlocks(sev, o)) {
          blocking += 1;
          lines.push({ text: "BLOCK  " + (sev || "UNKNOWN") + " " + rule + " " + where, kind: "block", why: semgrepWhy(sev, o, true) });
        } else {
          lines.push({ text: "REPORT " + sev + " " + rule + " " + where, kind: "report", why: semgrepWhy(sev, o, false) });
        }
      }
      if (blocking) {
        const message = isToday("semgrep", o)
          ? blocking + " blocking Semgrep finding(s). Fix them, or mark a false positive with a reasoned nosemgrep."
          : blocking + " blocking Semgrep finding(s) under the line you set. The real gate would word this differently.";
        lines.push({ text: message, kind: "summary" });
        return result(1, lines);
      }
      lines.push({ text: results.length === 0 ? "No blocking Semgrep findings." : results.length + " non-blocking finding(s).", kind: "summary" });
      return result(0, lines);
    } catch (e) {
      return crash(lines, e);
    }
  }

  // The gate's own order: blocking lines and report lines come out in the order the findings are
  // read, not blocks first. (The OSV gate prints blocks first; the other two print as they go.)

  // ---- OWASP ZAP: gates/zap_gate.py --------------------------------------------------------------

  const ZAP_RISK = { "0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH" };

  function zapBlocks(risk, confidence, o) {
    if (confidence === "0" && !o.falsePositivesCount) return false;
    if (!hasOwn(ZAP_RISK, risk)) return true;
    return Number(risk) >= Number(o.blockFrom);
  }

  function zapWhy(risk, confidence, o, blocks) {
    if (confidence === "0" && !o.falsePositivesCount) return "Reported only: ZAP marked this alert a false positive (confidence 0).";
    if (blocks) {
      if (!hasOwn(ZAP_RISK, risk)) return "Blocks: the risk code is not one the gate knows, so it fails closed.";
      return "Blocks: " + ZAP_RISK[risk] + " risk is at or above the line.";
    }
    return "Reported only: " + ZAP_RISK[risk] + " risk is below the line.";
  }

  function firstInstance(instances) {
    if (Array.isArray(instances) || typeof instances === "string") return instances[0];
    if (isDict(instances)) throw new TypeError("KeyError: 0");
    throw new TypeError("'" + typeName(instances) + "' object is not subscriptable");
  }

  function zap(text, opts) {
    const o = settle("zap", opts);
    let sites;
    try {
      const report = JSON.parse(text);
      if (!isDict(report) || !Array.isArray(get(report, "site", null))) throw new Error("unexpected report shape");
      sites = report.site;
      if (!sites.every((s) => isDict(s) && Array.isArray(get(s, "alerts", [])))) throw new Error("unexpected site shape");
    } catch (e) {
      return result(2, [], ["FAIL: could not read ZAP report: " + e.message]);
    }

    if (sites.length === 0) {
      const blocks = o.noSiteBlocks;
      const line = { text: "BLOCK  ZAP reported no sites, so the target was never scanned.", kind: "block", why: "Blocks: nothing was tested, so a pass would mean nothing." };
      if (blocks) return result(1, [line]);
      return result(0, [{ text: "No blocking ZAP alerts.", kind: "summary" }]);
    }

    const lines = [];
    try {
      let blocking = 0;
      let reported = 0;
      for (const site of sites) {
        for (let alert of get(site, "alerts", [])) {
          if (!isDict(alert)) alert = {};
          const risk = str(get(alert, "riskcode", ""));
          const confidence = str(get(alert, "confidence", ""));
          const name = orElse(get(alert, "name", null), orElse(get(alert, "alert", null), "?"));
          const instances = orElse(get(alert, "instances", null), [{}]);
          const first0 = firstInstance(instances);
          const first = isDict(first0) ? first0 : {};
          const where = strip(str(get(first, "method", "")) + " " + str(get(first, "uri", get(site, "@name", "?"))));
          const level = hasOwn(ZAP_RISK, risk) ? ZAP_RISK[risk] : "UNKNOWN";
          const line = level + " [" + str(get(alert, "pluginid", "?")) + "] " + str(name) + " x" + str(get(alert, "count", "?")) + " " + where;
          const blocks = zapBlocks(risk, confidence, o);
          if (blocks) {
            blocking += 1;
            lines.push({ text: "BLOCK  " + line, kind: "block", why: zapWhy(risk, confidence, o, true) });
          } else {
            reported += 1;
            const note = confidence === "0" && !o.falsePositivesCount ? " (ZAP marked it a false positive)" : "";
            lines.push({ text: "REPORT " + line + note, kind: "report", why: zapWhy(risk, confidence, o, false) });
          }
        }
      }
      if (blocking) {
        const message = isToday("zap", o)
          ? blocking + " blocking ZAP alert(s). Fix them before merging."
          : blocking + " blocking ZAP alert(s) under the line you set. The real gate would word this differently.";
        lines.push({ text: message, kind: "summary" });
        return result(1, lines);
      }
      lines.push({ text: reported === 0 ? "No blocking ZAP alerts." : reported + " non-blocking alert(s).", kind: "summary" });
      return result(0, lines);
    } catch (e) {
      return crash(lines, e);
    }
  }

  // ---- one pipeline run ----------------------------------------------------------------------------

  const STAGES = [
    { id: "secrets", name: "Secrets", tool: "gitleaks" },
    { id: "deps", name: "Dependencies", tool: "OSV-Scanner" },
    { id: "sast", name: "Code", tool: "Semgrep" },
    { id: "sbom", name: "SBOM", tool: "Syft" },
    { id: "dast", name: "Web app", tool: "OWASP ZAP" },
  ];

  function count(res, kind) {
    return res.lines.filter((l) => l.kind === kind).length;
  }

  function gateStage(base, res) {
    const blocks = count(res, "block");
    const reports = count(res, "report");
    if (res.exit === 0) {
      const line = reports ? reports + " reported, none blocking" : "nothing found";
      return Object.assign(base, { status: "pass", badge: "PASS", line: line });
    }
    if (res.exit === 1) {
      const line = res.crashed ? "the gate script crashed on this report, so the stage fails" : blocks + " blocking, " + reports + " reported";
      return Object.assign(base, { status: "fail", badge: "BLOCKED", line: line });
    }
    return Object.assign(base, { status: "fail", badge: "FAILED CLOSED", line: "could not read the report, so the stage fails" });
  }

  // inputs: { secrets: bool, dast: bool, osv: text, semgrep: text, zap: text }
  // opts: { osv, semgrep, zap } (any may be left out for today's line)
  function pipeline(inputs, opts) {
    const options = opts || {};
    const osvRes = osv(inputs.osv, options.osv);
    const sastRes = semgrep(inputs.semgrep, options.semgrep);
    const zapRes = zap(inputs.zap, options.zap);
    const byId = {};
    STAGES.forEach((s) => { byId[s.id] = Object.assign({}, s); });
    byId.secrets.status = inputs.secrets ? "fail" : "pass";
    byId.secrets.badge = inputs.secrets ? "BLOCKED" : "PASS";
    byId.secrets.line = inputs.secrets ? "a secret is in the git history" : "no secret in the history";
    gateStage(byId.deps, osvRes);
    gateStage(byId.sast, sastRes);
    byId.sbom.status = "pass";
    byId.sbom.badge = "NEVER BLOCKS";
    byId.sbom.line = "uploaded as an artifact, never a gate";
    if (inputs.dast) {
      gateStage(byId.dast, zapRes);
    } else {
      byId.dast.status = "skipped";
      byId.dast.badge = "SKIPPED";
      byId.dast.line = "opt-in, and not turned on";
    }
    const stages = STAGES.map((s) => byId[s.id]);
    const failed = stages.filter((s) => s.status === "fail");
    return {
      stages: stages,
      results: { deps: osvRes, sast: sastRes, dast: zapRes },
      failed: failed.map((s) => s.id),
      verdict: failed.length ? "fail" : "pass",
    };
  }

  const api = { osv: osv, semgrep: semgrep, zap: zap, pipeline: pipeline, TODAY: TODAY, STAGES: STAGES, ALLOWED: ALLOWED, settle: settle };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.AppsecGates = api;
})(typeof window !== "undefined" ? window : globalThis);
