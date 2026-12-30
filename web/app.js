(function () {
  "use strict";
  const G = globalThis.AppsecGates;
  const S = globalThis.AppsecSamples;
  const $ = (id) => document.getElementById(id);

  const KINDS = ["osv", "semgrep", "zap"];
  const RESULT_KEY = { osv: "deps", semgrep: "sast", zap: "dast" };
  const FIRST_SITUATION = "old-dependency";

  // Everything the page shows is put in with textContent or setAttribute, never as markup.
  function el(tag, props, children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
    for (const child of children || []) node.append(child);
    return node;
  }
  function replace(node, children) { node.replaceChildren(...children); }
  function plainList(items) {
    if (items.length <= 1) return items.join("");
    return items.slice(0, -1).join(", ") + " and " + items[items.length - 1];
  }

  // ---- reading the controls --------------------------------------------------------------

  function readOptions() {
    return {
      osv: { blockFrom: $("osv-from").value, unknownBlocks: $("osv-unknown").checked, needFix: $("osv-needfix").checked },
      semgrep: { blockFrom: $("semgrep-from").value, unknownBlocks: $("semgrep-unknown").checked },
      zap: { blockFrom: $("zap-from").value, falsePositivesCount: $("zap-fp").checked, noSiteBlocks: $("zap-nosite").checked },
    };
  }
  function atToday(gate, opts) {
    const now = G.settle(gate, opts[gate]);
    return Object.keys(G.TODAY[gate]).every((k) => now[k] === G.TODAY[gate][k]);
  }
  function putLineBack(gate) {
    const t = G.TODAY[gate];
    if (gate === "osv") {
      $("osv-from").value = t.blockFrom;
      $("osv-unknown").checked = t.unknownBlocks;
      $("osv-needfix").checked = t.needFix;
    } else if (gate === "semgrep") {
      $("semgrep-from").value = t.blockFrom;
      $("semgrep-unknown").checked = t.unknownBlocks;
    } else {
      $("zap-from").value = t.blockFrom;
      $("zap-fp").checked = t.falsePositivesCount;
      $("zap-nosite").checked = t.noSiteBlocks;
    }
  }

  // ---- samples and situations --------------------------------------------------------------

  function sampleMeta(gate, id) {
    return S.gates[gate].samples.find((s) => s.id === id);
  }
  function describeSample(gate) {
    const id = $(gate + "-sample").value;
    const meta = sampleMeta(gate, id);
    const edited = $(gate + "-text").value !== S.reports[id];
    $(gate + "-note").textContent = edited
      ? "You changed this report. It started as the sample \"" + meta.title + "\"."
      : meta.note;
  }
  function loadSample(gate) {
    $(gate + "-text").value = S.reports[$(gate + "-sample").value];
    describeSample(gate);
  }
  function applySituation(id) {
    const sc = S.scenarios.find((s) => s.id === id);
    for (const gate of KINDS) {
      $(gate + "-sample").value = sc[gate];
      loadSample(gate);
    }
    $("secrets").checked = sc.secrets;
    $("dast").checked = sc.dast;
    $("scenario-note").textContent = sc.note;
  }
  function situationChanged() {
    $("scenario-note").textContent = "You changed the reports or the switches after picking this situation.";
  }

  // ---- showing a run ---------------------------------------------------------------------------

  function outcome(res) {
    const blocks = res.lines.filter((l) => l.kind === "block").length;
    const reports = res.lines.filter((l) => l.kind === "report").length;
    if (res.exit === 0) return { text: "PASS", cls: "pass", detail: reports ? reports + " reported" : "nothing found" };
    if (res.exit === 1) return { text: "BLOCKED", cls: "fail", detail: res.crashed ? "the script crashed" : blocks + " blocking, " + reports + " reported" };
    return { text: "FAILED CLOSED", cls: "fail", detail: res.err.length ? "report not readable" : "the scan failed" };
  }

  function finding(line) {
    const kids = [el("code", {}, [line.text])];
    if (line.why) kids.push(el("span", { class: "how" }, [line.why]));
    return el("div", { class: "finding " + line.kind }, kids);
  }

  function sentence(res) {
    if (res.crashed) return "The gate script stops with an error, which also exits 1, so the job fails.";
    if (res.exit === 0) return "The gate passes.";
    if (res.exit === 1) return "The gate blocks, and the job fails.";
    if (res.err.length) return "The gate could not read the report, so the job fails instead of passing on a check that did not happen.";
    return "The scan itself failed, so the job fails instead of passing on a check that did not happen.";
  }

  function renderGate(gate, res, today, skipped) {
    const info = outcome(res);
    const kids = [el("p", {}, [el("span", { class: "badge " + info.cls }, [info.text]), "Exit code " + res.exit + ". " + sentence(res)])];
    if (skipped) kids.push(el("p", { class: "meta" }, ["The web scan is off, so in the pipeline this job is skipped and this result does not count."]));
    if (!today) kids.push(el("p", { class: "meta" }, ["This uses a line you set, not the one the pipeline has today."]));
    if (res.lines.length) kids.push(el("div", { class: "lines" }, res.lines.map(finding)));
    if (res.err.length && res.crashed) {
      kids.push(el("p", { class: "meta" }, ["Python would stop here with: ", el("code", {}, [res.err[0].replace(/^Traceback: /, "")])]));
    } else if (res.err.length) {
      kids.push(el("pre", {}, [res.err.join("\n")]));
      kids.push(el("p", { class: "meta" }, ["The wording after the last colon is your browser's. Python words it differently."]));
    }
    replace($(gate + "-result"), kids);
  }

  function renderStages(out, opts) {
    const custom = {};
    for (const gate of KINDS) custom[RESULT_KEY[gate]] = !atToday(gate, opts);
    replace($("stages"), out.stages.map((s) => {
      const cls = s.status === "pass" ? "pass" : s.status === "fail" ? "fail" : "plain";
      const kids = [
        el("span", { class: "stage-name" }, [s.name]),
        el("span", { class: "stage-tool" }, [s.tool]),
        el("span", { class: "badge " + cls }, [s.badge]),
        el("span", { class: "stage-line" }, [s.line]),
      ];
      if (custom[s.id] && s.status !== "skipped") kids.push(el("span", { class: "stage-custom" }, ["under your line, not the pipeline's"]));
      return el("li", { class: "stage " + s.status }, kids);
    }));
    const failed = out.stages.filter((s) => s.status === "fail").map((s) => s.name);
    const verdict = $("verdict");
    verdict.className = "verdict " + (out.verdict === "pass" ? "pass" : "fail");
    verdict.textContent = out.verdict === "pass"
      ? "The run passes: no job failed."
      : "The run fails: " + failed.length + " of " + out.stages.length + " jobs failed (" + plainList(failed) + ").";
  }

  function cell(o) {
    return el("td", { class: o.cls }, [o.text, el("span", { class: "how" }, [o.detail])]);
  }
  function renderFlips(gate, opts) {
    const rows = S.gates[gate].samples.map((sample) => {
      const text = S.reports[sample.id];
      const today = outcome(G[gate](text));
      const mine = outcome(G[gate](text, opts[gate]));
      const changed = today.text !== mine.text || today.detail !== mine.detail;
      return el("tr", { class: changed ? "changed" : "same" }, [
        el("th", { scope: "row" }, [sample.title]),
        cell(today),
        cell(mine),
        el("td", {}, [changed ? "Yes" : "No"]),
      ]);
    });
    const head = el("thead", {}, [el("tr", {}, ["Sample", "Today's line", "Your line", "Different?"].map((h) => el("th", { scope: "col" }, [h])))]);
    replace($(gate + "-flips"), [el("table", { class: "matrix" }, [head, el("tbody", {}, rows)])]);
  }

  function runAll() {
    const opts = readOptions();
    const inputs = {
      secrets: $("secrets").checked,
      dast: $("dast").checked,
      osv: $("osv-text").value,
      semgrep: $("semgrep-text").value,
      zap: $("zap-text").value,
    };
    let out;
    try {
      out = G.pipeline(inputs, opts);
    } catch (e) {
      $("verdict").className = "verdict fail";
      $("verdict").textContent = "This page hit an error it did not expect and could not run the gates. Reload the page to start again.";
      return;
    }
    renderStages(out, opts);
    let moved = false;
    for (const gate of KINDS) {
      const today = atToday(gate, opts);
      moved = moved || !today;
      renderGate(gate, out.results[RESULT_KEY[gate]], today, gate === "zap" && !inputs.dast);
      renderFlips(gate, opts);
    }
    $("line-warning").hidden = !moved;
  }

  // ---- wiring ----------------------------------------------------------------------------------

  function start() {
    replace($("scenario"), S.scenarios.map((s) => el("option", { value: s.id }, [s.title])));
    for (const gate of KINDS) {
      replace($(gate + "-sample"), S.gates[gate].samples.map((s) => el("option", { value: s.id }, [s.title])));
    }
    $("scenario").value = FIRST_SITUATION;
    applySituation(FIRST_SITUATION);

    $("scenario").addEventListener("change", () => { applySituation($("scenario").value); runAll(); });
    for (const id of ["secrets", "dast"]) {
      $(id).addEventListener("change", () => { situationChanged(); runAll(); });
    }
    for (const gate of KINDS) {
      $(gate + "-sample").addEventListener("change", () => { loadSample(gate); situationChanged(); runAll(); });
      $(gate + "-reset").addEventListener("click", () => { loadSample(gate); runAll(); });
      $(gate + "-run").addEventListener("click", runAll);
      $(gate + "-text").addEventListener("input", () => describeSample(gate));
      $(gate + "-text").addEventListener("change", () => { situationChanged(); runAll(); });
      $(gate + "-today").addEventListener("click", () => { putLineBack(gate); runAll(); });
    }
    for (const id of ["osv-from", "osv-unknown", "osv-needfix", "semgrep-from", "semgrep-unknown", "zap-from", "zap-fp", "zap-nosite"]) {
      $(id).addEventListener("change", runAll);
    }
    $("run").addEventListener("click", runAll);
    runAll();
  }

  start();
})();
