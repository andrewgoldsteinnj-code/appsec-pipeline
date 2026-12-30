"use strict";
// Run by the tests with node, not loaded by the page.
//
// Reads one job as JSON on stdin and prints one answer per case.
//
//   {"gate": "osv" | "semgrep" | "zap", "cases": ["<report text>", ...], "opts": {...}}
//     answer: {"exit": n, "out": [printed lines], "err": [error lines], "crashed": bool, "kinds": [...]}
//
//   {"gate": "pipeline", "cases": [{"secrets": bool, "dast": bool, "osv": text, "semgrep": text, "zap": text}, ...], "opts": {...}}
//     answer: {"verdict": "pass" | "fail", "failed": [stage ids], "statuses": ["secrets:pass", ...]}
//
// The tests compare the first kind with what the Python gate scripts print for the same text.

const fs = require("fs");
const gates = require("./gates.js");

const job = JSON.parse(fs.readFileSync(0, "utf8"));
let answers;
if (job.gate === "pipeline") {
  answers = job.cases.map((c) => {
    const out = gates.pipeline(c, job.opts);
    return { verdict: out.verdict, failed: out.failed, statuses: out.stages.map((s) => s.id + ":" + s.status) };
  });
} else if (["osv", "semgrep", "zap"].includes(job.gate)) {
  const run = gates[job.gate];
  answers = job.cases.map((text) => {
    const res = run(text, job.opts);
    return { exit: res.exit, out: res.lines.map((l) => l.text), err: res.err, crashed: res.crashed, kinds: res.lines.map((l) => l.kind) };
  });
} else {
  console.error("unknown gate: " + job.gate);
  process.exit(2);
}
process.stdout.write(JSON.stringify(answers));
