#!/usr/bin/env node
/* build_reader_check.js - does the page actually render the build record it serves?

check_build_json.py proves the record matches the files on disk. It cannot see the page, so it passes
while the page renders "build undefined generated undefined, 0 files hashed" - the writer and the
reader disagreeing about a field name, with nothing in the pipeline reading what a person meets.

This takes the page's own build-record script out of docs/index.html, runs it against a stub DOM whose
fetch serves the repository's build.json, lets every promise settle, and then checks the rendered text:

  1. nothing renders "undefined", "NaN" or "[object Object]";
  2. the record's short sha appears in the rendered text;
  3. the script did not throw.

    node tools/build_reader_check.js              check the repository this file lives in
    node tools/build_reader_check.js <repo-dir>   check another checkout
    node tools/build_reader_check.js --verbose    also print the rendered text

Exit 0 clean, 1 defect, 3 nothing to check (no page script or no build.json).
*/
"use strict";
const fs = require("fs");
const path = require("path");

const dirArg = process.argv.slice(2).find((a) => !a.startsWith("--"));
const ROOT = dirArg ? path.resolve(dirArg) : path.join(__dirname, "..");
const VERBOSE = process.argv.includes("--verbose");
const PAGE = path.join(ROOT, "docs", "index.html");
const RECORD = path.join(ROOT, "docs", "build.json");
const START = "/* build-record-script */";

function extractScript(html) {
  // The build-record script is the one that fetches build.json; take the block that mentions it.
  const blocks = html.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi) || [];
  const hit = blocks.find((b) => b.includes("build.json"));
  if (!hit) return "";
  return hit.replace(/^<script\b[^>]*>/i, "").replace(/<\/script>$/i, "");
}

async function main() {
  if (!fs.existsSync(RECORD)) {
    console.error("BUILD READER: no docs/build.json, so there is no record for the page to render");
    return 3;
  }
  if (!fs.existsSync(PAGE)) {
    console.error("BUILD READER: no docs/index.html, so there is no page to check");
    return 3;
  }
  const script = extractScript(fs.readFileSync(PAGE, "utf8"));
  if (!script) {
    console.error("BUILD READER: docs/index.html carries no script that reads build.json");
    return 3;
  }
  const record = JSON.parse(fs.readFileSync(RECORD, "utf8"));

  const el = { textContent: "", innerHTML: "", innerText: "" };
  const document = {
    getElementById(id) { return id === "build-line" ? el : null; },
    querySelector() { return null; },
    addEventListener() {},
  };
  const fetch = (url) =>
    Promise.resolve({
      ok: true,
      json: () => Promise.resolve(JSON.parse(fs.readFileSync(path.join(path.dirname(RECORD), url), "utf8"))),
      text: () => Promise.resolve(fs.readFileSync(path.join(path.dirname(RECORD), url), "utf8")),
    });

  let threw = null;
  try {
    // eslint-disable-next-line no-new-func
    new Function("document", "window", "fetch", script)(document, { fetch }, fetch);
  } catch (err) {
    threw = err;
  }
  // Let the promise chain settle: two microtask turns cover fetch().then().then().
  await new Promise((resolve) => setTimeout(resolve, 50));

  const rendered = (el.innerHTML || el.textContent || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
  if (VERBOSE) console.log("rendered: " + JSON.stringify(rendered));

  const problems = [];
  if (threw) problems.push("the script threw: " + (threw && threw.message ? threw.message : threw));
  if (!rendered) problems.push("nothing was rendered into #build-line");
  for (const bad of ["undefined", "NaN", "[object Object]"]) {
    if (rendered.includes(bad)) problems.push('the rendered line contains "' + bad + '"');
  }
  if (record.short && !rendered.includes(record.short)) {
    problems.push("the rendered line does not name the record's commit " + record.short);
  }
  if (problems.length) {
    for (const p of problems) console.error("BUILD READER: " + p);
    return 1;
  }
  console.log("build reader: the page renders '" + rendered + "' from docs/build.json");
  return 0;
}

main().then((code) => process.exit(code)).catch((err) => {
  console.error("BUILD READER: " + (err && err.message ? err.message : err));
  process.exit(1);
});
