// Measure the path a visitor actually takes: drop a capture, read the verdict.
//
// This is a measuring instrument, not part of the package: it drives the published console page
// in headless Chrome through puppeteer-core and writes bench/browser-path.json. It needs node and
// a Chrome binary, so the CI gate does not run it and no guard depends on it.
//
//   node bench/browser_path.mjs --url https://samrudh2006.github.io/sakshi/console.html \
//        --capture /tmp/caps/a.pcap --capture /tmp/caps/b.pcap --out bench/browser-path.json
//
// What each number means:
//   page_load_ms              navigation start -> DOMContentLoaded
//   upload_to_verdict_ms      the moment the file is handed to the input -> the verdict strip has
//                             text naming that capture. A cold first capture includes the runtime
//                             fetch and boot; a later capture in the same tab does not.
//   page_reported_scan_ms     the page's own "N ms in this tab" for that scan
//   parse_ms                  the tool's own "parsed in N s" line for that capture
//   runtime_transfer_bytes    sum of transferSize for the runtime resources the page fetched

import puppeteer from "/workspace/node_modules/puppeteer-core/lib/puppeteer/puppeteer-core.js";
import fs from "node:fs";
import os from "node:os";
import { execSync } from "node:child_process";

function arg(name, many) {
  const out = [];
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i++) if (argv[i] === name) out.push(argv[i + 1]);
  return many ? out : out[0];
}

const url = arg("--url") || "https://samrudh2006.github.io/sakshi/console.html";
const captures = arg("--capture", true);
const out = arg("--out") || "bench/browser-path.json";
if (!captures.length) { console.error("no --capture given"); process.exit(2); }

const t0 = Date.now();
const browser = await puppeteer.launch({
  executablePath: "/usr/bin/google-chrome",
  args: ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
});
const page = await browser.newPage();
await page.setViewport({ width: 1440, height: 900 });
await page.goto(url, { waitUntil: "domcontentloaded" });
const pageLoadMs = Date.now() - t0;

const runs = [];
for (const file of captures) {
  const name = file.split("/").pop();
  const before = await page.evaluate(() => document.querySelector("#verdict").textContent);
  const t = Date.now();
  await (await page.$("#file")).uploadFile(file);
  await page.waitForFunction((prev) => {
    const v = document.querySelector("#verdict");
    const c = document.querySelector("#cmd");
    return v && v.textContent.trim().length > 20 && v.textContent !== prev &&
           c && c.textContent.includes(window.__sakshiExpect || "");
  }, { timeout: 180000, polling: 50 }, before);
  const ms = Date.now() - t;
  await page.waitForFunction(() => /parsed in /.test(document.querySelector("#out").textContent),
                             { timeout: 20000, polling: 50 }).catch(() => {});
  const read = await page.evaluate(() => ({
    timing: (document.querySelector("#timing") || {}).textContent || "",
    out: (document.querySelector("#out") || {}).textContent || "",
    verdict: (document.querySelector("#verdict") || {}).textContent || "",
    cmd: (document.querySelector("#cmd") || {}).textContent || "",
  }));
  const scanMs = (read.timing.match(/([\d.]+)\s*ms/) || [])[1];
  const flat = read.out.replace(/\s+/g, " ");
  const parseS = (flat.match(/parsed in ([\d.]+)s/) || [])[1];
  runs.push({
    capture: name,
    file_bytes: fs.statSync(file).size,
    upload_to_verdict_ms: ms,
    page_reported_scan_ms: scanMs ? Number(scanMs) : null,
    parse_ms: parseS ? Math.round(Number(parseS) * 1000) : null,
    verdict: read.verdict.replace(/\s+/g, " ").trim(),
    out_line: read.out.replace(/\s+/g, " ").trim().slice(0, 200),
    cold: runs.length === 0,
  });
}
// Every byte the page fetched, not a hand-picked subset: the runtime is the whole cost a
// visitor waits for, and a filter that guesses which resources count is how a page ends up
// claiming a download size it never measured.
const resources = await page.evaluate(() =>
  performance.getEntriesByType("resource")
    .map((e) => ({ name: e.name.replace(/^.*\//, ""), transfer: e.transferSize,
                   decoded: e.decodedBodySize })));
const runtimeBytes = resources.reduce((a, r) => a + (r.transfer || 0), 0);
const engineBytes = resources.filter((r) => /^[a-z_]+\.py$/.test(r.name))  // engine .py files, compressed on the wire
  .reduce((a, r) => a + (r.transfer || 0), 0);

const cpu = fs.readFileSync("/proc/cpuinfo", "utf8").match(/model name\s*:\s*(.+)/)[1].trim();
// The same runs in the units a table states them in, so a row citing this file can be checked
// against it: a reader writing "3.9 s" against a millisecond field matches nothing.
const summary = {
  first_visit_seconds: runs.length ? Number((runs[0].upload_to_verdict_ms / 1000).toFixed(3)) : null,
  second_scan_seconds: runs.length > 1 ? Number((runs[runs.length - 1].upload_to_verdict_ms / 1000).toFixed(3)) : null,
  second_scan_capture: runs.length > 1 ? runs[runs.length - 1].capture : null,
  runtime_transfer_mb: Number((runtimeBytes / 1e6).toFixed(2)),
};
const record = {
  method:
    "Headless Chrome driven through puppeteer-core against the published console page, one fresh " +
    "browser profile per run (nothing cached) unless a capture is marked cold=false, which was " +
    "scanned in the same tab right after the previous one. upload_to_verdict_ms is measured from " +
    "handing the file to the page's input until the verdict strip carries text for that capture, " +
    "so the first capture includes the one-time runtime fetch and boot. The page's own scan " +
    "timing and the tool's parsed line are recorded beside it so the fixed cost can be read " +
    "apart from the scan. Numbers are one run each, not a median: this measures the wait a " +
    "visitor pays, and the machine and network below are part of the figure.",
  url,
  page_load_ms: pageLoadMs,
  runtime_transfer_bytes: runtimeBytes,
  summary,
  runtime_resource_count: resources.length,
  engine_py_transfer_bytes: engineBytes,
  runtime_resource_list: resources,
  runs,
  environment: {
    chrome: execSync("/usr/bin/google-chrome --version").toString().trim(),
    node: process.version,
    cpu_model: cpu,
    cpu_count: os.cpus().length,
    platform: os.platform() + " " + os.release(),
    network: "this measurement host's network; a visitor's fetch of runtime_transfer_bytes depends on theirs",
  },
};
fs.writeFileSync(out + ".tmp", JSON.stringify(record, null, 1) + "\n");
fs.renameSync(out + ".tmp", out);
console.log(JSON.stringify({ page_load_ms: pageLoadMs, runtime_transfer_bytes: runtimeBytes, runs }, null, 1));
await browser.close();
