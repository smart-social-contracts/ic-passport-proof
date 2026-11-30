// Runs test/page.html in headless Chrome: a page of our own, served from localhost with a few status endpoints.
// Chrome is found through $CHROME or the usual names on PATH; without one the test is skipped.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { accessSync, constants, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { delimiter, extname, join, resolve, sep } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const TYPES = { ".html": "text/html", ".js": "text/javascript" };

function findChrome() {
  const names = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"];
  const candidates = process.env.CHROME ? [process.env.CHROME] : (process.env.PATH ?? "").split(delimiter).flatMap((dir) => names.map((name) => join(dir, name)));
  return candidates.find((path) => {
    try {
      accessSync(path, constants.X_OK);
      return true;
    } catch {
      return false;
    }
  });
}

/** The widget's files, and the status endpoints the page asks: /status/sequence, /status/broken. */
function startServer() {
  let sequence = 0;
  const server = createServer((request, response) => {
    const path = new URL(request.url ?? "/", "http://localhost").pathname;
    if (path === "/status/sequence") {
      response.setHeader("content-type", "application/json");
      return response.end(JSON.stringify({ status: ++sequence < 3 ? "waiting" : "verified" }));
    }
    if (path === "/status/broken") return response.writeHead(500).end();
    const file = resolve(join(root, path));
    if (!file.startsWith(root + sep) || !TYPES[extname(file)]) return response.writeHead(404).end();
    try {
      response.writeHead(200, { "content-type": TYPES[extname(file)] }).end(readFileSync(file));
    } catch {
      response.writeHead(404).end();
    }
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

const chrome = findChrome();

test("the widget in headless Chrome", { skip: chrome === undefined ? "no Chrome found (set CHROME)" : false, timeout: 180_000 }, async () => {
  const server = await startServer();
  const profile = mkdtempSync(join(tmpdir(), "ipp-widget-"));
  try {
    const url = `http://127.0.0.1:${server.address().port}/test/page.html`;
    // The sandbox of the machine this runs on (the CI runner, or sdk/sandbox.sh) is what fences Chrome in.
    const flags = ["--headless=new", "--no-sandbox", "--disable-gpu", `--user-data-dir=${profile}`, "--virtual-time-budget=120000", "--dump-dom", url];
    const { stdout, stderr } = await promisify(execFile)(chrome, flags, { maxBuffer: 1 << 24, timeout: 150_000 });
    const match = /<pre id="results">([\s\S]*?)<\/pre>/.exec(stdout);
    assert.ok(match && match[1] !== "running", `the page gave no results: ${stdout.slice(0, 1500)} ${stderr.slice(-1500)}`);
    const results = JSON.parse(match[1].replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&"));
    assert.deepEqual(results.failed, []);
    assert.ok(results.passed.length >= 19, `only ${results.passed.length} widget tests ran`);
  } finally {
    server.close();
    rmSync(profile, { recursive: true, force: true });
  }
});
