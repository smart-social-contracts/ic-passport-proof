// The requester demo's server: the page "València" asks for a passport proof (sdk/js and sdk/widget), and a stand-in
// phone answers it on request (phone.mjs). Run it with sandbox.sh, against a local IC from
// canisters/scripts/deploy-local.sh. README.md has the whole story.
//
//   GET  /                 the page
//   POST /demo/new         makes a new request (the page does this when it loads); answers what the page shows
//   GET  /demo/status      {"status": "waiting" | "verified" | "failed" | "expired"}: the widget polls it
//   POST /demo/answer      the phone stand-in answers the current request; returns when the registry has accepted
//
// Configuration (environment): IPP_BUILD (the build folder: the requester's key and deploy-local's canisters.json),
// IPP_LOCAL_PORT (the local IC's gateway), DEMO_PORT (default: any free port), DEMO_SCOPE, VALENCIA_URL.
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { checkResult, identityFromPem, MemoryNullifierStore, RegistryClient } from "../../sdk/js/dist/src/index.js";
import { AnswerRefused, Phone, PROFILES } from "./phone.mjs";

const SCOPE = process.env.DEMO_SCOPE ?? "valencia-membership";
const VALENCIA_URL = process.env.VALENCIA_URL ?? "http://localhost:8002/";
const MIN_AGE = 18;
const EXPIRES_IN_SECONDS = 15 * 60;
const POLL_MS = 1000; // how often the server asks the registry, and (page) the widget asks the server
// The registry of this demo runs in test mode, and the made-up passports cannot show the chip: accept both.
const POLICY = { environment: "test", chipAuth: "any" };

const buildDir = process.env.IPP_BUILD ?? fail("IPP_BUILD is not set");
const gateway = `http://127.0.0.1:${process.env.IPP_LOCAL_PORT ?? fail("IPP_LOCAL_PORT is not set")}`;
const local = JSON.parse(readFileSync(`${buildDir}/deploy-local/canisters.json`, "utf8"));
const identity = identityFromPem(readFileSync(`${buildDir}/requester/requester.pem`, "utf8"));
// The root key comes from deploy-local's own records, not from the network being asked.
const client = new RegistryClient({ registry: local.registry, identity, host: gateway, rootKey: local.root_key });
const phone = new Phone({ registry: local.registry, host: gateway, rootKey: local.root_key });
const counted = new MemoryNullifierStore();

/** The request the page shows: { issued, status, message }. The status comes from the registry, never from the browser. */
let current;

function fail(message) {
  console.error(`server.mjs: ${message}`);
  process.exit(1);
}

const log = (line) => console.log(`${new Date().toISOString()} ${line}`);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function newRequest() {
  const issued = await client.createRequest({ scope: SCOPE, minAge: MIN_AGE, expiresInSeconds: EXPIRES_IN_SECONDS });
  const entry = { issued, status: "waiting", message: undefined };
  current = entry;
  log(`request ${issued.requestId} created`);
  watch(entry);
  return entry;
}

/** Asks the registry about the request until it is answered, or the page has another one. */
async function watch(entry) {
  while (current === entry && entry.status === "waiting") {
    try {
      await refresh(entry);
    } catch (error) {
      log(`request ${entry.issued.requestId}: the registry could not be asked: ${error.message}`);
    }
    await sleep(POLL_MS);
  }
}

async function refresh(entry) {
  const result = await client.result(entry.issued.requestId);
  const verdict = await checkResult(result, entry.issued, POLICY, counted);
  const before = entry.status;
  if (verdict.ok) entry.status = "verified";
  else if (result?.status === "Expired") entry.status = "expired";
  else if (result?.status === "Open" || result?.status === "Verifying") entry.status = "waiting";
  else {
    entry.status = "failed";
    entry.message = verdict.detail;
  }
  if (entry.status !== before) log(`request ${entry.issued.requestId}: ${entry.status}`);
}

async function answer(profile) {
  if (current === undefined || current.status !== "waiting") {
    throw new AnswerRefused("no request is open: load the page (or press Start again) first");
  }
  const entry = current;
  const done = await phone.answer(entry.issued.requestId, profile);
  await refresh(entry); // so that the page, at its next question, finds it verified
  return { ok: true, requestId: String(entry.issued.requestId), status: entry.status, ...done };
}

const FILES = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/demo.css": ["demo.css", "text/css; charset=utf-8"],
  "/demo.js": ["demo.js", "text/javascript; charset=utf-8"],
  "/widget/passport-proof-request.js": ["../../sdk/widget/passport-proof-request.js", "text/javascript; charset=utf-8"],
  "/widget/qr.js": ["../../sdk/widget/qr.js", "text/javascript; charset=utf-8"],
};
// The widget draws its card with inline styles in its shadow root, which a style-src of 'self' would refuse.
const PAGE_HEADERS = {
  "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
};

function send(response, status, body, type = "application/json; charset=utf-8") {
  response.writeHead(status, { "content-type": type, "cache-control": "no-store" }).end(typeof body === "string" ? body : JSON.stringify(body));
}

async function route(request, response) {
  const url = new URL(request.url ?? "/", "http://localhost");
  const post = request.method === "POST";
  if (request.method === "GET" && url.pathname in FILES) {
    const [file, type] = FILES[url.pathname];
    return response.writeHead(200, { "content-type": type, ...PAGE_HEADERS }).end(readFileSync(new URL(file, import.meta.url)));
  }
  if (post && url.pathname === "/demo/new") {
    const { issued } = await newRequest();
    return send(response, 200, {
      requestId: String(issued.requestId),
      link: issued.link,
      expiresAtMs: Number(issued.expiresAtNs / 1_000_000n),
      returnUrl: VALENCIA_URL,
    });
  }
  if (request.method === "GET" && url.pathname === "/demo/status") {
    if (current === undefined) return send(response, 404, { error: "no request yet" });
    return send(response, 200, { status: current.status, message: current.message, requestId: String(current.issued.requestId) });
  }
  if (post && url.pathname === "/demo/answer") {
    const profile = url.searchParams.get("profile") ?? undefined;
    try {
      return send(response, 200, await answer(profile));
    } catch (error) {
      if (!(error instanceof AnswerRefused)) throw error;
      log(`answer refused: ${error.message}`);
      return send(response, 409, { ok: false, error: error.message });
    }
  }
  return send(response, 404, { error: "not found" });
}

const server = createServer((request, response) => {
  route(request, response).catch((error) => {
    log(`${request.method} ${request.url}: ${error.stack ?? error}`);
    send(response, 500, { ok: false, error: error.message });
  });
});
server.listen(Number(process.env.DEMO_PORT ?? 0), "127.0.0.1", () => {
  log(`València demo on http://127.0.0.1:${server.address().port}/  (registry ${local.registry} at ${gateway}, scope ${SCOPE}, passports: ${PROFILES.join(", ")})`);
});
