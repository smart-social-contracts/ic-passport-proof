// End to end: the demo server against a local IC (canisters/scripts/deploy-local.sh, test mode), answered by the stand-in
// phone. Run it with `examples/requester-demo/demo.sh test`, which starts that IC and runs this in sandbox.sh; or by hand,
// with IPP_BUILD and IPP_LOCAL_PORT set (README.md). Each test uses a scope of its own: a made-up passport counts once per
// scope, and there are two of them.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Phone } from "../phone.mjs";

const SERVER = new URL("../server.mjs", import.meta.url).pathname;
const local = JSON.parse(readFileSync(`${process.env.IPP_BUILD}/deploy-local/canisters.json`, "utf8"));
const phone = new Phone({ registry: local.registry, host: `http://127.0.0.1:${process.env.IPP_LOCAL_PORT}`, rootKey: local.root_key });
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Starts the server on a free port with its own scope; resolves once it says where it listens. */
function startServer(scope) {
  const child = spawn(process.execPath, [SERVER], { env: { ...process.env, DEMO_PORT: "0", DEMO_SCOPE: scope }, stdio: ["ignore", "pipe", "inherit"] });
  return new Promise((resolve, reject) => {
    let output = "";
    child.stdout.on("data", (chunk) => {
      output += chunk;
      const listening = /on http:\/\/127\.0\.0\.1:(\d+)\//.exec(output);
      if (listening) resolve({ origin: `http://127.0.0.1:${listening[1]}`, stop: () => child.kill() });
    });
    child.on("exit", (code) => reject(new Error(`the server ended with ${code}: ${output}`)));
  });
}

async function call(server, method, path) {
  const response = await fetch(server.origin + path, { method });
  return { status: response.status, body: await response.json() };
}

/** Asks the status endpoint, as the widget does, until `wanted` or the time is up; returns the last status. */
async function statusWithin(server, wanted, seconds) {
  const deadline = Date.now() + seconds * 1000;
  for (;;) {
    const { body } = await call(server, "GET", "/demo/status");
    if (body.status === wanted || Date.now() > deadline) return body;
    await sleep(250);
  }
}

test("with no request on the page there is nothing for the phone to answer", async (t) => {
  const server = await startServer(`e2e-none-${Date.now()}`);
  t.after(server.stop);
  const { status, body } = await call(server, "POST", "/demo/answer");
  assert.equal(status, 409);
  assert.equal(body.ok, false);
  assert.match(body.error, /no request is open/);
});

test("the page's request turns verified when the phone stand-in answers it", async (t) => {
  const server = await startServer(`e2e-verified-${Date.now()}`);
  t.after(server.stop);
  const { body: request } = await call(server, "POST", "/demo/new");
  assert.match(request.link, /^ipp:\/\/request\?c=[a-z0-9-]+&r=\d+$/);
  assert.ok(request.link.endsWith(`r=${request.requestId}`));
  assert.equal((await call(server, "GET", "/demo/status")).body.status, "waiting");

  const { status, body: answer } = await call(server, "POST", "/demo/answer");
  assert.equal(status, 200, JSON.stringify(answer));
  assert.equal(answer.ok, true);
  assert.equal(answer.requestId, request.requestId, "the phone answered the page's request");
  assert.equal(answer.status, "verified", "the registry had accepted the proof when the call returned");

  const seen = await statusWithin(server, "verified", 3);
  assert.deepEqual({ status: seen.status, requestId: seen.requestId }, { status: "verified", requestId: request.requestId });
});

test("a proof for another request does not verify the page's, and a passport counts once", async (t) => {
  const server = await startServer(`e2e-other-${Date.now()}`);
  t.after(server.stop);
  const { body: stale } = await call(server, "POST", "/demo/new");
  const { body: current } = await call(server, "POST", "/demo/new"); // the page now shows this one
  assert.notEqual(stale.requestId, current.requestId);

  // The phone answers the earlier request, which is open but not the page's, with the second made-up passport.
  await phone.answer(BigInt(stale.requestId), "rsa_aa");
  const seen = await statusWithin(server, "verified", 2.5);
  assert.deepEqual({ status: seen.status, requestId: seen.requestId }, { status: "waiting", requestId: current.requestId });

  // The stand-in takes the first passport, which has not answered in this scope, and verifies the page's request.
  const { status, body } = await call(server, "POST", "/demo/answer");
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual({ requestId: body.requestId, profile: body.profile, status: body.status }, { requestId: current.requestId, profile: "ecdsa_noaa", status: "verified" });

  // Both passports have now answered in this scope: the next request cannot be answered, and the registry says why.
  await call(server, "POST", "/demo/new");
  const third = await call(server, "POST", "/demo/answer");
  assert.equal(third.status, 409);
  assert.match(third.body.error, /already answered a request in this scope/);
  assert.equal((await call(server, "GET", "/demo/status")).body.status, "waiting");
});
