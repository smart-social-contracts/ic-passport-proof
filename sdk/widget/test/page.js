import { countdownText, isRequestLink, parseExpiry, readAnswer } from "../passport-proof-request.js";
import { qrSvg } from "../qr.js";

const LINK = "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=4611686018427387904";
const stage = document.getElementById("stage");
const results = { passed: [], failed: [] };

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function until(condition, ms = 20000) {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error("timed out waiting for: " + condition);
    await wait(50);
  }
}

function equal(actual, expected, what) {
  if (actual !== expected) throw new Error(`${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

function widget(attributes = {}) {
  const el = document.createElement("passport-proof-request");
  for (const [name, value] of Object.entries({ link: LINK, ...attributes })) el.setAttribute(name, value);
  stage.append(el);
  return el;
}

/** The picture of a QR code: what a browser makes of the SVG text is not the text, so compare its size and its path. */
function picture(svg) {
  const parsed = typeof svg === "string" ? new DOMParser().parseFromString(svg, "image/svg+xml").documentElement : svg;
  return `${parsed.getAttribute("viewBox")} ${parsed.querySelector("path").getAttribute("d")}`;
}

const part = (el, selector) => el.shadowRoot.querySelector(selector);
const shown = (el, selector) => getComputedStyle(part(el, selector)).display !== "none";

/** A status source that answers from a list, then keeps repeating the last, and counts its calls. */
function sequence(...answers) {
  const source = async () => {
    const answer = answers[Math.min(source.calls++, answers.length - 1)];
    if (answer instanceof Error) throw answer;
    return answer;
  };
  source.calls = 0;
  return source;
}

async function test(name, run) {
  stage.replaceChildren();
  try {
    await run();
    results.passed.push(name);
  } catch (error) {
    results.failed.push(`${name}: ${error.message}`);
  }
}

await test("the helpers", () => {
  equal(countdownText(90_000), "1:30", "90 s");
  equal(countdownText(61_001), "1:02", "rounds up");
  equal(countdownText(0), "0:00", "zero");
  equal(countdownText(-5000), "0:00", "past");
  equal(countdownText(3_723_000), "1:02:03", "an hour");
  equal(parseExpiry("1700000000000"), 1700000000000, "epoch text");
  equal(parseExpiry(1700000000000), 1700000000000, "epoch number");
  equal(parseExpiry("2023-11-14T22:13:20Z"), 1700000000000, "ISO");
  equal(parseExpiry(new Date(5)), 5, "Date");
  equal(parseExpiry("soon"), undefined, "nonsense");
  equal(parseExpiry(""), undefined, "empty");
  equal(readAnswer("verified").status, "verified", "a bare status");
  equal(readAnswer({ status: "failed", message: "no" }).message, "no", "a message");
  let refused = false;
  try { readAnswer("done"); } catch { refused = true; }
  equal(refused, true, "an unknown status is refused");
  equal(isRequestLink(LINK), true, "a request link");
  for (const bad of ["", "javascript:alert(1)", "ipp://request?c=a b&r=1", "ipp://request?c=x&r=1&r=2", "https://x", 5]) equal(isRequestLink(bad), false, String(bad));
});

await test("it shows the QR code of the link, the link as a button and as text, and waits", () => {
  const el = widget();
  equal(picture(part(el, ".code svg")), picture(qrSvg(LINK)), "the QR code");
  equal(part(el, ".open").getAttribute("href"), LINK, "the button's link");
  equal(part(el, ".link").textContent, LINK, "the link text");
  equal(part(el, ".label").textContent, "Waiting for the app", "the status");
  equal(el.status, "waiting", "status property");
  equal(part(el, ".label").getAttribute("role"), "status", "announced to screen readers");
  equal(part(el, ".code").getAttribute("role"), "img", "the code is an image");
  equal(shown(el, ".open"), true, "the button is shown");
});

await test("a link that is not a request link puts nothing into the page", () => {
  const el = widget({ link: "javascript:alert(1)" });
  equal(part(el, ".code").innerHTML, "", "no QR code");
  equal(part(el, ".open").hasAttribute("href"), false, "no href");
  equal(part(el, ".link").textContent, "", "no text");
  equal(part(el, ".note").textContent, "This request link is not valid.", "says so");
});

await test("the countdown runs down, and is not shown without an expiry", async () => {
  const el = widget({ "expires-at": String(Date.now() + 90_500) });
  equal(part(el, ".countdown").textContent, "1:31", "starts at the time left");
  await wait(3000);
  const text = part(el, ".countdown").textContent;
  if (text !== "1:28" && text !== "1:27") throw new Error("after 3 s: " + text);
  equal(part(widget(), ".countdown").textContent, "", "no countdown without expires-at");
});

await test("setting the status shows it, hides the QR code and the button, and fires an event", () => {
  const el = widget();
  const events = [];
  el.addEventListener("status-change", (event) => events.push(event.detail));
  el.status = "verified";
  equal(part(el, ".label").textContent, "Verified", "label");
  equal(el.getAttribute("status"), "verified", "reflected");
  equal(part(el, ".card").dataset.status, "verified", "card");
  equal(shown(el, ".open"), false, "the button is gone");
  equal(shown(el, ".badge"), true, "the badge is there");
  equal(part(el, ".code").getAttribute("aria-hidden"), "true", "the code is hidden from screen readers");
  equal(part(el, ".countdown").textContent, "", "no countdown any more");
  equal(JSON.stringify(events), JSON.stringify([{ status: "verified", previous: "waiting" }]), "one event");
  el.status = "verified";
  equal(events.length, 1, "no second event for the same status");
  for (const [status, label] of [["failed", "Not verified"], ["expired", "Expired"]]) {
    el.status = status;
    equal(part(el, ".label").textContent, label, status);
  }
  el.setAttribute("status", "bogus");
  equal(el.status, "waiting", "an unknown status means waiting");
});

await test("a source function is asked until the answer is final", async () => {
  const source = sequence("waiting", "waiting", { status: "verified", message: "Welcome, member." });
  const el = widget({ "poll-ms": "500" });
  el.source = source;
  await until(() => el.status === "verified");
  equal(source.calls, 3, "asked three times");
  equal(part(el, ".note").textContent, "Welcome, member.", "the source's message");
  await wait(2000);
  equal(source.calls, 3, "and not asked again");
});

await test("a message from the source is shown as text, never as markup", async () => {
  const markup = '<img src=x onerror="window.pwned = 1"><b>bold</b>';
  const el = widget({ "poll-ms": "500" });
  el.source = sequence({ status: "failed", message: markup });
  await until(() => el.status === "failed");
  await wait(300); // an image that failed to load would have run its handler by now
  equal(part(el, ".note").textContent, markup, "shown as written");
  equal(part(el, ".note").children.length, 0, "no element in it");
  equal(window.pwned, undefined, "nothing ran");
});

await test("a source that fails leaves the status and says so, then recovers", async () => {
  const source = sequence(new Error("down"), new Error("down"), "waiting", "failed");
  const el = widget({ "poll-ms": "500" });
  el.source = source;
  await until(() => source.calls >= 2);
  equal(el.status, "waiting", "still waiting");
  equal(part(el, ".note").textContent, "Cannot reach the server. Trying again.", "the note");
  await until(() => el.status === "failed");
  equal(part(el, ".note").textContent, "The proof was not accepted. Start a new request to try again.", "the failure text");
});

await test("a URL is polled for JSON {status}", async () => {
  const el = widget({ "status-url": "/status/sequence", "poll-ms": "500" });
  await until(() => el.status === "verified");
});

await test("an HTTP error from the URL counts as unreachable", async () => {
  const el = widget({ "status-url": "/status/broken", "poll-ms": "500" });
  await until(() => part(el, ".note").textContent.startsWith("Cannot reach"));
  equal(el.status, "waiting", "still waiting");
});

await test("at the expiry it asks once more, and only then says expired", async () => {
  const source = sequence("waiting");
  const el = widget({ "expires-at": String(Date.now() + 1500), "poll-ms": "100000" });
  el.source = source;
  await until(() => el.status === "expired");
  equal(source.calls, 2, "the first question, and the last one at the expiry");
  equal(part(el, ".label").textContent, "Expired", "label");
});

await test("an answer that arrives at the expiry still counts", async () => {
  const source = sequence("waiting", "verified");
  const el = widget({ "expires-at": String(Date.now() + 1500), "poll-ms": "100000" });
  el.source = source;
  await until(() => el.status === "verified" || el.status === "expired");
  equal(el.status, "verified", "verified, not expired");
});

await test("without a source the status stays as set, and the countdown still ends it", async () => {
  const el = widget({ "expires-at": String(Date.now() + 1200) });
  await until(() => el.status === "expired");
});

await test("a new link starts a new request", () => {
  const el = widget();
  el.status = "verified";
  el.link = "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=7";
  equal(el.status, "waiting", "waiting again");
  equal(part(el, ".open").getAttribute("href"), "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=7", "the new link");
  equal(picture(part(el, ".code svg")), picture(qrSvg("ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=7")), "the new QR code");
});

await test("removed from the page, it stops asking", async () => {
  const source = sequence("waiting");
  const el = widget({ "poll-ms": "500" });
  el.source = source;
  await until(() => source.calls >= 2);
  el.remove();
  const calls = source.calls;
  await wait(3000);
  if (source.calls > calls + 1) throw new Error(`asked ${source.calls - calls} more times`);
});

await test("the colours follow the theme attribute, and are the greys of the phone app (surface and ink)", () => {
  const colors = (theme) => {
    const el = widget(theme ? { theme } : {});
    const card = getComputedStyle(part(el, ".card"));
    const button = getComputedStyle(part(el, ".open"));
    return `${card.backgroundColor} ${card.color} ${button.backgroundColor} ${button.color}`;
  };
  equal(colors("light"), "rgb(243, 243, 243) rgb(17, 17, 17) rgb(17, 17, 17) rgb(255, 255, 255)", "light");
  equal(colors("dark"), "rgb(27, 27, 27) rgb(242, 242, 242) rgb(242, 242, 242) rgb(11, 11, 11)", "dark");
});

await test("the card, the QR tile and the button have the one corner radius of the phone app", () => {
  const el = widget();
  for (const selector of [".card", ".qr", ".open"]) equal(getComputedStyle(part(el, selector)).borderTopLeftRadius, "14px", selector);
});

await test("a failed request is said with a frame, as in the phone app, not with a colour", () => {
  const el = widget({ status: "failed" });
  const card = getComputedStyle(part(el, ".card"));
  equal(card.boxShadow, "rgb(17, 17, 17) 0px 0px 0px 2px inset", "framed");
  equal(getComputedStyle(part(widget(), ".card")).boxShadow, "none", "a waiting request has no frame");
});

await test("it renders the QR code of the link in black on white, whatever the theme", () => {
  const el = widget({ theme: "dark" });
  equal(getComputedStyle(part(el, ".qr")).backgroundColor, "rgb(255, 255, 255)", "a white tile in the dark theme");
  const svg = part(el, ".code svg");
  equal(svg.getAttribute("viewBox"), "0 0 45 45", "version 5 and a quiet zone of 4 modules");
});

document.getElementById("results").textContent = JSON.stringify(results);
