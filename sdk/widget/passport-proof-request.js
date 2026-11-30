// <passport-proof-request>: shows a passport proof request to the holder, and follows its status.
// No dependencies, no SDK. The QR encoder next to it (qr.js) is compiled from sdk/js/src/qr.ts.
//
//   <script type="module" src="/passport-proof-request.js"></script>
//   <passport-proof-request link="ipp://request?c=<registry>&r=<id>" expires-at="2026-11-29T12:00:00Z"
//                           status-url="/api/passport-status"></passport-proof-request>
//
// Attributes and properties (the property names are camelCase):
//   link        the request link, ipp://request?c=<registry canister id>&r=<request id>
//   expires-at  when the request closes: epoch milliseconds or an ISO 8601 date. Shows a countdown.
//   status      waiting (default), verified, failed or expired. Set it yourself, or let a status source do it.
//   status-url  a URL your own backend serves: GET it, it answers JSON {"status": "...", "message": "optional text"}.
//               The backend finds the request from the signed-in user, not from an id in this URL (INTEGRATING.md).
//   source      instead of a URL, an async function ({signal}) => "verified" or {status, message}.
//   poll-ms     how often to ask the source, default 3000.
//   theme       light or dark; by default it follows the page's colour scheme.
// Event: "status-change", detail {status, previous, message}. Style: CSS custom properties --ppr-bg, --ppr-fg,
// --ppr-on-fg, --ppr-muted, --ppr-line, --ppr-font, --ppr-radius, and the parts card, qr, button, link and status.
import { qrSvg } from "./qr.js";

const STATUSES = ["waiting", "verified", "failed", "expired"];
const FINAL = ["verified", "failed", "expired"];
const DEFAULT_POLL_MS = 3000;
const MIN_POLL_MS = 500;
// ipp://request?c=<canister id>&r=<number>: only such links are put into the page, so no other scheme gets in.
const LINK_PATTERN = /^ipp:\/\/request\?c=[a-z0-9-]+&r=[0-9]{1,19}$/;

const TEXT = {
  waiting: ["Waiting for the app", "Scan the code with your phone, or open the link on it."],
  verified: ["Verified", "The proof was accepted."],
  failed: ["Not verified", "The proof was not accepted. Start a new request to try again."],
  expired: ["Expired", "This request has closed. Start a new one."],
};

const GLYPHS = {
  verified: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  failed: '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
  expired: '<circle cx="12" cy="12" r="8"/><path d="M12 7.5V12l3 2"/>',
};

/** "14:32", or "1:02:03" from an hour on. */
export function countdownText(msLeft) {
  const seconds = Math.max(0, Math.ceil(msLeft / 1000));
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = String(seconds % 60).padStart(2, "0");
  return h > 0 ? `${h}:${String(m).padStart(2, "0")}:${s}` : `${m}:${s}`;
}

/** Epoch milliseconds from a number, a Date, a numeric string or an ISO 8601 string; undefined if it is none of them. */
export function parseExpiry(value) {
  if (value === null || value === undefined || value === "") return undefined;
  const ms = value instanceof Date ? value.getTime() : /^\d+$/.test(String(value)) ? Number(value) : Date.parse(String(value));
  return Number.isFinite(ms) ? ms : undefined;
}

/** What a status source said, as {status, message}. Throws if it is not a status this widget knows. */
export function readAnswer(answer) {
  const status = typeof answer === "string" ? answer : answer?.status;
  if (!STATUSES.includes(status)) throw new Error(`unknown status: ${String(status)}`);
  return { status, message: typeof answer?.message === "string" ? answer.message : undefined };
}

export function isRequestLink(link) {
  return typeof link === "string" && LINK_PATTERN.test(link);
}

// The look of the phone app (app/android/src/main/res/values/colors.xml, ui/Ui.kt): whites, blacks and greys with no accent
// colour, one corner radius (14), type of 16 (body) and 14 (note, link). --ppr-bg is the app's "surface" (a card), --ppr-fg
// its "ink", --ppr-on-fg "on_ink", --ppr-muted "ink_soft", --ppr-line "line". Its "paper" (the page) and "edge" (the outline
// of a control) have no part here. As in the app, a problem is said with a frame, a sign and words, not with a colour; and
// weight 600 stands for the app's medium, which not every system font has.
const STYLE = `
:host {
  --ppr-bg: #f3f3f3; --ppr-fg: #111; --ppr-on-fg: #fff; --ppr-muted: #5a5a5a; --ppr-line: #dcdcdc;
  --ppr-font: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", sans-serif; --ppr-radius: 14px;
  display: block; max-width: 20rem; color-scheme: light;
}
@media (prefers-color-scheme: dark) {
  :host(:not([theme="light"])) { --ppr-bg: #1b1b1b; --ppr-fg: #f2f2f2; --ppr-on-fg: #0b0b0b; --ppr-muted: #b0b0b0; --ppr-line: #333; color-scheme: dark; }
}
:host([theme="dark"]) { --ppr-bg: #1b1b1b; --ppr-fg: #f2f2f2; --ppr-on-fg: #0b0b0b; --ppr-muted: #b0b0b0; --ppr-line: #333; color-scheme: dark; }
.card {
  box-sizing: border-box; display: grid; gap: 1rem; padding: 20px;
  background: var(--ppr-bg); color: var(--ppr-fg); border-radius: var(--ppr-radius);
  font: 400 1rem/1.45 var(--ppr-font);
}
.card[data-status="failed"] { box-shadow: inset 0 0 0 2px var(--ppr-fg); }
.qr { position: relative; aspect-ratio: 1; background: #fff; border-radius: var(--ppr-radius); overflow: hidden; }
.code { width: 100%; height: 100%; }
.code svg { display: block; width: 100%; height: 100%; transition: opacity 0.3s, filter 0.3s; }
.badge { position: absolute; inset: 0; display: none; place-items: center; }
.badge span { display: grid; place-items: center; width: 4.5rem; height: 4.5rem; border-radius: 50%; background: #111; }
.badge svg { width: 2.25rem; height: 2.25rem; fill: none; stroke: #fff; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.card:not([data-status="waiting"]) .code svg { opacity: 0.07; filter: blur(3px); }
.card:not([data-status="waiting"]) .badge { display: grid; }
.open {
  display: flex; align-items: center; justify-content: center; box-sizing: border-box; min-height: 52px; padding: 12px 20px;
  border-radius: var(--ppr-radius); text-align: center; text-decoration: none;
  font-weight: 600; background: var(--ppr-fg); color: var(--ppr-on-fg);
}
.open:hover { opacity: 0.88; }
.open:focus-visible { outline: 2px solid var(--ppr-fg); outline-offset: 3px; }
.link { display: block; font: 0.875rem/1.45 ui-monospace, "SF Mono", Menlo, Consolas, monospace; color: var(--ppr-fg); word-break: break-all; user-select: all; }
.card:not([data-status="waiting"]) .open, .card:not([data-status="waiting"]) .link { display: none; }
.status { display: grid; grid-template-columns: auto 1fr auto; align-items: center; gap: 0.6rem; padding-top: 1rem; border-top: 1px solid var(--ppr-line); }
.dot { width: 0.5rem; height: 0.5rem; border-radius: 50%; background: var(--ppr-fg); box-sizing: border-box; }
.card[data-status="waiting"] .dot { animation: pulse 1.6s ease-in-out infinite; }
.card[data-status="failed"] .dot { background: none; border: 2px solid var(--ppr-fg); }
.card[data-status="expired"] .dot { background: var(--ppr-muted); }
.label { font-weight: 600; }
.countdown { color: var(--ppr-muted); font-size: 0.875rem; font-variant-numeric: tabular-nums; }
.note { margin: 0; color: var(--ppr-muted); font-size: 0.875rem; }
.note:empty { display: none; }
@keyframes pulse { 50% { opacity: 0.25; } }
@media (prefers-reduced-motion: reduce) { .card .dot { animation: none; } .code svg { transition: none; } }
`;

const TEMPLATE = document.createElement("template");
TEMPLATE.innerHTML = `
<style>${STYLE}</style>
<div class="card" part="card" data-status="waiting">
  <div class="qr" part="qr">
    <div class="code" role="img" aria-label="QR code with the request link"></div>
    <div class="badge" aria-hidden="true"><span><svg viewBox="0 0 24 24"></svg></span></div>
  </div>
  <a class="open" part="button">Open in the app</a>
  <code class="link" part="link"></code>
  <div class="status" part="status">
    <span class="dot" aria-hidden="true"></span>
    <span class="label" role="status"></span>
    <time class="countdown" aria-hidden="true"></time>
  </div>
  <p class="note"></p>
</div>`;

export class PassportProofRequest extends HTMLElement {
  static observedAttributes = ["link", "expires-at", "status", "status-url", "poll-ms"];

  #status = "waiting";
  #message;
  #offline = false;
  #expiresAt;
  #source;
  #pollTimer;
  #generation = 0;
  #expiring = false;
  #clock;
  #abort;
  #root = this.attachShadow({ mode: "open" });

  constructor() {
    super();
    this.#root.append(TEMPLATE.content.cloneNode(true));
  }

  connectedCallback() {
    this.#render();
    this.#clock = setInterval(() => this.#tick(), 1000);
    this.#restartPolling();
  }

  disconnectedCallback() {
    clearInterval(this.#clock);
    this.#stopPolling();
  }

  attributeChangedCallback(name, before, after) {
    if (before === after) return;
    if (name === "status") {
      const status = STATUSES.includes(after) ? after : "waiting";
      return status === this.#status ? undefined : this.#setStatus(status); // not when #setStatus itself reflects it
    }
    if (name === "expires-at") this.#expiresAt = parseExpiry(after);
    if (name === "link" && before !== null) this.#setStatus("waiting"); // a new link is a new request
    if (!this.isConnected) return;
    this.#render();
    if (name !== "expires-at") this.#restartPolling();
  }

  get link() { return this.getAttribute("link") ?? ""; }
  set link(value) { this.setAttribute("link", value); }

  get expiresAt() { return this.#expiresAt; }
  set expiresAt(value) { this.#expiresAt = parseExpiry(value); this.#render(); }

  get status() { return this.#status; }
  set status(value) { this.setAttribute("status", value); }

  get statusUrl() { return this.getAttribute("status-url") ?? ""; }
  set statusUrl(value) { this.setAttribute("status-url", value); }

  get pollMs() { return Math.max(MIN_POLL_MS, Number(this.getAttribute("poll-ms")) || DEFAULT_POLL_MS); }
  set pollMs(value) { this.setAttribute("poll-ms", String(value)); }

  get source() { return this.#source; }
  set source(fn) {
    this.#source = typeof fn === "function" ? fn : undefined;
    this.#restartPolling();
  }

  #setStatus(status, message) {
    const previous = this.#status;
    this.#message = message;
    if (status === previous) return this.#render();
    this.#status = status;
    if (this.getAttribute("status") !== status) this.setAttribute("status", status);
    this.#render();
    if (FINAL.includes(status)) this.#stopPolling();
    this.dispatchEvent(new CustomEvent("status-change", { bubbles: true, composed: true, detail: { status, previous, message } }));
  }

  /** Once a second: the countdown, and the expiry, which gets one last question to the source before it counts. */
  async #tick() {
    this.#render();
    if (this.#expiring || this.#status !== "waiting" || this.#expiresAt === undefined || Date.now() < this.#expiresAt) return;
    this.#expiring = true;
    try {
      await this.#pollOnce();
    } finally {
      this.#expiring = false;
    }
    if (this.#status === "waiting") this.#setStatus("expired");
  }

  #statusSource() {
    if (this.#source) return this.#source;
    const url = this.statusUrl;
    if (!url) return undefined;
    return async ({ signal }) => {
      const response = await fetch(url, { signal, cache: "no-store", headers: { accept: "application/json" } });
      if (!response.ok) throw new Error(`the status source answered ${response.status}`);
      return response.json();
    };
  }

  #restartPolling() {
    this.#stopPolling();
    if (!this.isConnected || FINAL.includes(this.#status) || !this.#statusSource()) return;
    const generation = this.#generation; // a loop that was stopped while it waited for an answer must not start again
    const loop = async () => {
      await this.#pollOnce();
      if (generation === this.#generation && this.isConnected && !FINAL.includes(this.#status)) {
        this.#pollTimer = setTimeout(loop, this.pollMs);
      }
    };
    loop();
  }

  #stopPolling() {
    this.#generation++;
    clearTimeout(this.#pollTimer);
    this.#abort?.abort();
  }

  async #pollOnce() {
    const source = this.#statusSource();
    if (!source) return;
    this.#abort = new AbortController();
    const { signal } = this.#abort;
    try {
      const { status, message } = readAnswer(await source({ signal }));
      if (signal.aborted) return;
      this.#offline = false;
      this.#setStatus(status, message);
    } catch {
      if (signal.aborted) return;
      this.#offline = true; // keep what is shown; the next poll may get through
      this.#render();
    }
  }

  #render() {
    const $ = (selector) => this.#root.querySelector(selector);
    const link = this.link;
    const valid = isRequestLink(link);
    const status = this.#status;
    $(".card").dataset.status = status;
    if (status === "waiting") $(".code").removeAttribute("aria-hidden");
    else $(".code").setAttribute("aria-hidden", "true");
    if ($(".code").dataset.link !== link) {
      $(".code").innerHTML = valid ? qrSvg(link) : "";
      $(".code").dataset.link = link;
    }
    if (valid) $(".open").setAttribute("href", link);
    else $(".open").removeAttribute("href");
    $(".link").textContent = valid ? link : "";
    $(".label").textContent = TEXT[status][0];
    const glyph = GLYPHS[status];
    $(".badge svg").innerHTML = glyph ?? "";
    const left = this.#expiresAt === undefined ? undefined : this.#expiresAt - Date.now();
    $(".countdown").textContent = status === "waiting" && left !== undefined ? countdownText(left) : "";
    $(".note").textContent = !valid
      ? "This request link is not valid."
      : this.#offline && status === "waiting"
        ? "Cannot reach the server. Trying again."
        : (this.#message ?? TEXT[status][1]);
  }
}

if (!customElements.get("passport-proof-request")) customElements.define("passport-proof-request", PassportProofRequest);
