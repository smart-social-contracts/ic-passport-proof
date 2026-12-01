// The page: asks the server for a new request when it loads, hands it to the widget, and when the server says it was
// verified, shows "Verified" for a moment and goes on to València. Query parameters:
//   ?return=<url>   where to go afterwards (http: or https: only); the default is the server's VALENCIA_URL
//   ?hold=<seconds> how long "Verified" stays before that (default 2.5; 0 goes at once)
//   ?theme=light|dark   instead of the system's
const DEFAULT_HOLD_SECONDS = 2.5;
const MAX_HOLD_SECONDS = 60;

const page = document.querySelector(".page");
const widget = document.querySelector("passport-proof-request");
const params = new URLSearchParams(location.search);
const state = (name) => { page.dataset.demoState = name; };

const theme = params.get("theme");
if (theme === "light" || theme === "dark") {
  document.documentElement.dataset.theme = theme;
  widget.setAttribute("theme", theme);
}

/** The ?return= address if it is an http: or https: one, else the server's default. Anything else could run script. */
function landingUrl(fallback) {
  try {
    const url = new URL(params.get("return") ?? "");
    if (url.protocol === "http:" || url.protocol === "https:") return url.href;
  } catch {
    // not an address: the default
  }
  return fallback;
}

function holdSeconds() {
  const asked = Number(params.get("hold") ?? DEFAULT_HOLD_SECONDS);
  return Number.isFinite(asked) && asked >= 0 ? Math.min(asked, MAX_HOLD_SECONDS) : DEFAULT_HOLD_SECONDS;
}

function trouble(title, text) {
  document.getElementById("oops-title").textContent = title;
  document.getElementById("oops-text").textContent = text;
}

async function start() {
  const response = await fetch("/demo/new", { method: "POST" });
  if (!response.ok) throw new Error(`the server answered ${response.status}`);
  const request = await response.json();
  const landing = landingUrl(request.returnUrl);
  document.getElementById("continue").href = landing;
  page.style.setProperty("--hold", `${holdSeconds()}s`);

  widget.addEventListener("status-change", ({ detail }) => {
    if (detail.status === "verified") {
      state("verified");
      setTimeout(() => location.assign(landing), holdSeconds() * 1000);
    } else if (detail.status === "expired") {
      trouble("This request has closed", "Press Start again for a new code.");
      state("expired");
    } else if (detail.status === "failed") {
      trouble("Not verified", "The proof was not accepted. Press Start again to try once more.");
      state("failed");
    }
  });
  widget.setAttribute("expires-at", String(request.expiresAtMs));
  widget.setAttribute("link", request.link);
  state("waiting"); // the widget has drawn the code by now: it renders when its link is set
}

document.getElementById("again").addEventListener("click", () => location.reload()); // a new load is a new request

start().catch((error) => {
  trouble("Cannot start", `${error.message}. Is the demo server running? Press Start again.`);
  state("error");
});
