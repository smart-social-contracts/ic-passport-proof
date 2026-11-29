# passport-proof-request

A web component that shows a passport proof request to the holder: the QR code, the link as a button for phones, the
time left, and the status (waiting, verified, failed, expired). Black, white and gray, light and dark. No dependencies,
no build step, and it does not need the [SDK](../js): it takes a link and a place to ask for the status.

```html
<script type="module" src="/passport-proof-request.js"></script>
<passport-proof-request
  link="ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=4611686018427387904"
  expires-at="2026-11-29T12:00:00Z"
  status-url="/passport/status"></passport-proof-request>
```

Serve `passport-proof-request.js` and `qr.js` from one place (the first imports the second). `demo.html` shows all four
states in both themes; serve this folder (`python3 -m http.server`) and open it.

## Attributes

| Attribute | Property | |
|---|---|---|
| `link` | `link` | The request link, `ipp://request?c=<registry canister id>&r=<request id>`. Anything else is refused: nothing is drawn and the link is not put into the page. A new link starts a new request (status back to waiting). |
| `expires-at` | `expiresAt` | When the request closes: epoch milliseconds, or an ISO 8601 date. Shows a countdown. From the SDK: `Number(request.expiresAtNs / 1_000_000n)`. |
| `status` | `status` | `waiting` (default), `verified`, `failed` or `expired`. Set it yourself, or let a status source do it. |
| `status-url` | `statusUrl` | A URL of your own backend. The widget GETs it and reads JSON: `{"status": "waiting"}`, optionally with `"message"`, a text shown to the holder instead of the default. |
| | `source` | Instead of a URL, an async function: `el.source = async ({ signal }) => "verified"`, or an object `{ status, message }`. |
| `poll-ms` | `pollMs` | The pause between two questions, default 3000, at least 500. |
| `theme` | | `light` or `dark`. By default it follows the page's colour scheme. |

It asks its source at once, then every `poll-ms`, until the status is verified, failed or expired. When the countdown
ends it asks once more before it says expired, so an answer that arrived at the last moment still counts. If the source
cannot be reached, the status stays and a note says so; the next question may get through. Removing the element stops it.

The status is for the holder's eyes. What your app does with a verified proof (grant access, count the passport) is
decided on your backend, from the registry's own answer ([INTEGRATING.md](../../docs/INTEGRATING.md)). Your status URL
should find the request from the signed-in user's session, not from an id in the URL or the query: the browser can send
any id, and the check says "verified" for a request every time it is asked. A `message` is shown as text, never as markup.

## Events and style

`status-change` (bubbles): `event.detail` is `{ status, previous, message }`.

Style it with CSS custom properties on the element: `--ppr-bg`, `--ppr-fg`, `--ppr-muted`, `--ppr-line`, `--ppr-font`,
`--ppr-radius`; or with the parts `card`, `qr`, `button`, `link` and `status`. The QR code stays black on white,
whatever the theme, because that is what scanners read.

## Files

| File | |
|---|---|
| `passport-proof-request.js` | The element. |
| `qr.js` | The QR encoder, compiled from [`sdk/js/src/qr.ts`](../js/src/qr.ts) (`npm run build:widget-qr` in `sdk/js`; CI fails if it is out of date). Do not edit it. |
| `demo.html` | The four states, both themes. |
| `test/` | `page.js` runs in headless Chrome (`npm test` here; skipped without Chrome, set `CHROME` to point at one). |
