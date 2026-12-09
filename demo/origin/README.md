# Ruby loopback diagnostic origin

Run from the Netunnel project root. Uses Deno 2.9.5 (tested), no third-party modules, no dependency installs and no permission prompts. Only use a dedicated loopback endpoint, never the Ruby terminal on port 10000.

    ~/.deno/bin/deno run --no-prompt --allow-net=127.0.0.1:19710 --allow-read=demo/public,demo/origin demo/origin/main.ts --port 19710 --public-origin https://dashboard.example.com

This serves HTTP/1.1 locally; H2 or H3 refer to the visitor-to-edge negotiation. The edge relays approved requests (including their original path and query) to this fixture, not an arbitrary destination. To support same-origin WebSocket, forward a genuine HTTP/1.1 upgrade for `/ws`; never fake WebSocket measurements with `fetch`.

Optional `--config demo/origin/runtime.json` configures the browser's actual endpoints. No authentication material belongs here. Keys: `h2PingUrl`, `h3PingUrl`, `webtransportUrl`, `rtcOfferUrl` (strings; HTTPS, same hostname as the public origin, explicit ports allowed) and `rtcAvailable` (boolean). Missing or invalid configuration disables optional endpoints rather than fabricating support. Config is reread for page requests and `/api/advanced`; reload the page after changing transports so the page's connect policy matches. Only advertise a transport after verifying its actual deployed endpoint.

- GET `/api/ping`: small JSON response including raw request target.
- GET or POST `/api/echo` or `/api/echo/<nested-path>`: JSON `{target,method,type,bytes,sha256}`. The empty or attached body is hashed in memory. The test prefix never maps to disk. Only generated data; no request-body storage or logging. 64 KiB maximum POST body.
- POST `/api/upload`: same result for up to exactly 1 MiB. For manual tests, not an upload store.
- GET/HEAD `/api/download`: stable 1 MiB attachment, SHA-256 `5dab4dfa0515972e6a43d00cb3c163f56efa1860d71b5c297cf14d6b0dbb883d`. No compression is performed at this origin; avoid edge compression/cache when measuring transfer. Report measured application payload throughput, not raw bandwidth.
- GET `/ws` Upgrade: echoes small UTF-8 probe texts only, max 256 bytes, bounded frequency and idle life. Requires exact configured browser Origin.
- `/health`, `/api/advanced`, and an explicit allowlist of front-end files. All responses are uncached. Wrong Origin is rejected. No arbitrary backend or file route. Remote address budgets are based on the genuine peer address, not spoofable forwarding headers; clients sharing the tunnel share its quotas.
- Transfer bursts and concurrent body reads are bounded; a failed or limited request isn't a latency sample.

Independent repeatable test (Python 3 standard library; set DENO if not on PATH):

    python3 -B demo/origin/smoke.py

The test uses a fresh temporary loopback port and static fixture, checks raw nested targets and parameters, SHA-256 of generated PNG/WAV payloads, a verified WebSocket handshake and echo, body-size and origin restrictions, and both directions of the 1 MiB manual transfer. It does not touch a public service or establish external H2/H3/RTC/WT availability.
