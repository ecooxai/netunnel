# Advanced demo endpoints

Small, bounded Python service for native H3, WebTransport and WebRTC diagnostics. It is not a general proxy, signaling service, TURN relay, or raw network forwarding endpoint. Use a dedicated non-root unprivileged account and explicitly provision only the configured ports. Nothing here should point to Ruby's port 10000.

The tested production dependency profile is CPython 3.11 (`requirements.txt`). Install in a private virtual environment. Example invocation, assuming the edge listener owns TCP :443 for the dedicated subdomain, TCP :19443 bootstraps H3 separately with Alt-Svc: h3=":443", standard UDP :443 is dedicated, and Netunnel presents an already verified Ruby HTTP upstream on loopback :19713:

```sh
python3.11 -m venv .venv
.venv/bin/pip install -r demo/advanced/requirements.txt
.venv/bin/python demo/advanced/advanced.py \
  --allowed-origin https://dashboard.example.com \
  --hostname dashboard.example.com --wt-host YOUR_VPS_PUBLIC_IPV4 --wt-port 443 --h3-authority-port 19443 \
  --certificate "$CREDENTIALS_DIRECTORY/tls.crt" \
  --private-key "$CREDENTIALS_DIRECTORY/tls.key" \
  --rtc-signal-port 19020 --rtc-bind 0.0.0.0 \
  --rtc-public-ip YOUR_VPS_PUBLIC_IPV4 --rtc-ports 19021,19022,19023,19024 \
  --ruby-http-port 19713 --ruby-http-host dashboard.example.com
```

Use deployment-scoped strictly read-only certificate credentials, not a private-key copy in source or web root. Proxy only the application's exact `POST /rtc/offer` to loopback TCP 19020; keep the original browser Origin header. An offer is JSON `{type:"offer",sdp:"…"}`, a single non-trickle DataChannel only. The only permitted channel name is `netunnel-latency`. The server starts with no peer candidates, does not dial addresses or resolve names mentioned in offers, and determines the peer via authenticated inbound ICE on the explicitly selected UDP slot. It does not provide STUN/TURN discovery or multi-party routing. Without an accessible advertised IPv4 socket, harsh NATs and UDP-blocked networks may fail. The client must clearly show a failure instead of a substituted transport.

Connect WebTransport natively to `https://host/wt` with the built-in browser trust store; the server matches the exact configured Origin. Datagram payloads and DataChannel echo strings are limited to 256 UTF-8 bytes. Each session has a 45-second lifetime, rate limits, and at most one in-flight Ruby marker to avoid unbounded queues. H3 GET/HEAD `/api/ping` reports `X-Netunnel-Protocol: h3`; do not believe a TCP bootstrap served this path over H3 without browser negotiation evidence. The UDP listener does not serve the main page. `--h3-authority-port 19443` permits only `/api/ping` for that same hostname's alternate logical authority. It does not allow WebTransport from the alternate authority. This preserves an H2-only main TCP path for measurement without an apex-wide Alt-Svc advertisement. Binding UDP/443 may require the single `CAP_NET_BIND_SERVICE` capability; do not run the service as root.

When `--ruby-http-port` is set, H3 waits for a valid Ruby ping on the fixed loopback Netunnel upstream. WebTransport/RTC sends the marker only to fixed `POST /api/echo/edge-trip`, checks the Ruby returned SHA-256 and length, then echoes to the browser. A failing Ruby/backend check does not yield a successful sample. The sample includes **browser to VPS over native protocol plus VPS to Ruby through Netunnel HTTP**, not native protocol passthrough to Ruby. Without that option these are VPS-local samples; H3 exposes the mode in `X-Netunnel-Path`.

Run `python3 -B demo/advanced/smoke.py` after installing dependencies. This uses a separate Chromium profile, loopback UDP listeners, and a short-lived pinned ECDSA certificate only in the fixture. It tests a trusted QUIC H3 ping, the browser's native WebTransport datagram, RTC DataChannel, and independent origin-side nominated ICE. With an isolated Deno/Netunnel test backend available, add `--ruby-http-port PORT --ruby-http-host HOST` to verify its roundtrip too. Never infer public/firewall behavior from a loopback smoke.

