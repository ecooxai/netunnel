# Netunnel

Netunnel forwards a service on a private machine through a gateway you operate. The main mode uses an operator-issued route and mutual TLS. The client initiates the connection; it does not need an SSH account on the gateway or an inbound port on the client machine.

| Mode | What it does |
| --- | --- |
| **Native relay** | Pre-provisioned HTTP routes and opt-in raw TCP/UDP. It uses the pinned [frp](https://github.com/fatedier/frp) transport on a dedicated TLS port. |
| **Local helpers** | Run a synthetic HTTP diagnostic page or a read-only static file origin on loopback. No server account, DNS, or certificate is needed. |
| **Quick** | Publish one loopback HTTP app to a temporary public HTTPS link through a compatible Quick broker. The compact client and local lab are included; the public broker configuration is deployment-specific. |

Operating the software does not require a paid tunnel provider. Your host, DNS, or network provider may still charge you.

## Install on Linux

The Linux x86-64 and ARM64 release archives include the matching frp executables. Download the archive for your architecture and `SHA256SUMS` from the same GitHub release. Verify the selected archive, extract it, then run `./netunnel` from the extracted directory:

```sh
# Example: x86-64. On ARM64 substitute netunnel-v0.1.2-linux-arm64.tar.gz.
grep ' netunnel-v0.1.2-linux-x64.tar.gz$' SHA256SUMS | sha256sum -c -
tar -xzf netunnel-v0.1.2-linux-x64.tar.gz
cd netunnel-v0.1.2-linux-x64
./netunnel --help
```

These are pre-bundled Linux distributions, not standalone binaries: keep the extracted directory intact and have **Python 3.11+** installed. OpenSSL is also needed for `netunnel init`. No `fetch` is needed for the release archives. The source checkout's automated `fetch` remains Linux x86-64 only.

## Full diagnostic dashboard

With **Deno 2** on your PATH, run `./netunnel test -p 3300` and open **http://127.0.0.1:3300/**. The older `--full` and `--dashboard` options remain aliases. The full page verifies encoded paths, duplicate query parameters and POST bodies (including generated image and audio). It measures HTTP/1.1 and WebSocket echo locally; the 1 MiB download and upload run only on click. No relay is contacted in local mode. H2, H3, WebRTC and WebTransport are explicitly marked unavailable.

Use `./netunnel test --quick -p 3300` for the compact HTTP fixture without Deno, or `./netunnel test --quick -s RELAY -n demo -p 3300` to publish that same limited fixture. Legacy `test -s` still runs the compact fixture and says so. Quick is not the full five-protocol dashboard.

### Open a managed five-protocol test tunnel

An operator must first [issue a native client profile](#set-up-your-own-server-native-relay) and configure a dedicated, matching [HTTPS and advanced dashboard edge](demo/deploy/README.md). The native HTTP route (and optional native TCP bridge) must point to the **same** dedicated loopback port on your machine. The CLI does not provision a TLS edge, DNS, WebRTC signaling/ICE, an HTTP/3 listener, or a WebTransport endpoint on a generic public relay.

```sh
./netunnel test --profile /private/client/profile.json \
  --public-origin https://demo.example.net \
  --features /private/dashboard-features.json -t 12h
```

Use the exact HTTPS origin allocated by the operator, including its port if not 443. The local port comes from the issued profile; add `-p` only if it matches that target. The CLI starts the loopback Deno app and the authenticated native client together. It prints the public URL only after a request through normal HTTPS trust returns proof from this particular app instance. **Open that URL in Chrome to check the actual negotiated protocols**; a ready URL alone does not prove HTTP/3, WebRTC or WebTransport. This launcher does not require SSH unless your operator's separate gateway setup uses it.

Example capabilities for the included edge fixture (ports depend on the operator):

```json
{
  "h2PingUrl": "https://demo.example.net/api/ping",
  "h3PingUrl": "https://demo.example.net:19443/api/ping",
  "webtransportUrl": "https://demo.example.net/wt",
  "rtcAvailable": true,
  "rtcOfferUrl": "https://demo.example.net/rtc/offer"
}
```

Use same-host HTTPS endpoints and a distinct H3 discovery URL so the browser can distinguish both HTTP versions. Never put credentials in the features file. Keep the issued profile and client key owner-only (0600); keep the companion certificate and CA beside the profile. The managed runner caps sessions at 12 hours (or a shorter `-t`), and Ctrl-C/SIGTERM stops both children. The operator must arm independent edge cleanup for a public release gate as well. The public URL is not visitor authentication.

## Quick: publish a WebSocket endpoint

For an app you own that already accepts WebSocket connections at `ws://127.0.0.1:3000/ws`, use the matching source revision at the client and on the relay. **The v0.1.2 archives and an unchanged v0.1.2 broker do not support this.** In the Python environment used by each client/broker that needs WebSockets, install the optional dependency:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install 'websockets==17.4'
./netunnel -s relay.example.net -n chat -p 3000 --ws-path /ws
```

Use the hostname **and port actually printed** by the CLI, changing `https://` to `wss://` and appending `/ws`. For example, if enrollment returns `https://qt-chat.relay.example.net:10443/`, open `wss://qt-chat.relay.example.net:10443/ws`. Only that literal path is enabled; a query string is preserved. A name collision can change the hostname. Use normal certificate validation.

The default accepts non-browser clients without an Origin and browsers with the exact HTTPS tunnel origin. For a browser UI on a different HTTPS origin you control, append e.g. `--ws-origin https://chat.example.org`. The origin app must accept that same Origin. Do **not** rely on Origin to authenticate users: it can be omitted by a non-browser client. This is a public endpoint; cookies and Authorization headers are not forwarded. Generic guest pages keep their opaque sandbox; their `null` origin is **not** authorized. Running the client-side example from a separate, explicitly allowed HTTPS page is intentional.

The relay forwards complete text/binary messages and negotiates an offered subprotocol, not arbitrary TCP. HTTP/1.1 Upgrade only; ping/pong and framing terminate on each leg, and compression is not negotiated. This bounded, polling-based mode is for small interactive demos: 96 KiB per message, 1 MiB of payload or 256 messages total, 30 seconds data idle and 120 seconds lifetime. There is one active WebSocket per lease and four on each broker; wire overhead and frame limits can end a transfer earlier. The relay allows up to two seconds to exchange close frames after a deadline; it accepts no more app data. If that exchange fails, the browser can report a transport close (1006). Use a provisioned native route for longer or high-throughput connections.

**Operator update:** upgrade `quick/relay.py`, the matching Quick Python modules (including `quick/websocket_mode.py`), and the permissioned `demo/deploy/quick-uds-ingress.py` adapter together. The broker's service interpreter needs the pinned optional dependency; setting up a venv in an interactive shell alone won't change a system service. Keep direct-peer IP protections, fixture-specific response rules, Caddy's exact hostname/SNI checks and the existing HTTPS listener intact. Back up your existing service configuration and validate the matched revision off production first. No new public ports, DNS records, control endpoints or deployed service changes are implied by this source update.

## Run a local test

From the project checkout, use Python 3.11 or newer. Native relay setup also needs OpenSSL; automatic frp downloads are available for Linux amd64.

```sh
./netunnel test -p 3300           # full local dashboard (Deno 2)
./netunnel test --quick -p 3300   # compact fixture (Python only)
./netunnel file           # current directory at http://127.0.0.1:8000/
./netunnel file ./public  # a specific existing directory
```

Use separate terminals or stop the previous command with Ctrl-C. If a port is in use, choose another with `-p`. The test page uses synthetic data, not host files. The file server is read-only: open a known path or a directory's `index.html`. It never generates listings or follows symlinks, and it rejects hidden paths and common credential filenames. Use a small, reviewed folder; filename checks are not a privacy boundary. Both commands stay on loopback unless you expressly pass `-s`.

## Set up your own server: native relay

This walkthrough maps `https://demo.example.net/` to an app on the **client** at `127.0.0.1:3300`. Replace the example DNS names and example interface address with values you control.

| Connection | Example |
| --- | --- |
| Netunnel client to gateway | `gateway.example.net:17443` (native mTLS over TCP, not HTTPS) |
| Public visitor to web edge | `https://demo.example.net/` |
| Web edge to Netunnel HTTP listener | Gateway loopback `127.0.0.1:18180`, with the visitor Host preserved |
| Netunnel client to the app | Client loopback `127.0.0.1:3300` |

### 1. Install and provision a route

On both machines, use the same Netunnel version. With a release archive, the transport is already bundled. With a source checkout, run:

```sh
./netunnel fetch
```

This downloads and checks the pinned frp release before installing its executables in the checkout's ignored tools directory. On another architecture, first obtain and verify matching frp binaries yourself and point `NETUNNEL_BIN_DIR` at their directory. Only the Linux amd64 download is automated here.

Configure `gateway.example.net` and `demo.example.net` in DNS to point at the gateway as appropriate. The Netunnel control connection needs a **direct TCP route**, not an HTTP-only proxy. On the gateway, pick a free private HTTP ingress port and the actual operating-system interface address on which to listen for clients. Use source-restricted firewall rules for the control port when practical. Create a new, operator-private bundle (the output directory must not already exist):

```sh
umask 077
EDGE_BIND=203.0.113.10  # replace with a local IPv4 assigned to your gateway
BUNDLE="$HOME/netunnel-demo-bundle"  # use a fresh path
./netunnel init \
  --domain example.net --name demo \
  --gateway gateway.example.net --bind "$EDGE_BIND" --port 17443 \
  --http-port 18180 --http-target 3300 \
  --output "$BUNDLE"
```

This issues separate `edge/` and `client/` directories. Each contains its own identity, a copy of the private CA's **public** certificate, and its role-specific profile. Netunnel uses mutual TLS and a per-profile token; the client validates the gateway name. The operator must securely deliver **only** `client/` to the authorized client user; never share `edge/`, copy either bundle into a repository or web root, print the token, or reuse a leaked bundle. Keep directories at mode 0700 and private files at 0600. To revoke a leaked pair, stop the old relay and issue/redeploy a fresh bundle; distribute it through a trusted channel.

### 2. Start the gateway and origin

On the gateway:

```sh
./netunnel server --config "$HOME/netunnel-demo-bundle/edge/profile.json"
```

On the client, run your HTTP application on loopback port 3300. For this native HTTP-only demo, use `./netunnel test --quick -p 3300` in another foreground terminal. Place the complete issued `client/` directory at `$HOME/netunnel-demo-client`, then start the client:

```sh
./netunnel client --config "$HOME/netunnel-demo-client/profile.json"
```

With a one-route profile the name is read from the bundle. For a profile with multiple protocol routes, pass the exact preassigned name, for example `--name demo`. Do not replace the gateway name with its IP or change the requested route to claim another hostname. There is no public self-service enrollment for this native mode. The server and client are foreground processes; configure supervision separately if you want persistence across restart.

### 3. Add public HTTPS

On a gateway with Caddy, add **only** the designated visitor virtual host to the active configuration:

```caddyfile
demo.example.net {
    reverse_proxy 127.0.0.1:18180
}
```

Preserve the visitor HTTP Host; the pinned frp HTTP virtual host matches this name. Do not route visitor traffic to the control port. The public edge certificate is separate from the native tunnel's private mTLS CA. It must cover `demo.example.net` exactly, or by an applicable wildcard; a certificate for `example.net` alone does not cover its child. If using automatic public issuance, confirm authorized DNS, that Caddy can answer the applicable ACME challenge, and that its certificate account/storage is managed securely. HTTP-01 ordinarily needs public TCP/80, TLS-ALPN-01 public TCP/443; wildcard issuance normally uses DNS-01. Do not enable catch-all on-demand TLS for a native route.

Validate the entire effective Caddy configuration using the active service's binary and config path, then gracefully reload that service. For a typical Caddyfile installation, validation is:

```sh
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
```

Only expose the actual ingress required: TCP/443 for ordinary HTTPS, and UDP/443 if your Caddy instance is configured for HTTP/3. HTTPS and QUIC on those low ports need the authorized web edge service's listener privileges, not elevated privileges on the loopback HTML app or the client. Establish gateway control TCP/17443 separately; Netunnel's backend HTTP/raw listeners stay on loopback. Do not expose Caddy's admin API. Verify from outside the gateway using your normal trust store:

```sh
curl --fail --http2 --write-out '\nHTTP %{http_version}\n' https://demo.example.net/ping
curl --fail --http3-only --write-out '\nHTTP %{http_version}\n' https://demo.example.net/ping
```

Use curl with the requested features; the endpoint above uses the built-in test origin. Check the expected application response and actual HTTP version. H2 negotiation can fall back to HTTP/1.1; H3 must be tested independently. On shutdown, stop the dedicated client and gateway processes, remove only your route and its authorized firewall changes, revalidate/reload Caddy, and confirm the fixture is no longer reachable.

### Raw TCP/UDP, QUIC, and browser transports

To provision raw routes, add explicit port pairs to a new `init` bundle: `--tcp-port 18181 --tcp-target 3301` and/or `--udp-port 18182 --udp-target 3302`. Use `--tcp-wire-port` to select a known free gateway loopback carrier when provisioning on a different machine. These listeners are private by default; the HTTP Caddy stanza does not expose them. For a separate, authorized public ingress, run on the gateway:

```sh
./netunnel raw --config "$HOME/netunnel-demo-bundle/edge/profile.json" \
  --listen "$EDGE_BIND" --tcp-port 19181 --udp-port 19182
```

Select only the provisioned protocols and open only the approved external ports. The raw listener is not a user-authentication or TLS layer. For end-to-end TCP TLS, let the intended application terminate TLS on the TCP route; for QUIC/WebTransport, the application must support the protocol and present a valid certificate when required, with its own reachable UDP port that does not conflict with Caddy. A WebRTC app also needs suitable signaling and a viable ICE path, potentially STUN/TURN; raw UDP forwarding is not a TURN service. A Caddy-terminated H3 web request is not end-to-end QUIC, and an HTTP page cannot verify media/data transports.

For applications signing exact query bytes, the native **HTTP vhost** can sanitize a query field containing a raw semicolon; an encoded `%3B` is distinct. Use an appropriate raw application route when byte-for-byte request-target handling is required, and test it against your origin.

## Quick link mode

The client syntax below requires an existing, compatible Quick HTTPS broker. Put its exact approved hostname into `QUICK_RELAY`; it is **not** the native relay gateway from the walkthrough. The public staging client restricts accepted relay hostnames to its configured list; merely substituting an arbitrary domain or adding DNS will not make it work.

```sh
./netunnel -s "$QUICK_RELAY" -n demo -p 3300 -t 1h
./netunnel test --quick -p 3300 -s "$QUICK_RELAY" -n diagnostic -t 1min
./netunnel file ./public -s "$QUICK_RELAY" -n files
```

Run one invocation at a time for a given local port. `-n` requests a label; the broker allocates the actual unique guest hostname. The client prints the verified URL once ready. Keep its foreground process running. A current broker keeps an untimed lease while authenticated control polling remains active; `-t` sets a fixed elapsed limit from successful enrollment (up to 24 hours). Transient errors retry after about five seconds, preserving the same URL while the lease is valid. An expired lease may receive a different URL within the remaining duration, not a deadline reset. Ctrl-C attempts to close the lease; a lost client is reclaimed by the heartbeat idle window. Older brokers do not implement these updated lifetime rules.

Quick supports **bounded HTTP** and, with a compatible broker, ingress and client, an opt-in WebSocket endpoint. It is not native H3, arbitrary TCP/UDP, WebRTC, or WebTransport. The public guest pages run in an opaque sandbox without normal same-origin storage or cookies. The staged broker allows bodies up to 32 KiB per request and 256 KiB per response, one in-flight visitor request per lease, and capped concurrent admission. Updated leases are limited to eight visitor requests per second and 30 per rolling 120 seconds. A 15-second authenticated-heartbeat idle window reclaims a lost client. Enrollment and certificate authorization have additional limits; these defaults are not a production capacity promise. `file -s` requires an explicit, reviewed subdirectory and rejects whole home/root and other sensitive trees. A public guest URL is not authentication. Never expose a management endpoint or an arbitrary home, project, or temporary directory.

### At capacity

With an updated client and strict Quick broker, the limit is **15 simultaneous tunnels per verified client IP**, not 15 new signups per hour. The operator also sets a shared total cap of **1–15**; it can be lower, so 15 slots are not guaranteed to any one user. An IP is a rate-limit signal, **not** ownership. The client uses an installation-specific credential to prove which active tunnels it owns.

If capacity is full, an interactive terminal can show eligible tunnels owned by that installation. Explicitly choose one to replace it; the broker checks ownership and available authorization budget. With no terminal, no eligible tunnel, cancellation, or no selection within **30 seconds**, it exits without changing active routes. An intentionally replaced client exits and does not automatically enroll a replacement. Ordinary recoverable network failures retain the earlier retry behavior.

New exact-name certificate **authorizations** have a separate configurable budget (strict default: **20 per rolling seven days**). This is not a guarantee of CA issuance or another free slot; it does not revoke already eligible active names. Operators can apply lower admission or issuance budgets.

**Browser diagnostics:** The built-in test origin can verify ping, the exact query
string, a 64 KiB download and a 24 KiB synthetic upload. An HTTPS relay that
supports the fixture capability grants only the necessary permission for these
generated checks; ordinary guest pages retain their opaque origin and do not get
generic CORS or inline-script permission. On older relays, use the readable ping
and query links or the documented curl commands instead. The file origin never
generates a directory listing; a permitted directory without `index.html` now
returns 404 with an explanation.

**Why `:10443`?** The managed Quick relay is serving HTTPS on TCP 10443, so keep
the port printed in the URL. HTTPS defaults to 443 when no port is specified, and
the existing dashboard has its own 443 listener there. Moving Quick to 443
requires a coordinated edge-routing and public-authority change, not simply
removing the port. A server you operate may choose a different listener under
its own configuration.

**Operator scope:** the local Quick broker is a private test lab. A public deployment needs its own compatible edge, separate enrollment and guest routing, durable lease/certificate limits, appropriate browser isolation, trusted certificate issuance, and monitoring/rollback. This repository does not provide a portable one-command public Quick server installer. Use the native procedure above for a reproducible operator-managed relay.

## Test and dependencies

After `./netunnel fetch`, run the native loopback integration:

```sh
python3 -B tests/run_local.py
python3 -B quick/test_origin_smoke.py
python3 -B quick/file_smoke.py
```

The loopback suite does not verify public DNS, certificate issuance, firewall behavior, or transport performance across the Internet. See [third-party notices](THIRD_PARTY.md) for the frp version and license.
