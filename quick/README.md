# Netunnel Quick

Quick publishes one selected local HTTP app, without a per-client mTLS profile or SSH. Start with the private loopback lab below. Public HTTPS requires a separately configured, quota-limited Quick broker behind a permissioned Caddy edge.

The upgraded HTTPS path supports one optional `--ws-path` on ordinary compact clients; see [WebSocket setup and limits](../README.md#quick-publish-a-websocket-endpoint). Generic iframe/guest sandbox rules still apply.

## Built-in test and file servers

This page describes the Python-only fixtures. Omit `--quick` to start the full local dashboard (requires Deno 2), or see the [managed full dashboard](../README.md#open-a-managed-five-protocol-test-tunnel) for the operator-issued native path.

Run from the Netunnel checkout:

```sh
./netunnel test --quick -p 3300   # http://127.0.0.1:3300/
./netunnel file           # current directory, http://127.0.0.1:8000/
./netunnel file ~         # explicit home directory, loopback only
./netunnel file ./public  # another explicit directory
```

These commands bind IPv4 loopback by default and print the local URL. If the suggested port is occupied, choose another unused one with `-p`. Stop with Ctrl-C; `-t 1min` can give a run a time limit. A loopback service is reachable to other local processes: use a small dedicated directory when in doubt, and do not treat the filename filters as a privacy guarantee.

- **`test`** generates all of its own content and does not serve host files. Use the browser's visual checks; the fixture provides `GET /ping`, `GET /query` (the exact raw request target), `POST /echo` (up to 32 KiB, byte length and SHA-256) and `GET /download` (a generated 64 KiB file).
- **`file [DIR]`** serves eligible files read-only. Open a known file path directly, for example `http://127.0.0.1:8000/notes.txt`; a directory URL serves its `index.html` if present. There is no generated listing, and hidden paths, symlinks, traversal, common credential filenames, and non-regular files are rejected. It allows GET and HEAD only. A local file response can be up to 64 MiB.

### Explicitly publish through Quick HTTPS

Do not add `-s` unless the selected data may be public and the updated relay is available:

```sh
./netunnel test --quick -p 3300 -s t.dotnet.ddnsgeek.com -n diagnostic -t 1min
./netunnel file ./public -s t.dotnet.ddnsgeek.com -n files
```

The local listener still binds loopback. The relay issues a temporary public HTTPS URL; anyone who has that URL can reach the exposed content. For `file`, public mode requires an explicit directory and refuses the home directory, its parents, filesystem root, hidden directories and sensitive system trees. Choose a reviewed subdirectory containing **only** intended public files. The Quick relay limits each response to **256 KiB**, regardless of the larger local file-server cap.

The public Quick page is sandboxed for stateless HTTP content. It is not a general proxy for sites that need cookies, browser origin storage, unrestricted same-origin API fetches. The public test page provides direct links and curl examples where its fetch buttons cannot operate within the opaque sandbox. **No H3, WebRTC or WebTransport support is established by these fixtures**; those are separate from the native dashboard transport tests. Test these fixture commands in isolation before exposing them through an operator-controlled edge.

Test commands:

```sh
python3 -B quick/test_origin_smoke.py
python3 -B quick/file_smoke.py
```

### Browser compatibility

The synthetic diagnostics use a bounded opt-in for a compatible HTTPS broker.
It verifies the exact bundled page and known fixture responses, retains the
sandbox, and exposes only credential-free ping, query, download, and echo.
Normal guest app responses do not gain CORS permissions. A legacy broker may
serve only the direct links and CLI checks. Preserve the port printed in the
URL: the managed Quick listener is 10443, not the unrelated dashboard on 443.

## Run locally

In two terminals from the repository root:

    python3 -B quick/relay.py --port 18482
    python3 -B quick/client.py --local-port 3000 --server-port 18482

Port 3000 must be an intentionally selected local HTTP application, not an
admin service. The client may only connect to IPv4 loopback. It prints a URL
like `http://qt-<random>.quick.localhost:18482/` but does not print its bearer
credential. Use the generated hostname in both places below if your client
doesn't resolve special localhost subdomains:

    curl --disable --noproxy '*' \
      --resolve qt-<random>.quick.localhost:18482:127.0.0.1 \
      http://qt-<random>.quick.localhost:18482/

Stop with Ctrl-C. Early client exit stops forwarding; the unused route and
credential expire automatically. Active tunnel URLs are visible to anyone who
has local access to this listener and knows the label. Do not use the label as
application authentication or point the tunnel at sensitive applications.

Run the disposable fixture and negative checks:

    python3 -B quick/smoke.py

The test sends requests to loopback using the issued virtual Host; it does not
test real DNS, TLS, production edge policy, or browser isolation.

## Deliberate limits

- Allocation always chooses a random 128-bit `qt-` label under
  `quick.localhost`. Clients can't select a label, claim a dashboard route,
  reuse a lease, or access another lease with their bearer. Port 10000 is blocked.
- Two-minute leases, up to two active leases per TCP peer IP, eight global,
  and up to four enrollments per peer per 30 seconds. Source does not come
  from caller-supplied forwarding headers. Control endpoints require the issued
  bearer after enrollment, do not allow browser Origin requests, and do not
  use tokens in URLs, cookies or normal logs.
- One in-flight request per lease; up to eight starts per lease per second and
  thirty per lease. Four-second visitor wait, 24 workers, 8 KiB parsed headers,
  32 KiB request bodies and 256 KiB responses. No disk persistence.
- GET, HEAD and POST; no CONNECT, raw TCP/UDP publication, arbitrary upstream
  selection, absolute URL, redirect forwarding, generic stream, or cookie
  forwarding. The CLI only contacts one locally chosen loopback HTTP port.
  Visitor authorization, cookies, forwarding headers, and arbitrary response
  headers are not transmitted. Treat it as a stateless HTTP capability demo.
- Default port 18482 is local-only HTTP. No `--bind` or public switch exists.
  Do not put the prototype behind a public HTTP proxy.

## Before launching public Quick

Use a dedicated abuse-controlled hostname namespace, not a path on a dashboard
or the apex. Put each guest on its own random hostname and browser origin,
with the enrollment API isolated from guest pages. Use a cookie-safe hosting
domain separate from signed-in services; consider public-suffix isolation for
guest subdomains and avoid any shared parent-domain cookies. Allocate an
operator-owned wildcard certificate for just the intended zone (typically
DNS-01); never mint public certificates from anonymous enrollment. Preserve a
strict exact allowlist for all standing dashboard and authenticated services.

Public implementation needs a hardened reverse edge that enforces HTTPS,
trusted source extraction, bounded per-source/global admission and bandwidth,
header/body/time limits, DDoS controls, abuse reporting, revocation, and
monitoring. It should hold tokens only in memory or in an appropriate secret
store, authenticate all backend traffic, isolate untrusted content, and avoid
publishing user/admin services. No production DNS, TLS, ingress, or abuse
policies are provisioned by this prototype. Existing private/mTLS operation is
unaffected.


## Optional exact-name Caddy Ask gate (loopback lab)

Where a certificate for every fresh fourth-level hostname is preferred over a
wildcard certificate, a separate private Ask gate can authorize exact names.
This only implements and tests Caddy's permission endpoint. It does **not**
enable inbound public HTTPS, publish enrollment, request a real certificate,
update DNS, or route the public hostname through this prototype.

For a disposable test, set up a private ledger directory, then run the broker:

    state="$(mktemp -d)"
    python3 -B quick/relay.py --port 18482 --ask-port 18483 \
      --ask-zone dotnet.ddnsgeek.com --ask-db "$state/ledger.sqlite3"

The gate is disabled unless all three Ask options are given. The explicit
suffix above authorizes only server-allocated `qt-<32-lowercase-hex>.dotnet.ddnsgeek.com`
names, not the apex, the enrollment name or a wildcard. Use a
separate cookie-safe hosting zone in a public deployment. The development
client still prints a loopback URL; its label is also the label checked by the
gate. Test the active lease at:

    curl --disable --noproxy '*' \
      'http://127.0.0.1:18483/allow?domain=qt-<issued-label>.dotnet.ddnsgeek.com'

The response is 204 only for the exact eligible name. Otherwise it is non-2xx.
The lifecycle and limits are:

- A first certificate approval must occur within 120 seconds of allocation.
  The updated gate can continue authorizing an already-approved exact name
  while the same authenticated lease is still active. It refuses an expired
  lease. An edge can still have a cached certificate for an expired name; the
  HTTP data plane must check current lease ownership before forwarding content.
- The explicitly shared loopback lab uses two distinct newly approved names per
  rolling hour and four per rolling 24 hours. Strict direct-IP deployments have
  a separate configurable budget, by default 20 new authorizations per seven days. Same-name repeats during an eligible
  lease don't consume another grant. Authorization charges the budget even if
  Caddy/ACME later fails. This limits authorizations for distinct names, not all
  CA requests, same-name retries, orders, or issuance outside this broker. Keep
  independent Caddy and CA account limits.
- Persistent rows mark all allocated labels, not only issued certificates, and
  are never reused or recycled. Use an owner-only persistent directory in any
  durable pilot; back it up across service moves. Do not routinely remove old
  rows, reset it to replenish the budget, or assign old URLs to new tenants.
  Browser storage and service workers can survive after a link has expired.
  A pre-issued pool also must consume each public hostname once per anonymous
  origin, not rotate it back into the pool.
- Wrong, unknown, stale, or unavailable authorization fails closed. The HTTP
  endpoint itself binds only to `127.0.0.1`, on a port distinct from the relay.
  Do not proxy it publicly or map it as a guest origin.

For a separately provisioned Caddy instance on the same machine, the documented
global directive shape is:

    {
        on_demand_tls {
            ask http://127.0.0.1:18483/allow
        }
    }

The relevant isolated TLS policy also needs explicit on-demand enablement.
Do not add it to the existing catch-all, apex, or dashboard sites. Public exact
certificates can use HTTP-01 or TLS-ALPN-01 instead of DNS-01 when the CA can
reach the correct edge on standard port 80 or 443. A browser-facing test on a
high port alone does not establish challenge reachability. Use a staging CA
first, scope any on-demand TLS policy narrowly, enforce abuse controls and
remember that exact publicly trusted hostnames may appear in Certificate
Transparency logs.

    python3 -B quick/caddy_ask_smoke.py

The test checks exact-name HTTP permission, concurrent grant caps, loopback
authority, expiry, idempotency, persistent quotas and no hostname reuse across
a restart. It deliberately doesn't run Caddy or contact the CA.


## Compact Quick CLI and staged HTTPS

These options are available in the current checkout and were exercised locally. To use the updated lifetime behavior on a public hostname, the operator must have deployed the matching broker; the public canary's existing lease and shutdown rules are separate.

Once an authorized Quick relay is actually running on the server, the normal
client command is:

```sh
./netunnel -s t.dotnet.ddnsgeek.com -n demo -p 3300          # while connected
./netunnel -s t.dotnet.ddnsgeek.com -n demo -p 3300 -t 1h   # hard elapsed cutoff
./netunnel -s t.dotnet.ddnsgeek.com -p 3300 -t 1min        # generated name, one minute
```

Use **one** command per local app. The HTTPS relay port defaults to 10443. An explicit host:port works too. For a
numeric IP, also supply a DNS name from the relay's trusted certificate, for
example `-s 203.0.113.10:10443 --tls-name t.dotnet.ddnsgeek.com`. This changes
the socket address, not TLS peer identity. No signing certificate checks can
be disabled by the CLI.

The server allocates `qt-demo`, then `qt-demo-2`, `qt-demo-3`, and so on without
ever recycling an old hostname. The requested name is a 1–20 character
lowercase ASCII DNS slug, excluding reserved names and the automatic `qt-`
prefix. Without `-n`, the name is generated as `qt-3300-<random>`. Both are
temporary **public** URLs when the relay is deployed, not authentication.
The CLI prints a warning to stderr, then prints just the one verified URL
to stdout after the tenant certificate is verified and the broker confirms
that the authenticated client is polling. The readiness check never
requests a path at the user's local app. Credentials are kept out of URLs,
stdout, filesystem and redirects. The public control channel is always
normal verified HTTPS at the exact chosen relay. On this test deployment
`t.dotnet.ddnsgeek.com` serves control, while the guest hostname is a
direct child of `dotnet.ddnsgeek.com`.

### Duration, output, and reconnects

- **No `-t`:** the updated broker sets no fixed elapsed cutoff. The route remains active while the foreground client keeps up authenticated control polling. Ctrl-C asks the broker to close the lease. If the process disappears or loses connectivity, the broker removes the route after the heartbeat idle window (15 seconds); do not assume a stopped client has a usable URL.
- **With `-t`:** pass a positive integer with a unit, such as `1min` or `1h` (maximum 24 hours). The budget starts at the initial enrollment, **not** when the URL is first printed. Certificate readiness, outages and reconnect time count toward it. No reconnect or replacement resets the deadline.
- **Foreground output:** once the guest certificate and active route are verified, the client prints the URL on stdout and then stays quiet during normal forwarding. The startup notice, recoverable errors and retry notices go to stderr; no bearer token is printed. Leave the process running to keep the lease.
- **Retries:** on a recoverable failure the client waits about five seconds and tries again, unless the remaining duration is shorter. It uses the same token and URL while the lease is still active, without reprinting the URL. Only when the broker positively confirms the lease has ended does the client try for a newly allocated URL (and only using what remains of an explicit duration). New enrollment is subject to quota and certificate approval; retry does not guarantee another URL.
- **Compatibility:** this lifecycle requires the updated HTTPS broker. Older clients omitting duration retain the broker's legacy finite `--lease-ttl`. A new client against an old broker must not be described as providing the new lifetime rules; update the relay rather than falling back silently.

An isolated broker process for the staging relay uses:

    python3 -B quick/relay.py --port 18482 \
      --ask-port 18483 --ask-zone dotnet.ddnsgeek.com \
      --ask-db /owner-only/quick/ledger.sqlite3 --staging-https \
      --ingress-secret-file /owner-only/quick/ingress --lease-ttl 600 \
      --require-client-ip --ip-key-file /owner-only/quick/ip-key --max-active 15 \
      --cert-limit 20 --cert-window-days 7

The `--lease-ttl` option sets the **legacy** lease deadline (at most ten minutes in staging, two-minute default; the default loopback lab is capped at two minutes). It does not change the updated client's requested duration or heartbeat idle detection. An operator can end a whole staging run earlier; client duration does not override that boundary. The edge-to-broker
secret is separate from the temporary per-lease bearer. Keep it out of Caddy
configuration and admin JSON; use the operator's private edge bridge or
protected transport to attach it, replacing any caller-provided value.
Do not trust forwarding headers submitted by a client. An exact TLS edge control
route must overwrite `X-Netunnel-Quick-Client-IP` with the direct TCP/UDP peer
address before the authenticated local bridge. Strict mode requires a separate
private, durable IP HMAC key. It supports up to 15 concurrent tunnels per
canonical IP and 15 total; this is not a 15/hour signup quota. Certificate
authorizations and global allocation throttles are separate. Explicit
`--shared-loopback-quota` is for isolated tests only.
At capacity, the compact client can show only that local identity's eligible
running tunnels, not others sharing the same IP. An explicit selection may
replace one lease if there is certificate budget. No selection within 30
seconds, invalid selection or Ctrl-C keeps existing tunnels running. Use
ordinary Ctrl-C to stop a client you started. A duration-aware
lease permits up to eight visitor requests per second and 30 per rolling
120 seconds; legacy finite clients keep the original 30-request total.

All staged tenant documents are served with
`Content-Security-Policy: sandbox allow-scripts`, so scripts can render but
have an opaque origin: document cookies, origin storage and other same-origin
browser capabilities are not available. The edge strips visitor credentials
and the broker does not forward response cookies. This is a limited anonymous
demo, not an unrestricted substitute for an isolated hosting domain.

Offline staging tests with a trusted Caddy binary:

    python3 -B quick/named_smoke.py
    python3 -B quick/duration_smoke.py
    python3 -B quick/https_staging_smoke.py --caddy /path/to/caddy
    python3 -B quick/https_cli_smoke.py --caddy /path/to/caddy

The duration smoke observed a real one-second explicit expiry and 15-second idle expiry; it used a controllable clock for the one-minute fixed lease, the untimed lease beyond one hour with valid heartbeats, and the non-resetting replacement deadline. In an isolated Caddy outage test, the CLI printed a retry notice, waited about five seconds, then served an independent POST at the same verified URL. It made one hostname reservation and did not print a replacement URL. Ctrl-C revoked the route (the next visitor request returned 404). This is a local fault-recovery result, not proof of a public upgrade.

The tests bind one standalone Caddy at 127.0.0.1:10443 (they refuse to change
an existing listener), enable only a disposable local CA, and never use public
DNS or ACME. The optional `--chromium /path/to/chromium` argument on the
staging smoke runs a JS-rendering check under the opaque sandbox, pinned to the
test leaf after verified TLS; it does not change system trust.
