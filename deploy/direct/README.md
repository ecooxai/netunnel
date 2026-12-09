# Direct HTTPS without a Caddy proxy

Use a dedicated **raw TCP route** to avoid both Caddy's HTTP handling and the
frp HTTP vhost's query normalization. The relay sees bytes rather than HTTP.
Choose where visitor TLS ends:

1. **At the application.** For an app that already serves HTTPS, set its loopback
   HTTPS socket as the issued TCP target. Publish the edge's raw TCP listener;
   the app's own cert must cover the visitor name and the app handles ALPN.
2. **At the edge** in front of a plain HTTP app. This directory's socat/OpenSSL
   launcher handles visitor TLS and sends ordinary HTTP/1.1 bytes to the issued
   TCP route. It is not a multitenant router, HTTP proxy, or H2/H3 terminator.

The launcher binds against the edge's issued private `--tcp-port`, not
`--http-port`, `--tcp-wire-port`, or its control port. The client uses
`--tcp-target` to reach the one intended loopback origin. Never use management port
10000. Netunnel control mTLS is unchanged. Application authorization and Host
validation remain the application's responsibility; this launcher never routes
based on request fields.

## Reuse a local certificate safely

On the host that already holds the approved local fullchain and key, use:

    python3 deploy/direct/terminate.py --check \
      --listen 127.0.0.1 --port 18443 --backend-port 18181 \
      --host tunnel.example.com \
      --cert /approved/cert/fullchain.pem --key /approved/cert/privkey.pem

Check as the actual service account. This checks TLS support, hostname and trusted
chain, and private/public key match without opening sockets. Use the existing
certificate only if it covers the visitor hostname, the operator explicitly
permits service-account access, and the files are readable with (and retain)
appropriate permissions. A certificate for `relay.example.com` alone does not
cover `tunnel.example.com`. Don't print, export or copy off-node a
key, alter key permissions, or save it in the source tree.

Remove `--check` for loopback trials. To make it public, confirm the exact DNS and
an unused authorized interface and port, then pass the specific IPv4 address.
This command rejects wildcard addresses and ports below 1024 or at 10000. A
public URL on port 18443 explicitly includes `:18443`; do not replace an existing
443 listener to run this demo. DNS, firewall rules, and Caddy are untouched.
Arrange certificate renewal and only restart this dedicated process as needed.
Use `--ca-file` only for an isolated test under a private CA.

Requirements: Python 3, OpenSSL CLI, socat with OpenSSL support, and an issued
framed raw TCP route. TLS 1.2 minimum; 64 active socat children and a 60-second
idle limit. For a production app, prefer the application's production TLS stack
or an operator-managed dedicated listener.

## Reproducible local proof

From the project root, after `./netunnel fetch`:

    python3 -B deploy/direct/smoke.py

The script generates temporary test certificates and verifies them without
disabling TLS verification; all addresses are loopback, and no live keys or
Caddy are accessed. It passed HTTPS/1.1 both with TLS at the app and TLS at the
edge. Each mode passed 15/15 exact request targets, methods, and bodies, plus
three supplemental raw query cases and rejection of wrong certificate name and
wrong Host. All owned listeners are cleaned up.

Optional HTTP/2 passthrough proof (Node.js built-in HTTP/2 and curl with H2):

    python3 -B deploy/direct/smoke.py --h2

The raw TLS connection negotiated H2 at the application, not socat, and
that path passed 15/15 exact H2 targets, methods, and bodies. The test checks
the actual reported HTTP version, so HTTP/1.1 fallback cannot pass.
