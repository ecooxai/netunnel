# Dashboard edge fixtures

`edge.cjs` is a small Node HTTP/1.1, H2 and WebSocket edge for the Deno dashboard.
By default it serves only on loopback. Set `NETUNNEL_DEMO_HOST` to your exact
TLS hostname and `NETUNNEL_DEMO_BIND` to an IP assigned to the edge; set the
matching hostname in the chosen browser fixture before deploying. Supply
`CREDENTIALS_DIRECTORY` containing a leaf chain `leaf.pem` and a non-public
`leaf.key` protected by your service manager. Do not copy credentials into this
repository. The included example listens on TCP 443 for the main page and 19443
for HTTP/3 discovery, sends fixed-path requests to a private HTTP bridge in
loopback 19713, and sends RTC signaling only to loopback 19020. For HTTP/3,
WebTransport and WebRTC, provision the separate [advanced demo](../advanced/README.md)
and its exact public hostname/cert before advertising these capabilities.

The Quick examples here are not a production configuration. Keep the broker and
certificate permission endpoint private, preserve exact Host/SNI checks, bind the
HTTP ingress through a group-restricted Unix socket, and strip credentials on
guest requests. The tests create their own disposable local CA. See
[Quick lab](../../quick/README.md) for scope and setup.
