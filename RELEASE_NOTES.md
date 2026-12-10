# Unreleased: launch the full diagnostics app with `netunnel test`

- Full local dashboard (Deno 2) is now the default. `--full` and `--dashboard` are still aliases; use `--quick` for the compact Python-only fixture. Legacy `test -s` remains compact and emits a notice.
- Managed tests start the full Deno origin and authenticated native client together using an operator-issued profile and exact HTTPS features. The existing edge supplies WSS, H2, H3, WebRTC and WebTransport; opening the page alone does not verify them. No change to the public relay's capabilities, listeners or deployed service.

# Unreleased: bounded Quick WebSockets

- Add `--ws-path /ws` for one client-selected local endpoint; optionally admit one additional exact HTTPS browser Origin with `--ws-origin`. Text/binary message forwarding and negotiated subprotocols use the existing authenticated Quick control plane; no general TCP forwarding or default visitor permission changes.
- Requires matching client, broker, and UDS adapter plus optional `websockets==17.4` installed in the client and broker Python environments. This source change does not deploy to a live instance or migrate any listener to 443. Existing HTTP-only clients keep the established protocol.

## v0.1.2

- Add a local full diagnostic dashboard: `./netunnel test --full -p 3300`. Requires Deno 2 on PATH. The dashboard and origin assets are included in both Linux archives.
- Check URL paths, queries, JSON, image and audio bodies automatically. The real WebSocket echo and HTTP latency run locally; 1 MiB upload/download integrity checks run only on request.
- This option never creates a public tunnel. No change to public relay routing or ports, and no new public HTTP/3, WebTransport or WebRTC support.

# v0.1.1

- Browser diagnostics: make the Quick synthetic ping, exact-query, 64 KiB download,
  and 24 KiB upload checks work over HTTPS when the relay supports the verified
  fixture capability. Only exact generated fixture data is eligible. Ordinary
  pages remain sandboxed; no generic cross-origin or script permission was added.
- Read-only file serving: a permitted directory without an index returns HTTP 404
  with a short explanation, never a listing or a local filesystem path.
- Clarify that managed Quick URLs use HTTPS on port 10443. This release does not
  migrate the public listener to 443. Existing relays need the compatible
  fixture-aware broker and ingress policy to enable the new browser checks.

The Linux x86-64 and ARM64 archives bundle pinned frp binaries and the Python
launcher. Requires Python 3.11+; OpenSSL is additionally required for profile
issuance. Verify the downloaded archive against the attached SHA256SUMS.
