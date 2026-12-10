# Isolated Quick WSS acceptance

These tests run locally on Linux. They do not enroll at a public relay, use a public CA, change DNS, or modify the system trust store. TCP 10443 on loopback must be free. Use Python 3.11+ with the WS dependency installed, Deno 2, Node.js 22+, Chromium, Caddy (with the Caddyfile adapter and internal issuer), OpenSSL and NSS certutil.

From the repository root, with the Python environment active:

```sh
python3 tests/quick_wss/qa.py --caddy "$(command -v caddy)" --chromium "$(command -v chromium)"
python3 tests/quick_wss/fixture_via_uds.py --broker-profile --caddy "$(command -v caddy)" --chromium "$(command -v chromium)"
```

The first command starts **two independent app processes**, each with its own opt-in Quick lease, path and loopback port. The chat app sends a greeting, then echoes UTF-8 text with a prefix. The binary app sends a greeting, then transforms a 4 KiB buffer so the browser can verify every byte. Tests use real browser button clicks, native WebSocket events and two HTTP 101 handshakes, plus a 1000 close on each. The explicitly allowed web UI origin is a separate HTTPS site: a Quick sandbox iframe has an opaque origin and is not granted WS access.

Traffic travels through a local TLS Caddy, the permission-checked Unix-socket gateway, the actual Quick broker/client and finally each app. Only the test Chrome profile trusts the two ephemeral test CAs. The harness checks refusal of unauthorized control access, wrong WS paths/origins, and a second simultaneous socket on one lease; verifies the idle timeout and that the slot is subsequently reusable. Use `--skip-idle` for a faster check without waiting for the cutoff.

The second command runs the existing hashed Quick HTTP fixture tests *through the Unix-socket adapter*, not only through a direct proxy to the broker. It covers the test dashboard's four controls and the restrictions on exposing synthetic fixture responses. Neither test establishes that a public relay was updated.
