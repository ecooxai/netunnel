# Contributing and testing
- Start with README.md. Treat generated profiles, client tokens, CA/private keys, certificates, SQLite ledgers and runtime output as local files; never add them to Git.
- Test with disposable loopback listeners and synthetic fixtures. Do not publish system services, home directories or a generic TCP/UDP proxy in Quick mode.
- Keep private relay interfaces loopback-only; new public endpoints must have explicit authentication, certificate verification, rate limits and narrow targets.
- Use normal TLS validation for live checks. Verify negotiated protocols and exact request path/query and response bytes rather than inferring support from configuration.
- Run the relevant smoke tests from README.md; include the protocol actually negotiated and whether tests were loopback or public.

For local full-dashboard changes, run `python3 -B quick/full_test_smoke.py --chromium /path/to/chromium` with Deno 2 and Node 22+ installed. Do not publish the local-mode fixture or claim native relay protocols from loopback checks. Use the managed `test --profile … --public-origin … --features …` runner and a dedicated, authenticated native profile for the public test tunnel.

For Quick WebSocket changes, exercise the matched broker, UDS adapter and client in an isolated TLS setup. Run `python3 quick/websocket_policy_smoke.py` and see `tests/quick_wss/` for the two browser fixtures. Keep authentication on all lease controls and do not silently open a public WebSocket endpoint for an existing HTTP-only lease.

## Required pre-push and pre-release protocol gate

Before **every GitHub push or release**, create a test web app tunnel and test WSS, WebRTC, HTTP/3, HTTP/2, and WebTransport. Keep the throwaway tunnel separate from production services and close it after 12 hours; arrange its timed cleanup before publishing. Record the tunnel, expiry, actual negotiated protocols and results, rather than inferring them from an HTTP status, browser feature flag or configuration.

Quick is not the native multi-protocol dashboard. Cover a Quick WebSocket change with a matched broker/client/ingress integration test. Use an operator-authorized managed profile for the independent public five-protocol test; report the two test modes separately. Never claim all five protocols for a Quick lease. If you cannot provision or verify the required test safely, hold the push/release and report the blocker.
