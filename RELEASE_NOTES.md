## Netunnel v0.1.0

- Publish an operator-issued HTTP or raw TCP/UDP route with native mutual TLS. Existing one-route client profiles use `./netunnel client --config profile.json`.
- Run the synthetic diagnostics with `./netunnel test` or serve a reviewed folder read-only using `./netunnel file`. Both are local by default. Quick publishing requires explicitly selecting a compatible HTTPS broker.
- Updated Quick client and broker support up to 15 concurrent tunnels per verified IP, subject to an operator-configured total of at most 15. When full, the terminal offers only eligible tunnels owned by this installation. Choosing nothing for 30 seconds, cancelling, or running non-interactively leaves active tunnels untouched. Intentionally replaced clients exit instead of enrolling again.
- The strict broker's separate default budget is 20 new exact-name certificate authorizations per rolling seven days. Authorizations are not promises of issuance.

### Downloads

Use `netunnel-v0.1.0-linux-x64.tar.gz` or `netunnel-v0.1.0-linux-arm64.tar.gz` and verify it against `SHA256SUMS`. Each includes frp and uses system Python 3.11+; OpenSSL is needed to issue native profiles. Keep the extracted directory intact. No `fetch` is required.

### Verification

Local Quick tests passed with 15 active tunnels, 45 verified POST requests through Caddy, and a real 30-second no-input timeout that left active tunnels untouched. This is release-software evidence, not a guarantee that a particular public broker is running this release or offering 15 free slots.
