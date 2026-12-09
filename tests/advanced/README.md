# Advanced UDP application smoke tests

Run from the repository root on Linux after installing the project's pinned frps/frpc binaries (see root README). Uses OpenSSL and Python 3.12. The project runtime does **not** need these Python packages; they are pinned specifically for repeatable local interoperability tests.

```sh
lab=$(mktemp -d)
uv venv --python 3.12 "$lab/venv"
uv pip install --python "$lab/venv/bin/python" -r tests/advanced/requirements-lab.txt
"$lab/venv/bin/python" tests/advanced/probe.py
```

Default mode starts the repository's real `./netunnel init`, `./netunnel server` and `./netunnel client`. Control, proxies and origins all bind IPv4 loopback, on temporary distinct ports. It generates disposable credentials and a localhost-only TLS certificate; no DNS, public Caddy, shared service, external STUN/TURN, or public credentials are used. Runs clean up their own processes and transient profiles. `--mode quic|webtransport|webrtc` selects one test. `--direct` is only an origin sanity check: it must **not** be counted as a tunnel pass.

What the default run asserts:

- **QUIC v1:** the client verifies the origin certificate/name, negotiates the echo ALPN, sends 32 KiB of random bytes on one bidirectional stream and checks the complete response.
- **WebTransport over H3:** a real HTTP/3 extended CONNECT for `webtransport` returns 200. The same session echoes an independent 32 KiB bidirectional stream and 257-byte datagram. Both endpoints use aioquic 1.3.0's supported WebTransport version.
- **WebRTC:** aiortc uses ICE + DTLS + SCTP to exchange a 4 KiB random binary DataChannel message. The initiator receives only the **edge UDP port** as a candidate; the responder gets no directly advertised candidate. The test checks the initiator's nominated pair and the responder's independent peer-reflexive nomination. A direct shortcut fails. SDP is exchanged in the fixture, not by Netunnel.

**Measured on Ruby, 2026-12-09:** all three passed in one run. QUIC and WebTransport went through relay UDP 35092 to origin 58111. WebRTC nominated initiator 54633 → edge 57056, origin 60021 ← client-relay socket 42702. Ports change every run. This measures protocol compatibility, **not** throughput or public availability, and is not by itself an independent browser, mobile NAT, media codec, STUN/TURN server, or arbitrary multiparty signaling test. Public endpoints require appropriate dedicated reachable ports; a Caddy HTTP reverse proxy alone is not an arbitrary QUIC/ICE forwarding proxy.


**Independent browser check:** run `"$lab/venv/bin/python" tests/advanced/chromium_probe.py` using installed Chromium (or set NETUNNEL_TEST_CHROMIUM to its executable path). The headless browser uses a fresh temporary profile, loads the test from loopback HTTP (a secure context) and uses the native JavaScript WebTransport API. It verifies the SHA-256 hash of a short-lived ECDSA P-256 certificate via serverCertificateHashes; no browser trust override or sandbox changes. Chromium 150.0.7871.114 passed a 4 KiB bidirectional stream and 64-byte datagram, through Netunnel UDP 50194 → 60372. This is independent **browser WebTransport** proof on loopback, not a public endpoint check or a browser WebRTC test.
