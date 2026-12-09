# Pulse Arcade: Netunnel diagnostics

This lab measures negotiated protocols and verifies small payloads over a deployment you control. Example DNS names in this guide must be replaced with your own.

The page and test fixture run in Deno on Ruby's loopback interface. A fixed raw Netunnel route connects the VPS to Ruby; the VPS handles visitor TLS via the dedicated dashboard services, not Caddy as an HTTP proxy. Certificate issuance and renewal are separate from visitor traffic. The demo never exposes Ruby's WebTerm on port 10000, a shell, or arbitrary files. It only serves generated test payloads and an allowlist of demo routes.

The deployed dashboard’s **internal managed** Ruby-to-VPS leg currently uses an SSH forward. That does not apply to an ordinary [direct Netunnel client](../README.md#connect-a-client-directly-without-ssh), which uses a pre-provisioned mTLS TCP connection without SSH. Do not use dashboard service credentials for an external client.

## What the dashboard measures

**Two hop latencies.** The browser’s relay ping ends at the VPS; the VPS separately times a request and validated reply through Netunnel to Ruby. These are independent round trips including application handling, not one-way network times or values obtained by subtracting totals. During an active visible tab the page attempts each probe every **0.5 seconds**, with no overlapping request per probe. The mean and spike share cover up to **120 successful samples from the past 60 seconds** per hop. A spike is strictly greater than **1.3× that hop’s current arithmetic mean**. Failure/timeout is shown separately and excluded from the mean and denominator; spike share is not packet loss. Use **Pause tests** to stop periodic probes.

**Transport checks.** Each card records only a verified reply. Fallback does not count as a successful HTTP/3 sample. UDP reachability, local browser APIs, and certificate trust depend on the visitor's actual network/browser.

| Card | Visitor → VPS | VPS → Ruby |
| --- | --- | --- |
| HTTP/2 | Native H2 over HTTPS on TCP/443; the page checks the negotiated protocol | Fixed Ruby HTTP ping through Netunnel |
| HTTP/3 | Native H3 over QUIC on UDP/443; HTTPS TCP/19443 bootstraps the separate measurement and advertises UDP/443, but never counts as an H3 result | H3 handler waits for a verified Ruby HTTP ping through Netunnel |
| WebSocket | Secure WebSocket upgrade on the HTTPS host | The fixed WebSocket endpoint reaches the Deno echo through Netunnel |
| WebTransport | Browser-native WebTransport datagrams at `https://dashboard.example.com/wt` over UDP/443 | Edge validates the same payload against the Deno echo/hash through Netunnel |
| WebRTC | Browser-native ICE/DTLS/SCTP DataChannel, with HTTPS offer signaling and bounded UDP listeners on 19021–19024 | Edge validates the same payload against the Deno echo/hash through Netunnel |

H3, WebTransport and WebRTC terminate at the VPS; they are **not** native protocol passthrough to Ruby in this dashboard. The implementation does not supply general STUN/TURN, multiparty WebRTC, arbitrary public raw TCP/UDP, or media-call routing. Loopback protocol tests prove application behavior, not public firewall or NAT reachability.

## Integrity checks and transfer buttons

On load, the page checks nested paths and exact queries (duplicates and empty values, escaping, ordering, a literal query semicolon), UTF-8 text, JSON, and generated PNG and WAV uploads. The fixture echoes the exact request target and returns MIME type, byte count and SHA-256 to check the original payload. The text/JSON/image/audio cases use tiny generated data, not personal files. A browser URL fragment is client-only and is not sent.

The **1 MiB** download and upload run **only on button clicks**. They measure end-to-end application payload throughput for the selected transfer, not raw network bandwidth. The upload is generated in memory and verified by byte count and SHA-256; the download can be saved after the test. The origin does not persist uploads.

## Release evidence

- An external check with normal certificate trust verified the deployed hostname and actual HTTP/1.1 and HTTP/2, including a 4,193-byte request target preserved verbatim.
- Chromium on the deployed hostname passed 4/4 paths, 3/3 queries, 2/2 text and JSON payloads, the 130-byte PNG and the 172-byte WAV. Its secure WebSocket upgrade returned 101 and 46/46 replies were exact. No bulk test ran on load.
- Browser download and click-upload each verified the generated 1 MiB fixture byte count and digest; standalone public HTTP/1.1 and HTTP/2 uploads also passed. These are application integrity results, not a maximum bandwidth measurement.
- Independent external Chromium on the current release recorded 3 H3 and 5 H2 samples, 7 WebSocket echoes, 4 WebRTC DataChannel echoes with a nominated UDP ICE candidate, and 5 valid WebTransport echoes after native session establishment. Browser Resource Timing confirmed actual H3 instead of TCP fallback; the advanced requests also exercised the configured Ruby HTTP leg. All five integrity cards passed; ten injected wrong-nonce replies were excluded. The standalone Ruby H3-only curl did not connect, so the browser and CLI outcomes are reported separately.

## Developer and operator references

- [Deno source and local smoke commands](origin/README.md), with front-end assets under [`public/`](public/).
- [Native UDP application endpoints and isolated Chromium lab](advanced/README.md).
- Managed deployment and service maintenance. Only an authorized operator should install, restart, rotate credentials, or expose listeners. Never copy key material into this project or the web root.
- For a public release, verify the exact hostname using external clients and their normal trust store, negotiated protocol for H2/H3 (no fallback), and matching data for WebSocket, WebTransport and WebRTC. Use an actual nominated ICE candidate pair for a WebRTC claim. Report a deployed listener that cannot be reached as **not externally verified**, not as a pass.
