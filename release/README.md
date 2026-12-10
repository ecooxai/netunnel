# Linux release bundles

Use the **linux-x64** download for x86-64 (AMD/Intel), **linux-arm64** for AArch64. Each tarball contains Netunnel’s Python 3 launcher, runtime modules, the diagnostic HTML, and both pinned native frp executables. Requires Python 3.11+; profile issuance additionally requires the OpenSSL command. Caddy and operator-managed DNS/TLS for a public relay are separate. These archives do not install system services.

Download the tarball for your machine and `SHA256SUMS` from the [same release](https://github.com/ecooxai/netunnel/releases), then run:

```sh
sha256sum --check --ignore-missing SHA256SUMS
# Replace the filename with the one you downloaded. Keep hidden .netunnel/bin in place.
tar -xzf netunnel-v0.1.2-linux-x64.tar.gz
cd netunnel-v0.1.2-linux-x64
./netunnel --help
./netunnel test --quick -p 3300          # compact local diagnostic, Python only
# Or, after stopping it and with Deno 2 on PATH:
./netunnel test -p 3300                  # full local HTTP/1.1 + WS dashboard
./netunnel file ./share -p 8000          # serve a selected directory on loopback
```

No `netunnel fetch` is necessary. Both architectures bundle their own `frpc` and `frps` and the upstream license. See `BUILD-INFO.json` for the exact source commit, architecture, pinned official archive URL and digest, and SHA-256 of each payload file. SHA-256 checks integrity; it is not an author signature. Source users can supply the matching v0.72.0 programs in `NETUNNEL_BIN_DIR`. Public quick mode and operator-issued profile mode have different protocol capabilities; see the project [usage and setup guide](https://github.com/ecooxai/netunnel#readme).

## Maintainers: build and test

From a clean, audited **public** checkout:

```sh
python3 release/build.py --version v0.1.2 --ref HEAD --out /tmp/netunnel-dist
cd /tmp/netunnel-dist && sha256sum -c SHA256SUMS
```

Smoke each matching archive on a native Linux host (run the following from the source checkout):

```sh
python3 release/smoke.py /tmp/netunnel-dist/netunnel-v0.1.2-linux-x64.tar.gz
# On an ARM64 host:
python3 release/smoke.py /tmp/netunnel-dist/netunnel-v0.1.2-linux-arm64.tar.gz
# Or explicitly emulate the ARM64 transport binaries on x64:
python3 release/smoke.py /tmp/netunnel-dist/netunnel-v0.1.2-linux-arm64.tar.gz --frp-emulator /path/to/qemu-aarch64-static
```

The builder reads an explicit allowlist via `git show`, never bundles untracked files, and checks the [upstream v0.72.0](https://github.com/fatedier/frp/releases/tag/v0.72.0) SHA-256 before extracting either executable. Pass `--cache /path` for pre-downloaded upstream archives and an offline build. For bit-for-bit comparison use the same Python/zlib and commit (gzip timestamps, archive ownership, order and modes are normalized). Smoke tests run with a temporary HOME and loopback-only network: help, local file/diagnostic origins, executable versions, and a real frpc → frps TCP round trip. No public lease or deployment is created.
