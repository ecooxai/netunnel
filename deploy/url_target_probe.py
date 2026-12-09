#!/usr/bin/env python3
"""Harmless loopback origin and exact raw request-target test driver."""
import argparse
import json
import pathlib
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOOPBACK = "127.0.0.1"
BODY = b"Netunnel\x00probe\r\nexact=+%2B&duplicate=x&duplicate=y\xff\n"
QUERY = "z=last&x=one&x=two&empty=&flag&plus=a+b&encoded=a%2bb&slash=%2F&percent=%25&uni=%E4%B8%AD&eq=a%3Db&z=first"
ENCODED_PATH = "/assets/a%2fb%2Fc/%E4%B8%AD%E6%96%87/%F0%9F%8E%A7"
CASES = [
    ("GET", "/", b""),
    ("GET", "/api/v1/items/42", b""),
    ("GET", ENCODED_PATH + "?" + QUERY, b""),
    ("GET", "/mixed/%252F/foo%20bar/%3Fquestion%23hash/%2Bplus?q=%252F&x=", b""),
    ("GET", "/checkout//a///b/?" + QUERY, b""),
    ("GET", "/target/bare-question?", b""),
    ("GET", "/target/a/../b/./c?keep=one&keep=two", b""),
    ("GET", "/target/a/%2e%2e/b/%2E/c?semi=one;two&keep=", b""),
    ("GET", "/target/a/%2e%2e/b/%2E/c?semi=one%3Btwo&keep=", b""),
    ("POST", ENCODED_PATH + "?" + QUERY, BODY),
]


def origin(port, marker):
    class Handler(BaseHTTPRequestHandler):
        def echo(self):
            n = int(self.headers.get("Content-Length", "0"))
            if n < 0 or n > 65536:
                self.send_error(413)
                return
            body = self.rfile.read(n)
            target = self.raw_requestline.split(b" ", 2)[1].decode("ascii")
            out = json.dumps({"marker": marker, "method": self.command,
                              "target": target, "body_hex": body.hex()}).encode("ascii")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        do_GET = do_POST = echo

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer((LOOPBACK, port), Handler) as server:
        server.serve_forever()


def probe(args):
    curl_flags = {"1.1":"--http1.1", "2":"--http2", "3":"--http3-only"}
    failed = 0
    with tempfile.TemporaryDirectory(prefix="netunnel-url-target-") as d:
        d = pathlib.Path(d)
        for protocol in args.protocol:
            for method, target, body in CASES:
                cmd = ["curl", "--disable", "--noproxy", "*", "--silent", "--show-error",
                       "--max-time", "8", "--resolve", args.resolve,
                       curl_flags[protocol], "--path-as-is", "--request", method,
                       "--request-target", target, "-o", str(d/"response.json"),
                       "-w", "%{http_version} %{http_code}"]
                if args.cacert:
                    cmd += ["--cacert", args.cacert]
                if method == "POST":
                    (d/"body.bin").write_bytes(body)
                    cmd += ["--data-binary", "@" + str(d/"body.bin")]
                result = subprocess.run(cmd + [args.url], text=True, capture_output=True)
                if result.returncode != 0 or result.stdout != f"{protocol} 200":
                    failed += 1
                    print(f"FAIL {method} HTTP/{protocol} {target!r}: curl {result.returncode}: "
                          f"{result.stdout.strip()} {result.stderr.strip()}", flush=True)
                    continue
                try:
                    seen = json.loads((d/"response.json").read_bytes())
                except ValueError as exc:
                    failed += 1
                    print(f"FAIL {method} HTTP/{protocol} {target!r}: {exc}", flush=True)
                    continue
                expected = {"marker": args.marker, "method": method,
                            "target": target, "body_hex": body.hex()}
                if seen != expected:
                    failed += 1
                    diffs = {k:seen.get(k) for k,v in expected.items() if seen.get(k) != v}
                    print(f"FAIL {method} HTTP/{protocol} {target!r}; received mismatches: {diffs}", flush=True)
                    continue
                print(f"PASS {method} HTTP/{protocol} {target!r}, {len(body)} body bytes unchanged", flush=True)
    print(f"URL target result: {len(args.protocol)*len(CASES)-failed}/{len(args.protocol)*len(CASES)} exact", flush=True)
    return bool(failed)


parser = argparse.ArgumentParser(description=__doc__)
sub = parser.add_subparsers(dest="cmd", required=True)
p = sub.add_parser("origin")
p.add_argument("--port", type=int, required=True)
p.add_argument("--marker", required=True)
p = sub.add_parser("probe")
p.add_argument("url")
p.add_argument("--protocol", action="append", choices=("1.1", "2", "3"), required=True)
p.add_argument("--cacert")
for flag in ("resolve", "marker"):
    p.add_argument("--" + flag, required=True)
if __name__ == "__main__":
    args = parser.parse_args()
    raise SystemExit(origin(args.port, args.marker) if args.cmd == "origin" else probe(args))
