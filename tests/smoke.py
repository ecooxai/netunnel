#!/usr/bin/env python3
"""Verify a Netunnel fixture through an explicitly nominated endpoint."""

import argparse
import contextlib
import hashlib
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import urllib.parse

from fixture import BODY_LIMIT, MARKER, TCP_EOF, URL_PROBE, payload

TIMEOUT = 10
HTTP_FLAGS = {"1.1": "--http1.1", "2": "--http2", "3": "--http3-only"}


def require(condition, summary):
    if not condition:
        raise ValueError(summary)


def expect_bytes(actual, expected, summary):
    if actual != expected:
        def digest(data):
            return f"{len(data)} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}"
        raise ValueError(f"{summary}: got {digest(actual)}; expected {digest(expected)}")


def http_base(args):
    url = urllib.parse.urlsplit(args.url)
    require(url.scheme in ("http", "https") and url.hostname and not url.username
            and not url.password and not url.query and not url.fragment,
            "use an http(s) base URL without credentials, query, or fragment")
    require(url.scheme == "https" or all(ver == "1.1" for ver in args.protocol),
            "HTTP/2 and HTTP/3 smoke checks require an HTTPS endpoint")
    return args.url.rstrip("/")


def curl_http(args, version, url, response, extras=()):
    command = [args.curl, "--disable", "--silent", "--show-error", "--noproxy", "*",
               "--max-time", str(TIMEOUT), "--output", str(response),
               "--write-out", "%{http_version} %{http_code}", HTTP_FLAGS[version]]
    if args.cacert:
        command.extend(("--cacert", args.cacert))
    if args.resolve:
        for item in args.resolve:
            command.extend(("--resolve", item))
    command.extend(extras)
    command.append(url)
    return subprocess.run(command, capture_output=True, text=True, timeout=TIMEOUT + 2)


def require_http_200(proc, version, label):
    require(proc.returncode == 0, f"curl {version} {label}: {proc.stderr.strip()}")
    require(proc.stdout.strip() == f"{version} 200",
            f"{label}: expected HTTP/{version} 200; curl reported {proc.stdout.strip()!r}")


def check_http(args):
    base = http_base(args)
    with tempfile.TemporaryDirectory(prefix="netunnel-http-smoke-") as temp:
        req = pathlib.Path(temp, "upload")
        response = pathlib.Path(temp, "download")
        upload = payload(65536, 51)
        req.write_bytes(upload)
        for ver in dict.fromkeys(args.protocol):
            for path, expected, post in (
                ("/health", MARKER, False),
                ("/blob", payload(BODY_LIMIT, 37), False),
                ("/echo", upload, True),
            ):
                if path == "/health":
                    expected = args.marker.encode() + b"\n"
                extras = ("--data-binary", f"@{req}") if post else ()
                proc = curl_http(args, ver, base + path, response, extras)
                require_http_200(proc, ver, path)
                expect_bytes(response.read_bytes(), expected, f"HTTP/{ver} {path}")
            print(f"PASS HTTP/{ver} marker, 256 KiB download, and 64 KiB upload")


def url_cases():
    long_query = "big=" + ("aZ%2F_9-" * 512) + "&end=kept"
    return (
        ("nested path", "GET", "nested/v1/a.json?x=1", None, None, b""),
        ("escaped reserved characters and slash case", "GET",
         "nested%2Fleaf%2fitem/%25/%3F/%23;part?one=%3F%26%3D%3B%23&two=%25", None, None, b""),
        ("double slash and literal/encoded dot segments", "GET",
         "a//b/.././c/%2e%2E/end?keep=1", None, None, b""),
        ("UTF-8 escapes", "GET",
         "%E9%9B%AA/%F0%9F%8D%8C?accent=caf%C3%A9&text=%E9%9B%AA", None, None, b""),
        ("ordered repeated, empty, bare params", "GET",
         "list?k=first&k=second&k=&flag&=value&&tail=last", None, None, b""),
        ("valid raw query delimiters", "GET",
         "query?semi=a;b&reserved=what?/inside&comma=a,b", None, None, b""),
        ("plus, encoded space, escaped plus", "GET",
         "spacing?form=a+b&space=a%20b&plus=a%2Bb", None, None, b""),
        ("leading double slash", "GET", "/double?kept=1", None, None, b""),
        ("path with no query", "GET", "bare", None, None, b""),
        ("explicit empty query", "GET", "bare?", "bare", None, b""),
        ("fragment remains client-side", "GET", "client?server=hello%23world", None,
         "#fragment-never-sent%2Fnot-query", b""),
        ("long query", "GET", "long?" + long_query, None, None, b""),
        ("POST body", "POST", "resource%2F1?copy=1&copy=2", None, None, payload(257, 31)),
        ("PUT body", "PUT", "resource%2f2?mode=replace&empty=", None, None, payload(2048, 32)),
        ("PATCH body", "PATCH", "resource/%E9%9B%AA?bare&mode=changes", None, None,
         payload(4096, 33)),
    )


def wire_target(target):
    return "/" + URL_PROBE + target[1:] if target.startswith("/") else URL_PROBE + target


def check_url_case(args, base, version, req, response, case):
    label, method, target, connection_path, fragment, body = case
    target = wire_target(target)
    extras = ["--path-as-is", "--request", method]
    if fragment is None and label != "nested path":
        # A URL client may uppercase escape nibbles or elide a bare
        # '?'. Pin the actual wire target for fidelity checks.
        extras.extend(("--request-target", target))
    if body:
        req.write_bytes(body)
        extras.extend(("--data-binary", f"@{req}"))
    url = base + (wire_target(connection_path) if connection_path else target) + (fragment or "")
    proc = curl_http(args, version, url, response, extras)
    require_http_200(proc, version, label)
    origin = json.loads(response.read_text())
    expected = {
        "method": method,
        "target": target,
        "body_bytes": len(body),
        "body_sha256": hashlib.sha256(body).hexdigest(),
    }
    if expected != origin:
        if origin.get("target") != target:
            left = origin.get("target")
            raise ValueError(f"{label}: origin target not byte-exact: "
                             f"got {str(left)[:280]!r}; expected {target[:280]!r}")
        raise ValueError(f"{label}: origin method/body mismatch")


def check_urls(args):
    base = http_base(args)
    cases = url_cases()
    failed = 0
    with tempfile.TemporaryDirectory(prefix="netunnel-url-smoke-") as temp:
        req = pathlib.Path(temp, "upload")
        response = pathlib.Path(temp, "response")
        for version in dict.fromkeys(args.protocol):
            successes = 0
            for case in cases:
                try:
                    check_url_case(args, base, version, req, response, case)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    failed += 1
                    print(f"FAIL HTTP/{version} URL case: {error}", file=sys.stderr)
                else:
                    successes += 1
            print(f"HTTP/{version} {successes}/{len(cases)} exact URL request targets, methods, and bodies",
                  flush=True)
            if args.diagnose_invalid:
                for label, target in (("invalid path escape", "bad%ZZ?tail=kept"),
                                      ("invalid query escape", "query?bad=%ZZ&tail=kept")):
                    target = wire_target(target)
                    result = curl_http(args, version, base + URL_PROBE, response,
                                       ("--request-target", target))
                    if result.returncode:
                        target_status = f"curl exit {result.returncode}"
                    elif result.stdout.strip() == f"{version} 200":
                        target_status = ("preserved" if json.loads(response.read_text()).get(
                            "target") == target else "rewritten")
                    else:
                        target_status = f"response {result.stdout.strip()}"
                    print(f"INFO HTTP/{version} {label}: {target_status}", flush=True)
    require(not failed, f"{failed} URL case(s) did not preserve the expected request")


def check_tcp(args):
    data = payload(65536, 19)
    require(not args.early_fin or args.require_half_close, "--early-fin requires --require-half-close")
    with socket.create_connection((args.host, args.port), timeout=TIMEOUT) as connection:
        connection.sendall(data)
        received = bytearray()
        if args.early_fin:
            connection.shutdown(socket.SHUT_WR)
        while len(received) < len(data):
            block = connection.recv(min(16384, len(data) - len(received)))
            if not block:
                break
            received.extend(block)
        expect_bytes(received, data, "TCP payload")
        if args.require_half_close:
            if not args.early_fin:
                connection.shutdown(socket.SHUT_WR)
            proof = bytearray()
            while len(proof) <= len(TCP_EOF):
                block = connection.recv(64)
                if not block:
                    break
                proof.extend(block)
            expect_bytes(proof, TCP_EOF, "TCP post-EOF origin reply")
    mode = (" and verified early half-close" if args.early_fin else
            " and verified drain-first half-close" if args.require_half_close else "")
    print("PASS TCP 64 KiB exact echo" + mode)


def check_udp(args):
    address = socket.getaddrinfo(args.host, args.port, type=socket.SOCK_DGRAM)[0]
    family, _, protocol, _, target = address
    sizes = (32, 256, 1000)
    with contextlib.ExitStack() as stack:
        clients = [stack.enter_context(socket.socket(family, socket.SOCK_DGRAM, protocol))
                   for _ in range(2)]
        for client in clients:
            client.settimeout(TIMEOUT)
            client.connect(target)
        require(clients[0].getsockname()[1] != clients[1].getsockname()[1],
                "UDP verification requires two distinct source ports")
        for i, size in enumerate(sizes):
            want = [payload(size, 30 + 5 * i + j) for j in range(2)]
            for client, expected in zip(clients, want):
                require(client.send(expected) == size, "short UDP send")
            for client, expected in zip(clients, want):
                expect_bytes(client.recv(size + 16), expected, "UDP datagram/peer")
        for client in clients:
            client.settimeout(0.1)
            try:
                client.recv(65535)
            except TimeoutError:
                pass
            else:
                raise ValueError("unexpected extra UDP datagram")
    print("PASS UDP boundaries and exact bytes for six datagrams from two distinct peers")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    http = modes.add_parser("http", help="require the specified HTTP negotiation and exact bodies")
    urls = modes.add_parser("urls", help="verify exact raw URL request targets and request bodies")
    for mode in (http, urls):
        mode.add_argument("url")
        mode.add_argument("--protocol", choices=HTTP_FLAGS, action="append", required=True)
        mode.add_argument("--curl", default="curl")
        mode.add_argument("--cacert", help="trust a specific test CA; never disable verification")
        mode.add_argument("--resolve", action="append", help="curl HOST:PORT:ADDRESS override")
    http.add_argument("--marker", default=MARKER.decode().rstrip(),
                      help="expected public marker set on the fixture")
    http.set_defaults(run=check_http)
    urls.add_argument("--diagnose-invalid", action="store_true",
                      help="report behavior for malformed percent escapes separately")
    urls.set_defaults(run=check_urls)
    for name, run in (("tcp", check_tcp), ("udp", check_udp)):
        network = modes.add_parser(name)
        network.add_argument("host")
        network.add_argument("port", type=int)
        if name == "tcp":
            network.add_argument("--require-half-close", action="store_true",
                                 help="expect origin-only proof generated after receiving EOF")
            network.add_argument("--early-fin", action="store_true",
                                 help="send write EOF immediately after upload, before draining echo")
        network.set_defaults(run=run)
    args = parser.parse_args()
    try:
        args.run(args)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"FAIL {args.mode}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
