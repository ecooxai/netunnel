#!/usr/bin/env python3
"""Disposable loopback origins; no files, commands, redirects, or app data."""

import argparse
import contextlib
import hashlib
import http.server
import json
import socket
import socketserver
import threading

MARKER = b"netunnel-smoke-v1\n"
URL_PROBE = "/__netunnel_url_probe__/"
TCP_EOF = b"\x00netunnel-tcp-peer-saw-eof\xff"
BODY_LIMIT = 256 * 1024
UDP_LIMIT = 1400
LOOPBACK = "127.0.0.1"


def payload(size, seed):
    """Generate distinct byte sequences, including NUL and high bytes."""
    return bytes((i * 13 + (i >> 8) * 29 + seed) % 256 for i in range(size))


BLOB = payload(BODY_LIMIT, 37)


class HTTPOrigin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(5)
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super().setup()

    def log_message(self, fmt, *args):
        pass

    def reply(self, status, data):
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def url_probe(self):
        # self.path may be normalized by BaseHTTPRequestHandler. For URL
        # fidelity testing, record only what the actual request line carried.
        parts = self.raw_requestline.rstrip(b"\r\n").split(b" ", 2)
        probe_prefix = URL_PROBE.encode()
        if (len(parts) != 3 or not parts[1].startswith((probe_prefix, b"/" + probe_prefix))):
            return False
        lengths = self.headers.get_all("Content-Length", [])
        try:
            length = int(lengths[0]) if len(lengths) == 1 else 0 if not lengths else -1
            target = parts[1].decode("ascii")
        except (UnicodeDecodeError, ValueError):
            length = -1
        if not 0 <= length <= BODY_LIMIT or self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self.reply(400, b"invalid URL probe request\n")
            return True
        body = self.rfile.read(length)
        if len(body) != length:
            self.close_connection = True
            self.reply(400, b"short URL probe request\n")
            return True
        data = json.dumps({
            "method": self.command,
            "target": target,
            "body_bytes": len(body),
            "body_sha256": hashlib.sha256(body).hexdigest(),
        }, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        self.reply(200, data)
        return True

    def do_GET(self):
        if self.url_probe():
            return
        if self.path == "/health":
            self.reply(200, self.server.marker)
        elif self.path == "/blob":
            self.reply(200, BLOB)
        else:
            self.reply(404, b"not found\n")

    def do_POST(self):
        if self.url_probe():
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if (self.path != "/echo" or not 0 <= length <= BODY_LIMIT
                or self.headers.get("Transfer-Encoding")):
            self.close_connection = True
            self.reply(400, b"invalid fixture request\n")
            return
        data = self.rfile.read(length)
        if len(data) != length:
            self.close_connection = True
            self.reply(400, b"short fixture request\n")
            return
        self.reply(200, data)

    def do_PUT(self):
        if not self.url_probe():
            self.reply(404, b"not found\n")

    def do_PATCH(self):
        if not self.url_probe():
            self.reply(404, b"not found\n")


class TCPOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        remaining = BODY_LIMIT
        try:
            while remaining:
                data = self.request.recv(min(remaining, 16384))
                if not data:
                    self.request.sendall(TCP_EOF)
                    break
                self.request.sendall(data)
                remaining -= len(data)
            self.request.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class UDPOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        data, server_socket = self.request
        if len(data) <= UDP_LIMIT:
            server_socket.sendto(data, self.client_address)


class FixtureHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True


class FixtureTCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


class FixtureUDPServer(socketserver.UDPServer):
    pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--http-port", type=int, default=0)
    parser.add_argument("--tcp-port", type=int, default=0)
    parser.add_argument("--udp-port", type=int, default=0)
    parser.add_argument("--marker", default=MARKER.decode().rstrip(),
                        help="public identifier (one line; do not pass a secret)")
    args = parser.parse_args()
    marker = args.marker.encode() + b"\n"
    if b"\n" in marker[:-1] or b"\r" in marker or not 2 <= len(marker) <= 129:
        parser.error("marker must be a single nonempty line of at most 128 UTF-8 bytes")
    with contextlib.ExitStack() as stack:
        servers = {
            "http": stack.enter_context(FixtureHTTPServer((LOOPBACK, args.http_port), HTTPOrigin)),
            "tcp": stack.enter_context(FixtureTCPServer((LOOPBACK, args.tcp_port), TCPOrigin)),
            "udp": stack.enter_context(FixtureUDPServer((LOOPBACK, args.udp_port), UDPOrigin)),
        }
        servers["http"].marker = marker
        for server in servers.values():
            threading.Thread(target=server.serve_forever, daemon=True).start()
        print(json.dumps({name: server.server_address[1] for name, server in servers.items()}),
              flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
        finally:
            for server in servers.values():
                server.shutdown()


if __name__ == "__main__":
    main()
