#!/usr/bin/env python3
"""Exercise Netunnel on loopback only, with isolated tmp state and owned children."""

import argparse
import contextlib
import http.client
import json
import os
import pathlib
import queue
import secrets
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

from fixture import BODY_LIMIT, LOOPBACK, FixtureTCPServer, TCPOrigin, payload

ROOT = pathlib.Path(__file__).resolve().parent.parent


@contextlib.contextmanager
def process(argv, log_path):
    with log_path.open("wb", buffering=0) as log:
        child = subprocess.Popen(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                 start_new_session=True)
    try:
        yield child
    finally:
        if child.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)


def poll(probe, until=12, children=()):
    deadline = time.monotonic() + until
    while time.monotonic() < deadline:
        for child in children:
            code = child.poll()
            if code is not None:
                raise ValueError(f"{pathlib.Path(child.args[0]).name} exited early ({code})")
        try:
            result = probe()
            if result is not None:
                return result
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(0.1)
    raise ValueError("timeout waiting for fixture or relay state")


def choose_ports(with_adapter=False):
    with contextlib.ExitStack() as stack:
        ports = []
        kinds = (socket.SOCK_STREAM,) * 3 + (socket.SOCK_DGRAM,)
        if with_adapter:
            kinds += (socket.SOCK_STREAM, socket.SOCK_DGRAM)
        for kind in kinds:
            sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
            sock.bind((LOOPBACK, 0))
            ports.append(sock.getsockname()[1])
        if len(set(ports)) != len(ports):
            return choose_ports(with_adapter)
        return ports


def tcp_route_gone(port):
    # A socket adapter may remain bound with no current outbound client; a
    # request must not reach the origin and must close instead of hanging.
    try:
        with socket.create_connection((LOOPBACK, port), timeout=0.5) as connection:
            connection.sendall(b"netunnel-test-after-disconnect")
            return True if connection.recv(1) == b"" else None
    except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError):
        return True


ORIGIN_FIN_PROBE = b"NETUNNEL LOCAL ORIGIN FIRST FIN"
ORIGIN_FIN_REPLY = b"netunnel origin finished writing"
AFTER_ORIGIN_FIN = payload(65536, 57)


def read_count(connection, size):
    output = bytearray()
    while len(output) < size:
        data = connection.recv(min(16384, size - len(output)))
        if not data:
            break
        output.extend(data)
    return bytes(output)


class HalfCloseOrigin(TCPOrigin):
    """Harness-only route with an explicit origin-initiated half-close mode."""
    def handle(self):
        self.request.settimeout(5)
        if self.request.recv(1, socket.MSG_PEEK) != ORIGIN_FIN_PROBE[:1]:
            return super().handle()
        if read_count(self.request, len(ORIGIN_FIN_PROBE)) != ORIGIN_FIN_PROBE:
            return
        self.request.sendall(ORIGIN_FIN_REPLY)
        self.request.shutdown(socket.SHUT_WR)
        result = read_count(self.request, len(AFTER_ORIGIN_FIN))
        clean_eof = self.request.recv(1) == b""
        self.server.receipts.put(clean_eof and result == AFTER_ORIGIN_FIN)


@contextlib.contextmanager
def half_close_origin():
    with FixtureTCPServer((LOOPBACK, 0), HalfCloseOrigin) as server:
        server.receipts = queue.Queue()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


def verify_origin_fin(port, owner):
    with socket.create_connection((LOOPBACK, port), timeout=5) as client:
        client.sendall(ORIGIN_FIN_PROBE)
        if (read_count(client, len(ORIGIN_FIN_REPLY)) != ORIGIN_FIN_REPLY
                or client.recv(1) != b""):
            raise ValueError("origin-initiated write EOF was not preserved")
        client.sendall(AFTER_ORIGIN_FIN)
        client.shutdown(socket.SHUT_WR)
        try:
            verified = owner.receipts.get(timeout=5)
        except queue.Empty:
            verified = False
        if not verified:
            raise ValueError("origin did not receive the 64 KiB uploaded after its write EOF")
    print("PASS TCP origin-first half-close, including 64 KiB sent after origin EOF", flush=True)


def udp_listener_gone(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind((LOOPBACK, port))
    return True


def health(port, host):
    conn = http.client.HTTPConnection(LOOPBACK, port, timeout=1)
    try:
        conn.request("GET", "/health", headers={"Host": host})
        response = conn.getresponse()
        return response.status, response.read(256)
    finally:
        conn.close()



def benchmark_http(port, hostname, expected_health, label):
    """Small side-by-side loopback measurement; certificates/Internet aren't in this path."""
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=5)
    blob = payload(BODY_LIMIT, 37)
    try:
        def fetch(path, expected):
            begin = time.perf_counter()
            connection.request("GET", path, headers={"Host": hostname})
            response = connection.getresponse()
            result = response.read()
            elapsed = time.perf_counter() - begin
            if (response.status, result) != (200, expected):
                raise ValueError(f"HTTP benchmark body/status mismatch ({label}, {path})")
            return elapsed

        for _ in range(4):
            fetch("/health", expected_health)
        small = sorted(fetch("/health", expected_health) for _ in range(30))
        bulk = [fetch("/blob", blob) for _ in range(12)]
    finally:
        connection.close()
    med = statistics.median(small) * 1000
    p95 = small[28] * 1000  # nearest-rank ceil(0.95 * 30), minus one
    mib_s = (BODY_LIMIT * len(bulk) / (1024 ** 2)) / sum(bulk)
    print(f"HTTP benchmark {label}: 30 marker samples median {med:.2f} ms p95 {p95:.2f} ms;"
          f" 3 MiB / 12 requests {mib_s:.2f} MiB/s; sequential warm HTTP/1.1 loopback",
          flush=True)


def run_cli(argv, timeout=30, expected=True):
    result = subprocess.run(argv, cwd=ROOT, timeout=timeout, capture_output=True)
    if expected and result.returncode:
        raise ValueError(f"{pathlib.Path(argv[0]).name} {argv[1]} exited {result.returncode}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=pathlib.Path, default=ROOT / "netunnel")
    parser.add_argument("--benchmark", action="store_true",
                        help="measure direct vs relay HTTP on the same loopback fixtures")
    parser.add_argument("--raw-adapter", action="store_true",
                        help="also exercise explicit loopback raw ingress on distinct ports")
    parser.add_argument("--require-half-close", action="store_true",
                        help="also require TCP origin proof emitted only after receiving EOF")
    args = parser.parse_args()
    binary = str(args.bin.resolve())
    python = [sys.executable, "-B"]
    marker = "netunnel-qa-" + secrets.token_hex(12)
    expected_health = (200, marker.encode() + b"\n")
    host = "sample.example.test"

    with tempfile.TemporaryDirectory(prefix="netunnel-local-qa-") as raw_state:
        state = pathlib.Path(raw_state)
        fixture_log = state / "fixture.log"
        with contextlib.ExitStack() as setup:
            fixture = setup.enter_context(process([*python, "tests/fixture.py", "--marker", marker],
                                                  fixture_log))
            tcp_origin = setup.enter_context(half_close_origin())
            raw_ports = poll(lambda: json.loads(fixture_log.read_text()), children=(fixture,))
            control, edge_http, edge_tcp, edge_udp, *adapter_ports = choose_ports(args.raw_adapter)
            raw_ports["tcp"] = tcp_origin.server_address[1]
            deploy = state / "deployment"
            run_cli([binary, "init", "--domain", "example.test", "--name", "sample",
                     "--gateway", LOOPBACK, "--output", str(deploy),
                     "--bind", LOOPBACK, "--port", str(control), "--http-port", str(edge_http),
                     "--http-target", str(raw_ports["http"]), "--tcp-port", str(edge_tcp),
                     "--tcp-target", str(raw_ports["tcp"]), "--udp-port", str(edge_udp),
                     "--udp-target", str(raw_ports["udp"])], timeout=45)

            server = [binary, "server", "--config", str(deploy / "edge/profile.json")]
            client = [binary, "client", "--config", str(deploy / "client/profile.json")]
            http = [*python, "tests/smoke.py", "http", f"http://{host}:{edge_http}",
                    "--protocol", "1.1", "--resolve", f"{host}:{edge_http}:{LOOPBACK}",
                    "--marker", marker]
            direct_urls = [*python, "tests/smoke.py", "urls",
                           f"http://{LOOPBACK}:{raw_ports['http']}", "--protocol", "1.1",
                           "--diagnose-invalid"]
            urls = [*python, "tests/smoke.py", "urls", f"http://{host}:{edge_http}",
                    "--protocol", "1.1", "--resolve", f"{host}:{edge_http}:{LOOPBACK}",
                    "--diagnose-invalid"]
            print("Checking exact URL baseline at the direct origin", flush=True)
            subprocess.run(direct_urls, cwd=ROOT, check=True, timeout=45)
            tcp = [*python, "tests/smoke.py", "tcp", LOOPBACK, str(edge_tcp)]
            udp = [*python, "tests/smoke.py", "udp", LOOPBACK, str(edge_udp)]
            with contextlib.ExitStack() as stack:
                relay = stack.enter_context(process(server, state / "server.log"))
                children = [fixture, relay]
                if adapter_ports:
                    raw_tcp, raw_udp = adapter_ports
                    raw = [binary, "raw", "--config", str(deploy / "edge/profile.json"),
                           "--listen", LOOPBACK, "--tcp-port", str(raw_tcp), "--udp-port",
                           str(raw_udp)]
                    children.append(stack.enter_context(process(raw, state / "raw.log")))

                wrong = run_cli([*client, "--name", "unassigned"], timeout=5, expected=False)
                if not wrong.returncode:
                    raise ValueError("an unassigned client name unexpectedly succeeded")
                print("PASS operator-assigned route constraint (unassigned name rejected)",
                      flush=True)
                for phase in ("initial connect", "reconnect"):
                    with process([*client, "--name", "sample"], state / "client.log") as tunnel:
                        poll(lambda: True if health(edge_http, host) == expected_health else None,
                             children=(*children, tunnel))
                        print(f"Testing {phase}", flush=True)
                        for test in (http, urls, tcp, udp):
                            subprocess.run(test, cwd=ROOT, check=True, timeout=45)
                        if args.require_half_close:
                            for flags in ([], ["--early-fin"]):
                                subprocess.run([*tcp, "--require-half-close", *flags],
                                               cwd=ROOT, check=True, timeout=30)
                            verify_origin_fin(edge_tcp, tcp_origin)
                        if adapter_ports:
                            adapter_tcp = [*python, "tests/smoke.py", "tcp", LOOPBACK, str(raw_tcp)]
                            adapter_udp = [*python, "tests/smoke.py", "udp", LOOPBACK, str(raw_udp)]
                            for test in (adapter_tcp, adapter_udp):
                                subprocess.run(test, cwd=ROOT, check=True, timeout=30)
                            if args.require_half_close:
                                subprocess.run([*adapter_tcp, "--require-half-close", "--early-fin"],
                                               cwd=ROOT, check=True, timeout=30)
                                verify_origin_fin(raw_tcp, tcp_origin)
                            print("PASS separate explicit TCP/UDP raw adapter ingress", flush=True)
                        if args.benchmark and phase == "initial connect":
                            benchmark_http(raw_ports["http"], host, expected_health[1], "direct")
                            benchmark_http(edge_http, host, expected_health[1], "relay")
                        bad_status, bad_body = health(edge_http, "wrong.example.test")
                        if bad_status < 400 or marker.encode() in bad_body:
                            raise ValueError("unassigned HTTP hostname routed")
                        print("PASS unassigned HTTP hostname did not route", flush=True)
                    poll(lambda: True if health(edge_http, host)[0] >= 400 else None,
                         children=children)
                    poll(lambda: tcp_route_gone(edge_tcp), children=children)
                    poll(lambda: udp_listener_gone(edge_udp), children=children)
                    if adapter_ports:
                        poll(lambda: tcp_route_gone(raw_tcp), children=children)
                    print("PASS HTTP and raw TCP/UDP origins became unreachable after disconnect",
                          flush=True)
    print("PASS isolated Netunnel relay integration (loopback)")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"FAIL local relay smoke: {error}", file=sys.stderr)
        sys.exit(1)
