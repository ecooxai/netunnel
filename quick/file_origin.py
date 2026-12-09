"""Read-only loopback origin for netunnel file. No listings, symlinks or CGI."""
from __future__ import annotations

import mimetypes
import os
import re
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote_to_bytes

MAX_FILE = 64 * 1024 * 1024
CHUNK = 64 * 1024
NO_INDEX_MESSAGE = b"No index.html in this directory. Open a known file URL or add index.html.\n"
MAX_CLIENTS = 16
DENY = {"authorized_keys", "known_hosts", "id_rsa", "id_ed25519", "id_dsa",
        "id_ecdsa", "netrc", "kubeconfig", "terraform.tfstate", "wallet.dat"}
DENY_SUFFIX = (".key", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".kdbx",
               ".gpg", ".ovpn", ".tfstate", ".tfvars", ".keychain-db", ".bak", "~")
CRED = re.compile(r"(?:^|[._-])(?:credentials?|secrets?|passwords?|tokens?)(?:[._-]|$)", re.I)
FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
DIR_FLAGS = FLAGS | os.O_DIRECTORY


def allowed(name):
    low = name.casefold()
    return (bool(name) and not name.startswith(".") and len(os.fsencode(name)) <= 255
            and not any(ord(c) < 32 or ord(c) == 127 for c in name)
            and low not in DENY and not low.endswith(DENY_SUFFIX) and not CRED.search(low)
            and not low.startswith(("id_rsa.", "id_ed25519.", "id_ecdsa.", "id_dsa.")))


def request_parts(target):
    # Parse origin-form only and decode UTF-8 exactly once, component by component.
    if not target.isascii() or len(target) > 8192 or not target.startswith("/"):
        raise ValueError()
    path = target.partition("?")[0]
    if ("#" in path or "\\" in path or "//" in path or
        re.search(r"%(?![\da-fA-F]{2})|%(?:2f|5c)", path, re.I)):
        raise ValueError()
    parts = []
    for raw in path.split("/")[1:]:
        if not raw:
            continue
        s = unquote_to_bytes(raw).decode("utf-8", "strict")
        if not allowed(s) or re.search(r"%[\da-fA-F]{2}", s) or len(parts) >= 64:
            raise ValueError()
        parts.append(s)
    return parts, path.endswith("/")


class FileServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = MAX_CLIENTS
    def __init__(self, directory, port):
        if type(port) is not int or port not in range(65536) or port == 10000:
            raise ValueError("invalid loopback file server port")
        # Resolve the directory deliberately selected by the operator, once. All
        # request-derived opens below it are FD-relative and refuse symlinks.
        path = (Path.cwd() if directory is None else Path(directory).expanduser()).resolve(strict=True)
        if path == Path(path.anchor) or (len(path.parts) > 1 and path.parts[1] in {"dev","proc","sys","etc"}) or not all(allowed(part) for part in path.parts[1:]):
            raise ValueError("refusing a hidden, sensitive, system or filesystem-root directory")
        self.directory = str(path)
        self._root_lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_CLIENTS)
        self._root_fd = os.open(path, DIR_FLAGS)
        try:
            super().__init__(("127.0.0.1", port), FileHandler)
        except BaseException:
            self.close_root()
            raise

    def root_dup(self):
        with self._root_lock:
            if self._root_fd is None:
                raise OSError("server closed")
            return os.dup(self._root_fd)

    def close_root(self):
        with self._root_lock:
            if self._root_fd is not None:
                os.close(self._root_fd)
                self._root_fd = None

    def server_close(self):
        try:
            super().server_close()
        finally:
            self.close_root()

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(8)
        return conn, addr

    def process_request(self, req, addr):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(req)
            return
        try:
            super().process_request(req, addr)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, req, addr):
        try:
            super().process_request_thread(req, addr)
        finally:
            self._slots.release()


class FileHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "NetunnelFile"
    sys_version = ""

    def log_message(self, *args):
        pass

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "sandbox allow-scripts; base-uri 'none'; form-action 'none'")
        self.send_header("Connection", "close")
        super().end_headers()

    def empty(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        if code == 405:
            self.send_header("Allow", "GET, HEAD")
        self.end_headers()

    def no_index(self, head):
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(NO_INDEX_MESSAGE)))
        self.end_headers()
        if not head:
            self.wfile.write(NO_INDEX_MESSAGE)

    def denied_method(self):
        self.empty(405)
    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_CONNECT = do_TRACE = denied_method

    def do_HEAD(self):
        self.send_file(head=True)
    def do_GET(self):
        self.send_file(head=False)

    def send_file(self, head):
        hosts = self.headers.get_all("Host") or []
        port = self.server.server_address[1]
        if len(hosts) != 1 or hosts[0].lower() not in {
            "localhost", "127.0.0.1", f"localhost:{port}", f"127.0.0.1:{port}"}:
            return self.empty(421)
        if (self.headers.get("Transfer-Encoding") is not None or
                self.headers.get("Content-Length", "0") != "0"):
            return self.empty(400)
        fd = None
        try:
            try:
                parts, trailing = request_parts(self.path)
                fd = self.server.root_dup()
                for i, part in enumerate(parts):
                    old = fd
                    try:
                        fd = os.open(part, DIR_FLAGS if i < len(parts)-1 else FLAGS | os.O_NONBLOCK, dir_fd=old)
                    except BaseException:
                        fd = None
                        raise
                    finally:
                        os.close(old)
                meta = os.fstat(fd)
                if stat.S_ISDIR(meta.st_mode):
                    old = fd
                    try:
                        fd = os.open("index.html", FLAGS | os.O_NONBLOCK, dir_fd=old)
                    except FileNotFoundError:
                        fd = None
                        return self.no_index(head)
                    except BaseException:
                        fd = None
                        raise
                    finally:
                        os.close(old)
                    name = "index.html"
                    meta = os.fstat(fd)
                else:
                    if trailing:
                        raise ValueError()
                    name = parts[-1]
                if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
                    raise ValueError()
                if meta.st_size > MAX_FILE:
                    return self.empty(413)
            except (ValueError, OSError):
                return self.empty(404)
            self.send_response(200)
            self.send_header("Content-Type", mimetypes.guess_type(name)[0] or "application/octet-stream")
            self.send_header("Content-Length", str(meta.st_size))
            self.end_headers()
            remaining = 0 if head else meta.st_size
            while remaining:
                data = os.read(fd, min(CHUNK, remaining))
                if not data:
                    break
                self.wfile.write(data)
                remaining -= len(data)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        finally:
            if fd is not None:
                os.close(fd)


def make_server(directory=None, port=3300):
    """Return a bound IPv4-loopback server. Caller owns shutdown/server_close."""
    return FileServer(directory, port)
