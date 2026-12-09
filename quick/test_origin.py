"""Loopback-only synthetic diagnostics for the compact HTTP Quick relay."""
import hashlib
import http.server
import json
from pathlib import Path
import re
import threading

from relay import LOOP,MAX_REQ

PAGE=Path(__file__).with_name("test_page.html")
DOWNLOAD_SIZE=64*1024
DOWNLOAD=bytes((i*37+11)&255 for i in range(DOWNLOAD_SIZE))
SAFE=re.compile(rb"/(?!/)[\x21-\x7e]{0,4095}")
MARKER="netunnel-http-fixture"

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    server_version="NetunnelTest"
    sys_version=""
    def setup(self):
        self.request.settimeout(3)
        super().setup()
    def log_message(self,*_):pass
    def reply(self,status,data,mime="text/plain; charset=utf-8",attachment=False):
        self.send_response(status)
        self.send_header("Content-Type",mime)
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        if attachment:self.send_header("Content-Disposition","attachment; filename=netunnel-test.bin")
        self.end_headers()
        if self.command!="HEAD":self.wfile.write(data)
    def invalid(self,status=400):
        self.reply(status,f"{status}\n".encode())
    def emit(self,payload):
        self.reply(200,json.dumps(payload,ensure_ascii=True,separators=(",",":")).encode(),"application/json")
    def path_parts(self):
        parts=self.raw_requestline.rstrip(b"\r\n").split(b" ")
        if (len(parts)!=3 or not SAFE.fullmatch(parts[1]) or b"#" in parts[1] or b"\\" in parts[1]
            or len(self.headers.get_all("Host",[]))!=1):
            self.invalid();return None
        target=parts[1].decode("ascii")
        return target.partition("?")[0],target
    def body(self):
        lengths=self.headers.get_all("Content-Length",[])
        if len(lengths)!=1 or not re.fullmatch("[0-9]{1,7}",lengths[0]) or self.headers.get("Transfer-Encoding") is not None:
            self.invalid();return None
        n=int(lengths[0])
        if n>MAX_REQ:
            self.invalid(413);return None
        b=self.rfile.read(n)
        if len(b)!=n:
            self.invalid();return None
        return b
    def do_GET(self):
        try:
            parts=self.path_parts()
            if parts is None:return
            path,target=parts
            if path=="/":self.reply(200,self.server.page,"text/html; charset=utf-8")
            elif path in ("/ping","/health"):
                self.emit({"ok":True,"marker":MARKER,"origin":"HTTP/1.0","visitor_protocol":"not measured here"})
            elif path=="/query":self.emit({"marker":MARKER,"method":self.command,"target":target})
            elif path=="/download":self.reply(200,DOWNLOAD,"application/octet-stream",attachment=True)
            else:self.invalid(404)
        except OSError:pass
    do_HEAD=do_GET
    def do_POST(self):
        try:
            parts=self.path_parts()
            if parts is None:return
            path,target=parts
            if path!="/echo":self.invalid(404);return
            data=self.body()
            if data is not None:
                self.emit({"marker":MARKER,"method":"POST","target":target,"bytes":len(data),
                           "sha256":hashlib.sha256(data).hexdigest()})
        except OSError:pass

class Isolated(http.server.ThreadingHTTPServer):
    daemon_threads=True
    request_queue_size=12
    def __init__(self,port):
        if not 1<=port<=65535 or port==10000:raise ValueError("invalid or reserved diagnostic port")
        self.page=PAGE.read_bytes()
        self.slots=threading.BoundedSemaphore(12)
        super().__init__((LOOP,port),Handler)
    def process_request(self,sock,peer):
        if not self.slots.acquire(blocking=False):
            sock.close();return
        try:super().process_request(sock,peer)
        except BaseException:
            self.slots.release();raise
    def process_request_thread(self,sock,peer):
        try:super().process_request_thread(sock,peer)
        finally:self.slots.release()

def make_server(port=3300):
    return Isolated(port)
