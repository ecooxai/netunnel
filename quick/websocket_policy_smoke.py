#!/usr/bin/env python3
"""Small offline budget, framing envelope and exact-target regressions."""
import base64
from email.message import Message
from unittest.mock import patch
import websocket_mode as ws

def rejected(fn):
    try:fn()
    except ValueError:return
    raise AssertionError("expected rejection")

def header():
    h=Message()
    for k,v in {"Connection":"keep-alive, Upgrade","Upgrade":"websocket","Sec-WebSocket-Version":"13",
                "Sec-WebSocket-Key":"dGhlIHNhbXBsZSBub25jZQ=="}.items():h[k]=v
    return h

assert ws.handshake(header())==("dGhlIHNhbXBsZSBub25jZQ==",None,[])
assert ws.accept("dGhlIHNhbXBsZSBub25jZQ==")=="s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
h=header();h["Origin"]="https://a.example";h["Origin"]="https://b.example";rejected(lambda:ws.handshake(h))
assert ws.path_ok("/") and ws.path_ok("/api/realtime.ws")
assert all(not ws.path_ok(x) for x in ("//elsewhere","/ws?x","/v1/poll","/.well-known/a","/ws/../x","/ws%2fadmin"))
assert ws.origin_ok("https://chat.example:444")
assert all(not ws.origin_ok(x) for x in ("null","*","https://*.example","https://user@chat.example","https://chat.example/path","http://chat.example"))
assert ws.protocols_valid(["chat.v2"]) and not ws.protocols_valid(["chat","chat"])
assert ws.unpack(ws.packet("t","🎾".encode()))=="🎾"
assert ws.unpack(ws.packet("b",b"\x00\xff"))==b"\x00\xff"
rejected(lambda:ws.unpack(["b",base64.b64encode(bytes(ws.MAX_MESSAGE+1)).decode()]))
b=ws.Budget();large=ws.packet("b",bytes(ws.MAX_MESSAGE))
for _ in range(ws.MAX_BYTES//ws.MAX_MESSAGE):b.add(large)
rejected(lambda:b.add(large))
b=ws.Budget()
for _ in range(ws.MAX_MESSAGES):b.add(["b",""])
rejected(lambda:b.add(["b",""]))
b=ws.Budget()
with patch.object(ws.time,"monotonic",return_value=b.last+ws.IDLE+1):
    assert not b.alive()
    rejected(lambda:b.add(["b",""]))
    assert b.count==0
b.last=b.start+ws.LIFETIME
with patch.object(ws.time,"monotonic",return_value=b.start+ws.LIFETIME+1): assert not b.alive()
print("PASS exact path, origin and subprotocol, RFC6455 accept, text/binary envelopes, byte/message/idle/lifetime caps")

# A normal application redirect is not another locally authorized endpoint.
# Verify the actual origin session sends no request to the redirect destination.
try:ws.dependency()
except ValueError:print("SKIP origin redirect check (install optional pinned WebSocket dependency)")
else:
    import http.server
    import threading
    from websockets.exceptions import InvalidStatus

    reached=threading.Event()
    class Destination(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            reached.set()
            self.send_error(404)
        def log_message(self,*args):pass
    class Origin(http.server.BaseHTTPRequestHandler):
        protocol_version="HTTP/1.1"
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location",f"ws://127.0.0.1:{destination.server_port}/other")
            self.send_header("Content-Length","0")
            self.end_headers()
        def log_message(self,*args):pass
    with http.server.HTTPServer(("127.0.0.1",0),Destination) as destination, \
         http.server.HTTPServer(("127.0.0.1",0),Origin) as origin:
        for server in (destination,origin):
            threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            session=ws.OriginSession(origin.server_port,"/ws",None,"https://example.test")
            try:
                session.request(dict(id="a"*32,sid="b"*32,ws="open",path="/ws",origin=None,protocols=[]))
                raise AssertionError("unintended upgrade success")
            except InvalidStatus as exc:
                assert exc.response.status_code==302, exc
            finally:session.finish()
            assert not reached.wait(.1)
        finally:
            destination.shutdown()
            origin.shutdown()
    print("PASS opening handshake rejects application redirects without contacting another port")
