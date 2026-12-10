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
