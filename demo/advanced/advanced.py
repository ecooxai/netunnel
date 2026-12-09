#!/usr/bin/env python3
"""Dedicated H3/WebTransport and WebRTC latency fixtures, not a generic proxy."""
import argparse
import asyncio
import hashlib
import ipaddress
import json
import re
import time
from types import MethodType
from urllib.parse import urlsplit

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import DatagramReceived, DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated
from aioquic.quic.packet import QuicProtocolVersion
from aioice.ice import Candidate, StunProtocol, candidate_foundation, candidate_priority
from aiortc import RTCConfiguration, RTCPeerConnection, RTCSessionDescription

ECHO_LIMIT = 256
SESSION_SECS = 45
SDP_LIMIT = 12288
PONG = b'{"ok":true,"transport":"h3"}'

class Limit:
    def __init__(self, rate, burst):
        self.rate = rate
        self.burst = self.tokens = burst
        self.updated = time.monotonic()

    def take(self):
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.updated) * self.rate)
        self.updated = now
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True

class Ruby:
    """Bounded HTTP/1.1 to exactly one configured loopback Netunnel backend."""
    def __init__(self,args):
        self.port=getattr(args,"ruby_http_port",None)
        self.host=getattr(args,"ruby_http_host",None) or args.hostname
        self.active=0

    async def sample(self, marker=None):
        if not self.port:
            return True
        if self.active>=32:
            return False
        self.active+=1
        writer=None
        try:
            async with asyncio.timeout(2.5):
                reader,writer=await asyncio.open_connection("127.0.0.1",self.port,limit=4096)
                if marker is None:
                    head=f"GET /api/ping HTTP/1.1\r\nHost: {self.host}\r\nConnection: close\r\n\r\n"
                    writer.write(head.encode("ascii"))
                else:
                    head=f"POST /api/echo/edge-trip HTTP/1.1\r\nHost: {self.host}\r\nContent-Type: application/octet-stream\r\nContent-Length: {len(marker)}\r\nConnection: close\r\n\r\n"
                    writer.write(head.encode("ascii")+marker)
                await writer.drain()
                status,*headers=(await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")
                if not status.startswith((b"HTTP/1.1 200 ",b"HTTP/1.0 200 ")):
                    return False
                lens=[h.partition(b":")[2].strip() for h in headers if h.lower().startswith(b"content-length:")]
                if len(lens)!=1 or not lens[0].isdigit() or not 1<=int(lens[0])<=4096:
                    return False
                data=json.loads(await reader.readexactly(int(lens[0])))
                if not isinstance(data,dict):
                    return False
                if marker is None:
                    return data.get("ok") is True and data.get("target")=="/api/ping"
                return (data.get("target")=="/api/echo/edge-trip" and data.get("method")=="POST"
                    and data.get("type")=="application/octet-stream" and data.get("bytes")==len(marker)
                    and data.get("sha256")==hashlib.sha256(marker).hexdigest())
        except (OSError,TimeoutError,ValueError,asyncio.LimitOverrunError,asyncio.IncompleteReadError):
            return False
        finally:
            if writer is not None:
                writer.close()
            self.active-=1

class H3Service:
    def __init__(self, args):
        self.origin = args.allowed_origin.encode()
        self.authority = f"{args.hostname}:{args.wt_port}".encode()
        self.authorities = {self.authority, args.hostname.encode()} if args.wt_port == 443 else {self.authority}
        self.ping_authorities = self.authorities | {f"{args.hostname}:{p}".encode() for p in getattr(args,"h3_authority_port",[])}
        self.peers = set()
        self.max_peers = args.wt_max_connections
        self.rate = Limit(600, 1200)
        self.enters = Limit(30, 60)
        self.ruby = Ruby(args)

    def protocol(self, *args, **kwargs):
        return H3Peer(*args, service=self, **kwargs)

class H3Peer(QuicConnectionProtocol):
    def __init__(self, *args, service, **kwargs):
        super().__init__(*args, **kwargs)
        self.service = service
        self.h3 = None
        self.sid = None
        self.timer = None
        self.rate = Limit(24, 48)
        self.pending = None

    def release(self):
        self.service.peers.discard(self)
        if self.pending and not self.pending.done():
            self.pending.cancel()
        if self.timer:
            self.timer.cancel()
            self.timer = None

    def expire(self):
        self.close()
        self.release()

    def reply(self, stream, code, body=b"", ping=False):
        headers = [(b":status",str(code).encode()),(b"cache-control",b"no-store")]
        if ping:
            headers += [(b"content-type",b"application/json"),(b"x-netunnel-protocol",b"h3"),
                (b"access-control-allow-origin",self.service.origin),
                (b"access-control-expose-headers",b"x-netunnel-protocol,x-netunnel-path"),
                (b"x-netunnel-path",b"ruby-roundtrip" if self.service.ruby.port else b"edge-only"),
                (b"timing-allow-origin",self.service.origin), (b"vary",b"Origin")]
        self.h3.send_headers(stream,headers,end_stream=not body)
        if body:
            self.h3.send_data(stream,body,end_stream=True)

    async def ping(self,stream,head):
        passed=await self.service.ruby.sample()
        self.reply(stream,200 if passed else 503,PONG if passed and not head else b"",ping=True)
        self.transmit()

    async def echo(self,sid,data):
        if await self.service.ruby.sample(data) and self.sid==sid:
            self.h3.send_datagram(sid,data)
            self.transmit()

    def quic_event_received(self,event):
        if isinstance(event,ConnectionTerminated):
            self.release()
            return
        if isinstance(event,ProtocolNegotiated):
            if event.alpn_protocol not in H3_ALPN or len(self.service.peers) >= self.service.max_peers or not self.service.enters.take():
                self.close()
                return
            self.service.peers.add(self)
            self.timer = asyncio.get_running_loop().call_later(SESSION_SECS,self.expire)
            self.h3 = H3Connection(self._quic,enable_webtransport=True)
        if self.h3 is None:
            return
        for h in self.h3.handle_event(event):
            if isinstance(h,HeadersReceived):
                v = dict(h.headers)
                path = v.get(b":path",b"").split(b"?",1)[0]
                meth = v.get(b":method")
                if meth is None:
                    continue  # request trailers are not new requests
                origin = v.get(b"origin")
                if not self.rate.take() or not self.service.rate.take():
                    self.reply(h.stream_id,429)
                elif v.get(b":authority") not in (
                    self.service.ping_authorities if meth in (b"GET",b"HEAD") and path==b"/api/ping" else self.service.authorities
                ):
                    self.reply(h.stream_id,421)
                elif meth in (b"GET",b"HEAD") and path == b"/api/ping":
                    if self.pending and not self.pending.done():
                        self.reply(h.stream_id,429,ping=True)
                    else:
                        self.pending=asyncio.create_task(self.ping(h.stream_id,meth==b"HEAD"))
                elif meth == b"CONNECT" and path == b"/wt" and v.get(b":protocol")==b"webtransport":
                    if origin != self.service.origin or sum(k==b"origin" for k,_ in h.headers)!=1:
                        self.reply(h.stream_id,403)
                    elif self.sid is not None:
                        self.reply(h.stream_id,429)
                    else:
                        self.sid=h.stream_id
                        self.h3.send_headers(self.sid,[(b":status",b"200"),(b"sec-webtransport-http3-draft",b"draft02")])
                else:
                    self.reply(h.stream_id,404)
            elif isinstance(h,DatagramReceived) and h.stream_id==self.sid:
                if 0<len(h.data)<=ECHO_LIMIT and self.rate.take() and self.service.rate.take():
                    if not self.pending or self.pending.done():
                        self.pending=asyncio.create_task(self.echo(self.sid,h.data))
            elif isinstance(h,DataReceived) and h.stream_id==self.sid and h.stream_ended:
                self.expire()

async def start_wt(args):
    cfg=QuicConfiguration(is_client=False,alpn_protocols=H3_ALPN,
        max_datagram_frame_size=1200,max_data=131072,max_stream_data=16384,idle_timeout=12,
        supported_versions=[QuicProtocolVersion.VERSION_1])
    cfg.load_cert_chain(args.certificate,args.private_key)
    h3=H3Service(args)
    return await serve(args.wt_host,args.wt_port,configuration=cfg,create_protocol=h3.protocol,retry=True)

def valid_offer(payload):
    if not isinstance(payload,dict) or set(payload)!={"type","sdp"} or payload["type"]!="offer":
        raise ValueError("expected an SDP offer")
    if not isinstance(payload["sdp"],str) or not payload["sdp"].isascii() or not (1<=len(payload["sdp"])<=SDP_LIMIT):
        raise ValueError("invalid SDP")
    raw = payload["sdp"].splitlines()
    media = [x for x in raw if x.startswith("m=")]
    if len(raw)>128 or len(media)!=1 or not re.fullmatch(r"m=application [0-9]{1,5} UDP/DTLS/SCTP webrtc-datachannel",media[0]):
        raise ValueError("expected a datachannel-only offer")
    # Never register offered candidates/remote-candidates or resolve any offered
    # hostnames. Accept authenticated inbound ICE and learn its source (prflx).
    clean=[x for x in raw if not x.startswith(("a=candidate:", "a=remote-candidates:", "a=ice-lite", "a=end-of-candidates"))]
    if not any(x.startswith("a=ice-ufrag:") for x in clean) or not any(x.startswith("a=ice-pwd:") for x in clean):
        raise ValueError("missing ICE credentials")
    return RTCSessionDescription(sdp="\r\n".join(clean)+"\r\n",type="offer")

class RtcService:
    def __init__(self,args):
        self.origin=args.allowed_origin
        self.bind=args.rtc_bind
        self.public_ip=args.rtc_public_ip
        self.ports=args.rtc_ports
        self.slots={}
        self.closing=set()
        self.inflight=0
        self.offers=Limit(1,2)
        self.rate=Limit(300,600)
        self.ruby=Ruby(args)

    async def close(self,pc,port):
        if pc in self.closing or self.slots.get(port) is not pc:
            return
        self.closing.add(pc)
        try:
            await pc.close()
        finally:
            self.closing.discard(pc)
            if self.slots.get(port) is pc:
                del self.slots[port]

    async def answer(self,body):
        offer=valid_offer(body)
        if not self.offers.take():
            return 429,{"error":"offer rate limit reached"}
        port=next((p for p in self.ports if p not in self.slots),None)
        if port is None:
            return 503,{"error":"all ICE slots occupied"}
        pc=RTCPeerConnection(RTCConfiguration(iceServers=[]))
        self.slots[port]=pc
        timer=asyncio.get_running_loop().call_later(SESSION_SECS,lambda: asyncio.create_task(self.close(pc,port)))
        rate=Limit(24,48)
        occupied=False
        pending=None

        @pc.on("datachannel")
        def channel(ch):
            nonlocal occupied
            if occupied or ch.label!="netunnel-latency":
                ch.close()
                return
            occupied=True
            async def echo(msg):
                if await self.ruby.sample(msg.encode("utf-8")) and ch.readyState=="open":
                    ch.send(msg)

            @ch.on("message")
            def message(msg):
                nonlocal pending
                if isinstance(msg,str) and 0<len(msg)<=ECHO_LIMIT and len(msg.encode("utf-8"))<=ECHO_LIMIT and ch.bufferedAmount<8192:
                    if rate.take() and self.rate.take():
                        if not pending or pending.done():
                            pending=asyncio.create_task(echo(msg))
            @ch.on("close")
            async def finish():
                if pending and not pending.done():
                    pending.cancel()
                timer.cancel()
                await self.close(pc,port)

        @pc.on("connectionstatechange")
        async def connection_changed():
            if pc.connectionState=="failed":
                timer.cancel()
                await self.close(pc,port)

        try:
            async with asyncio.timeout(5):
                await pc.setRemoteDescription(offer)
                conn=pc.sctp.transport.transport._connection
                async def gather(conn,component,addresses,timeout=5):
                    _, protocol=await asyncio.get_running_loop().create_datagram_endpoint(
                        lambda: StunProtocol(conn),local_addr=(self.bind,port))
                    protocol.local_candidate=Candidate(
                        foundation=candidate_foundation("host","udp",self.public_ip),component=component,
                        transport="udp",priority=candidate_priority(component,"host"),
                        host=self.public_ip,port=port,type="host")
                    conn._protocols.append(protocol)
                    return [protocol.local_candidate]
                conn.get_component_candidates=MethodType(gather,conn)
                await pc.setLocalDescription(await pc.createAnswer())
            return 200,{"type":"answer","sdp":pc.localDescription.sdp}
        except asyncio.CancelledError:
            timer.cancel()
            await self.close(pc,port)
            raise
        except (ValueError,AssertionError,OSError,TimeoutError):
            timer.cancel()
            await self.close(pc,port)
            return 400,{"error":"invalid or unavailable RTC offer"}
        except Exception:
            timer.cancel()
            await self.close(pc,port)
            return 400,{"error":"could not negotiate RTC offer"}

    async def handle(self,reader,writer):
        self.inflight+=1
        try:
            if self.inflight>24:
                return
            async with asyncio.timeout(4):
                status,body=await self.request(reader)
                payload=json.dumps(body,separators=(",",":")).encode()
                reason={200:"OK",400:"Bad Request",403:"Forbidden",404:"Not Found",429:"Too Many Requests",503:"Service Unavailable"}[status]
                writer.write(
                    f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
                    f"Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
                    f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()+payload)
                await writer.drain()
        except (ValueError,UnicodeError,asyncio.IncompleteReadError,asyncio.LimitOverrunError,TimeoutError,ConnectionError):
            pass
        finally:
            self.inflight-=1
            writer.close()

    async def request(self,reader):
        header=await reader.readuntil(b"\r\n\r\n")
        req,*fields=header.decode("ascii").strip().split("\r\n")
        if req not in ("POST /rtc/offer HTTP/1.1","POST /rtc/offer HTTP/1.0"):
            return 404,{"error":"not found"}
        headers={}
        for field in fields:
            key,_,value=field.partition(":")
            key=key.lower()
            if not key or key in headers:
                return 400,{"error":"invalid headers"}
            headers[key]=value.strip()
        if headers.get("origin")!=self.origin:
            return 403,{"error":"origin not allowed"}
        if "transfer-encoding" in headers or headers.get("content-type","").split(";",1)[0].lower()!="application/json":
            return 400,{"error":"expected JSON body"}
        try:
            size=int(headers.get("content-length",""))
            if not 1<=size<=SDP_LIMIT+1024:
                return 400,{"error":"invalid body size"}
            return await self.answer(json.loads(await reader.readexactly(size)))
        except (ValueError,TypeError):
            return 400,{"error":"invalid SDP offer"}

def parse_args():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--allowed-origin",required=True)
    p.add_argument("--hostname")
    p.add_argument("--wt-host",default="127.0.0.1")
    p.add_argument("--wt-port",type=int)
    p.add_argument("--wt-max-connections",type=int,default=64)
    p.add_argument("--h3-authority-port",type=int,action="append",default=[],
        help="also accept /api/ping for this same-host HTTPS origin, via Alt-Svc to the WT listener")
    p.add_argument("--certificate")
    p.add_argument("--private-key")
    p.add_argument("--rtc-signal-port",type=int)
    p.add_argument("--rtc-bind",default="127.0.0.1")
    p.add_argument("--rtc-public-ip",type=ipaddress.IPv4Address)
    p.add_argument("--ruby-http-port",type=int)
    p.add_argument("--ruby-http-host")
    p.add_argument("--rtc-ports",type=lambda v: [int(p) for p in v.split(",")],default=[])
    a=p.parse_args()
    parts=urlsplit(a.allowed_origin)
    localhost=parts.hostname in {"localhost","127.0.0.1"} and parts.scheme=="http"
    if (parts.scheme!="https" and not localhost) or not parts.hostname or parts.path or parts.query or parts.fragment or parts.username:
        p.error("allowed origin must be one exact HTTPS origin (loopback HTTP also allowed)")
    if not a.wt_port and not a.rtc_signal_port:
        p.error("enable at least one dedicated listener")
    if a.wt_port and (not a.hostname or not a.certificate or not a.private_key or not 1<=a.wt_max_connections<=256):
        p.error("WT requires hostname, certificate, private key and 1–256 max connections")
    if a.rtc_signal_port:
        if not a.rtc_public_ip or a.rtc_public_ip.is_unspecified or a.rtc_public_ip.is_multicast or not 1<=len(set(a.rtc_ports))==len(a.rtc_ports)<=8:
            p.error("RTC requires IPv4 advertisement and 1–8 unique fixed UDP ports")
        a.rtc_public_ip=str(a.rtc_public_ip)
    if any(not 1<=n<=65535 for n in (*a.rtc_ports, a.wt_port or 1, a.rtc_signal_port or 1)):
        p.error("port out of range")
    if a.ruby_http_port and (not 1<=a.ruby_http_port<=65535 or not re.fullmatch(r"[a-zA-Z0-9.-]+(?::[0-9]{1,5})?",a.ruby_http_host or a.hostname or "")):
        p.error("Ruby backend requires valid loopback port and a fixed HTTP Host")
    if len(set(a.h3_authority_port))!=len(a.h3_authority_port) or len(a.h3_authority_port)>4 or any(not 1<=port<=65535 for port in a.h3_authority_port):
        p.error("H3 authority ports must be unique and in range")
    if a.h3_authority_port and not a.wt_port:
        p.error("H3 authority ports require the H3/WebTransport UDP listener")
    if a.wt_port in a.rtc_ports:
        p.error("WT and ICE UDP ports must differ")
    return a

async def main(args):
    h3=rtc=None
    try:
        if args.wt_port:
            h3=await start_wt(args)
            print(f"H3/WebTransport UDP {args.wt_host}:{args.wt_port}",flush=True)
        if args.rtc_signal_port:
            service=RtcService(args)
            rtc=await asyncio.start_server(service.handle,"127.0.0.1",args.rtc_signal_port,limit=4096)
            print(f"RTC HTTP 127.0.0.1:{args.rtc_signal_port}; bounded ICE sockets {args.rtc_bind}:{args.rtc_ports}",flush=True)
        await asyncio.Future()
    finally:
        if rtc:
            rtc.close()
            await rtc.wait_closed()
        if h3:
            h3.close()

if __name__=="__main__":
    asyncio.run(main(parse_args()))

