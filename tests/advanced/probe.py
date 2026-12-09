#!/usr/bin/env python3
"""Loopback protocol checks for Netunnel. No production services or credentials."""
import argparse
import asyncio
from contextlib import asynccontextmanager
import os
from pathlib import Path
import socket
import subprocess
import tempfile

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, WebTransportStreamDataReceived, DatagramReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, StreamDataReceived
from aioquic.quic.packet import QuicProtocolVersion
from aiortc import RTCPeerConnection, RTCConfiguration, RTCSessionDescription
import aioice.ice

LOOP = "127.0.0.1"
RAW = "netunnel-echo-v1"
ROOT = Path(__file__).resolve().parents[2]

def port(kind):
    with socket.socket(socket.AF_INET,kind) as sock:
        sock.bind((LOOP,0))
        return sock.getsockname()[1]

@asynccontextmanager
async def route(origin, direct, stage):
    if direct:
        yield origin
        return
    edge = port(socket.SOCK_DGRAM)
    ports = {edge,origin}
    if edge == origin:
        raise RuntimeError("port allocation collision; rerun")
    while len(ports) < 5:
        ports.add(port(socket.SOCK_STREAM))
    control, upstream, http_target = sorted(ports - {edge,origin})
    with tempfile.TemporaryDirectory(prefix="netunnel-loop-") as tmp:
        out = Path(tmp)/"profile"
        cli = str(ROOT/"netunnel")
        subprocess.run([cli, "init", "--domain", "example.test", "--name", "sample",
            "--gateway", LOOP, "--output", str(out), "--bind", LOOP, "--port", str(control),
            "--http-port", str(upstream), "--http-target", str(http_target),
            "--udp-port", str(edge), "--udp-target", str(origin)], check=True,
            stdout=subprocess.DEVNULL)
        processes = []
        try:
            for cmd in ([cli,"server","--config",str(out/"edge/profile.json")],
                        [cli,"client","--config",str(out/"client/profile.json"),"--name","sample"]):
                processes.append(subprocess.Popen(cmd,cwd=ROOT,stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True))
                if cmd[1] == "server":
                    for _ in range(100):
                        if processes[-1].poll() is not None:
                            raise RuntimeError("Netunnel server exited before listening")
                        with socket.socket() as sock:
                            if sock.connect_ex((LOOP,control)) == 0:
                                break
                        await asyncio.sleep(0.1)
                    else:
                        raise RuntimeError("Netunnel control did not start")
            import errno
            for _ in range(140):
                if any(proc.poll() is not None for proc in processes):
                    raise RuntimeError("Netunnel server/client exited before UDP listener")
                try:
                    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                        s.bind((LOOP,edge))
                except OSError as e:
                    if e.errno != errno.EADDRINUSE:
                        raise
                    break
                await asyncio.sleep(0.1)
            else:
                raise RuntimeError("Netunnel did not register UDP listener")
            print(f"{stage} route: client -> UDP {LOOP}:{edge} -> Netunnel -> origin {LOOP}:{origin}",flush=True)
            yield edge
        finally:
            import signal
            for p in reversed(processes):
                try:
                    os.killpg(p.pid,signal.SIGTERM)
                except ProcessLookupError:
                    pass
            for p in processes:
                try:
                    p.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid,signal.SIGKILL)
                    p.wait()

class Peer(QuicConnectionProtocol):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.is_client = self._quic.configuration.is_client
        self.h3 = None
        self.alpn = None
        self.opened = asyncio.Event()
        self.echoed = asyncio.Event()
        self.packets = asyncio.Queue()
        self.sid = None
        self.echo = bytearray()

    def quic_event_received(self,event):
        if isinstance(event,ProtocolNegotiated):
            self.alpn = event.alpn_protocol
            if self.alpn in H3_ALPN:
                self.h3 = H3Connection(self._quic,enable_webtransport=True)
        if isinstance(event,StreamDataReceived):
            if self.is_client and self.sid is not None and event.stream_id == self.sid:
                # For a locally-opened WT bidi stream the peer replies on the
                # same stream; no HTTP/3 stream preface in that direction.
                self.echo.extend(event.data)
                if event.end_stream:
                    self.echoed.set()
                return
            if self.alpn == RAW and not self.is_client:
                self._quic.send_stream_data(event.stream_id,event.data,end_stream=event.end_stream)
                return
        if self.h3 is None:
            return
        for h in self.h3.handle_event(event):
            if isinstance(h,HeadersReceived):
                headers = dict(h.headers)
                if self.is_client:
                    if headers.get(b":status") == b"200" and h.stream_id == self.session:
                        self.opened.set()
                elif headers.get(b":method") == b"CONNECT" and headers.get(b":protocol") == b"webtransport" and headers.get(b":path") == b"/echo":
                    self.session = h.stream_id
                    self.h3.send_headers(self.session,[(b":status",b"200"),(b"sec-webtransport-http3-draft",b"draft02")])
            elif isinstance(h,WebTransportStreamDataReceived) and not self.is_client and h.session_id == self.session:
                self._quic.send_stream_data(h.stream_id,h.data,end_stream=h.stream_ended)
            elif isinstance(h,DatagramReceived) and h.stream_id == self.session:
                if self.is_client:
                    self.packets.put_nowait(h.data)
                else:
                    self.h3.send_datagram(self.session,h.data)

async def quic(mode, edge, cert):
    alpns = [RAW] if mode == "quic" else H3_ALPN
    cfg = QuicConfiguration(is_client=True, alpn_protocols=alpns, server_name="localhost",
        supported_versions=[QuicProtocolVersion.VERSION_1],max_datagram_frame_size=65536)
    cfg.load_verify_locations(cafile=str(cert))
    async with connect(LOOP,edge,configuration=cfg,create_protocol=Peer) as client:
        if client.alpn != alpns[0]:
            raise RuntimeError(f"unexpected ALPN: {client.alpn}")
        if mode != "quic":
            client.session = client._quic.get_next_available_stream_id()
            client.h3.send_headers(client.session,[(b":method",b"CONNECT"),(b":scheme",b"https"),
                (b":authority",f"localhost:{edge}".encode()),(b":path",b"/echo"),(b":protocol",b"webtransport"),
                (b"sec-webtransport-http3-draft",b"draft02")])
            client.transmit()
            await asyncio.wait_for(client.opened.wait(),6)
            client.sid = client.h3.create_webtransport_stream(client.session)
        else:
            client.sid = client._quic.get_next_available_stream_id()
        payload = os.urandom(32768)
        client._quic.send_stream_data(client.sid,payload,end_stream=True)
        client.transmit()
        await asyncio.wait_for(client.echoed.wait(),8)
        if bytes(client.echo) != payload:
            raise RuntimeError("stream echo mismatch")
        if mode != "quic":
            d = os.urandom(257)
            client.h3.send_datagram(client.session,d)
            client.transmit()
            if await asyncio.wait_for(client.packets.get(),6) != d:
                raise RuntimeError("WT datagram mismatch")
            print("PASS WebTransport HTTP/3 Extended CONNECT 200; 32768-byte bidi stream + 257-byte datagram",flush=True)
        else:
            print("PASS QUIC v1 verified TLS, ALPN netunnel-echo-v1, 32768-byte bidi stream",flush=True)

def candidates(sdp):
    return [x.split() for x in sdp.splitlines() if x.startswith("a=candidate:")]

def sanitized(desc,edge=None):
    lines = []
    for line in desc.sdp.splitlines():
        if line.startswith("a=candidate:"):
            if edge is not None:
                fields = line.split()
                assert fields[2].lower() == "udp" and fields[4] == LOOP and fields[7] == "host"
                fields[5] = str(edge)
                lines.append(" ".join(fields))
        elif not (edge is None and line == "a=end-of-candidates"):
            lines.append(line)
    return RTCSessionDescription(sdp="\r\n".join(lines)+"\r\n",type=desc.type)

async def rtc(direct):
    # Use one loopback host candidate, no STUN/TURN or LAN interface gathering.
    previous = aioice.ice.get_host_addresses
    aioice.ice.get_host_addresses = lambda *args,**kwargs: [LOOP]
    left = RTCPeerConnection(RTCConfiguration(iceServers=[]))
    right = RTCPeerConnection(RTCConfiguration(iceServers=[]))
    channel = left.createDataChannel("netunnel-echo")
    opened = asyncio.Event()
    received = asyncio.Queue()
    channel.on("open",opened.set)
    channel.on("message",received.put_nowait)
    @right.on("datachannel")
    def echoed(incoming):
        incoming.on("message",incoming.send)
    try:
        await left.setLocalDescription(await left.createOffer())
        await right.setRemoteDescription(sanitized(left.localDescription))
        await right.setLocalDescription(await right.createAnswer())
        rc = candidates(right.localDescription.sdp)
        lc = candidates(left.localDescription.sdp)
        if len(rc) != 1 or len(lc) != 1:
            raise RuntimeError("unexpected ICE candidates")
        origin = int(rc[0][5])
        async with route(origin,direct,"webrtc") as edge:
            await left.setRemoteDescription(sanitized(right.localDescription,edge))
            await asyncio.wait_for(opened.wait(),15)
            msg=os.urandom(4096)
            channel.send(msg)
            if msg != await asyncio.wait_for(received.get(),10):
                raise RuntimeError("DataChannel echo mismatch")
            lp = left.sctp.transport.transport._connection._nominated[1]
            rp = right.sctp.transport.transport._connection._nominated[1]
            if lp.remote_addr != (LOOP,edge) or rp.local_addr != (LOOP,origin):
                raise RuntimeError(f"unexpected ICE nomination: {lp}; {rp}")
            if not direct and (rp.remote_addr == lp.local_addr or rp.remote_candidate.type != "prflx"):
                raise RuntimeError("missing independent origin-side peer-reflexive relay evidence")
            print(f"PASS WebRTC datachannel 4096-byte binary echo; ICE nominated left {lp.local_addr}->{lp.remote_addr}; origin {rp.local_addr}<-{rp.remote_addr} ({rp.remote_candidate.type})",flush=True)
    finally:
        await asyncio.gather(left.close(),right.close())
        aioice.ice.get_host_addresses = previous

async def main(args):
    print("DIRECT BASELINE (no relay)" if args.direct else "NETUNNEL WRAPPER LOOPBACK TEST",flush=True)
    with tempfile.TemporaryDirectory(prefix="netunnel-test-cert-") as tmp:
        cert, key = Path(tmp)/"cert.pem", Path(tmp)/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-sha256",
            "-keyout",str(key),"-out",str(cert),"-subj","/CN=localhost","-addext",
            "subjectAltName=DNS:localhost"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        cfg=QuicConfiguration(is_client=False,alpn_protocols=[RAW]+H3_ALPN,
            supported_versions=[QuicProtocolVersion.VERSION_1],max_datagram_frame_size=65536)
        cfg.load_cert_chain(str(cert),str(key))
        if args.mode in ("all","quic","webtransport"):
            origin = port(socket.SOCK_DGRAM)
            server=await serve(LOOP,origin,configuration=cfg,create_protocol=Peer)
            try:
                async with route(origin,args.direct,"quic/h3") as edge:
                    for mode in ("quic","webtransport"):
                        if args.mode in (mode,"all"):
                            await asyncio.wait_for(quic(mode,edge,cert),18)
            finally:
                server.close()
        if args.mode in ("all","webrtc"):
            await rtc(args.direct)

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--mode",choices=("all","quic","webtransport","webrtc"),default="all")
    p.add_argument("--direct",action="store_true",help="fixture sanity only; does not exercise Netunnel")
    asyncio.run(main(p.parse_args()))
