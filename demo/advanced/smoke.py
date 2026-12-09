#!/usr/bin/env python3
"""Browser smoke across the real edge application, isolated loopback only."""
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile

from advanced import RtcService, start_wt
from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3Connection,H3_ALPN
from aioquic.h3.events import HeadersReceived,DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

class H3Client(QuicConnectionProtocol):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.got=asyncio.get_running_loop().create_future()
    def quic_event_received(self,event):
        if isinstance(event,ProtocolNegotiated): self.h3=H3Connection(self._quic)
        for item in self.h3.handle_event(event):
            if isinstance(item,HeadersReceived):
                self.headers=dict(item.headers)
                if item.stream_ended: self.got.set_result((self.headers,b""))
            if isinstance(item,DataReceived) and item.stream_ended: self.got.set_result((self.headers,item.data))


BROWSER=r"""
(async()=>{const report={};
 const bytes=new Uint8Array(PIN);
 try {
   const wt=new WebTransport(WT_URL,{serverCertificateHashes:[{algorithm:"sha-256",value:bytes}]});
   await wt.ready;
   const read=wt.datagrams.readable.getReader(), write=wt.datagrams.writable.getWriter();
   const token=new TextEncoder().encode(crypto.randomUUID());
   await write.write(token);
   const {value}=await read.read();
   if (!value || !token.every((x,i)=>value[i]===x) || token.length!==value.length) throw Error("WT mismatch");
   wt.close(); report.wt=true;
 } catch(e) {report.wt=String(e)}
 try {
   const pc=new RTCPeerConnection({iceServers:[]});
   const dc=pc.createDataChannel("netunnel-latency");
   await pc.setLocalDescription(await pc.createOffer());
   if(pc.iceGatheringState!=="complete") await new Promise(r=>pc.onicegatheringstatechange=()=>{if(pc.iceGatheringState==="complete")r()});
   const res=await fetch("/rtc/offer",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(pc.localDescription)});
   if (!res.ok) throw Error(await res.text());
   await pc.setRemoteDescription(await res.json());
   if(dc.readyState!=="open") await new Promise(r=>dc.onopen=r);
   const token=crypto.randomUUID(), answer=new Promise(r=>dc.onmessage=e=>r(e.data));dc.send(token);
   if(token!==await answer)throw Error("RTC mismatch");
   const stats=await pc.getStats();
   const mid=[...stats.values()].find(x=>x.type==="transport"&&x.selectedCandidatePairId);
   const pair=stats.get(mid.selectedCandidatePairId), remote=stats.get(pair.remoteCandidateId);
   if(remote.port!==RTC_PORT)throw Error("RTC selected different UDP port");
   report.rtc=true; report.rtcPort=remote.port;
 } catch(e) {report.rtc=String(e)}
 await fetch("/report",{method:"POST",body:JSON.stringify(report)});
})()
"""

def available(socktype):
    with socket.socket(socket.AF_INET,socktype) as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

async def smoke(params):
    chrome=os.environ.get("NETUNNEL_TEST_CHROMIUM") or shutil.which("chromium")
    if not chrome: raise SystemExit("Chromium is required")
    with tempfile.TemporaryDirectory(prefix="netunnel-advanced-smoke-",ignore_cleanup_errors=True) as tmp:
        d=Path(tmp)
        cert,key=d/"cert.pem",d/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes",
            "-days","2","-keyout",str(key),"-out",str(cert),"-subj","/CN=localhost","-addext",
            "subjectAltName=IP:127.0.0.1"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        pin=list(hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).digest())
        wtport=available(socket.SOCK_DGRAM)
        rtcport=available(socket.SOCK_DGRAM)
        if rtcport==wtport: raise SystemExit("port conflict, retry")
        report=asyncio.get_running_loop().create_future()
        page=("<!doctype html><meta charset=utf-8><script>"+BROWSER
            .replace("PIN",json.dumps(pin))
            .replace("WT_URL",json.dumps(f"https://127.0.0.1:{wtport}/wt"))
            .replace("RTC_PORT",str(rtcport))+"</script>").encode()
        rtc=None
        async def http(reader,writer):
            try:
                hdr=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),4)
                if hdr.startswith(b"POST /rtc/offer "):
                    # Replay the bounded prefix to the actual production parser.
                    class Prefixed:
                        async def readuntil(self,sep): return hdr
                        async def readexactly(self,n): return await reader.readexactly(n)
                    await rtc.handle(Prefixed(),writer)
                    return
                if hdr.startswith(b"POST /report "):
                    n=int(next(line.split(b":",1)[1] for line in hdr.lower().split(b"\r\n") if line.startswith(b"content-length:")))
                    msg=json.loads(await reader.readexactly(min(n,1024)))
                    if not report.done():report.set_result(msg)
                    body=b"ok"
                else:body=page
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: "+str(len(body)).encode()+b"\r\n\r\n"+body)
                await writer.drain()
            except (asyncio.IncompleteReadError,asyncio.TimeoutError):pass
            finally:writer.close()
        front=await asyncio.start_server(http,"127.0.0.1",0)
        origin=f"http://127.0.0.1:{front.sockets[0].getsockname()[1]}"
        args=argparse.Namespace(allowed_origin=origin,hostname="127.0.0.1",wt_host="127.0.0.1",wt_port=wtport,
            wt_max_connections=8,h3_authority_port=[19443],certificate=str(cert),private_key=str(key),
            rtc_bind="127.0.0.1",rtc_public_ip="127.0.0.1",rtc_ports=[rtcport],
            ruby_http_port=params.ruby_http_port,ruby_http_host=params.ruby_http_host)
        rtc=RtcService(args)
        h3=await start_wt(args)
        config=QuicConfiguration(is_client=True,alpn_protocols=H3_ALPN,server_name="127.0.0.1")
        config.load_verify_locations(cafile=str(cert))
        async with asyncio.timeout(6):
            async with connect("127.0.0.1",wtport,configuration=config,create_protocol=H3Client) as client:
                sid=client._quic.get_next_available_stream_id()
                client.h3.send_headers(sid,[(b":method",b"GET"),(b":scheme",b"https"),
                    (b":authority",b"127.0.0.1:19443"),(b":path",b"/api/ping")],end_stream=True)
                client.transmit()
                head,body=await client.got
                assert head[b":status"]==b"200" and head[b"x-netunnel-protocol"]==b"h3" and json.loads(body)["ok"] is True,(head,body)
                print("PASS trusted H3 alternate-authority ping",head[b"x-netunnel-path"].decode(),flush=True)
                bad=client._quic.get_next_available_stream_id()
                client.got=asyncio.get_running_loop().create_future()
                client.h3.send_headers(bad,[(b":method",b"GET"),(b":scheme",b"https"),
                    (b":authority",b"127.0.0.1:19443"),(b":path",b"/wt")],end_stream=True)
                client.transmit()
                assert (await client.got)[0][b":status"]==b"421"
        with (d/"chrome.log").open("wb") as log:
            p=await asyncio.create_subprocess_exec(chrome,"--headless","--disable-background-networking",
                "--disable-extensions","--no-first-run","--disable-sync","--disable-gpu",
                "--user-data-dir="+str(d/"chrome"),origin,stdout=subprocess.DEVNULL,stderr=log,start_new_session=True)
            try:
                done,_=await asyncio.wait({report,asyncio.create_task(p.wait())},timeout=30,return_when=asyncio.FIRST_COMPLETED)
                if report not in done: raise RuntimeError("Chromium did not complete browser smoke")
                data=report.result()
                print(json.dumps(data),flush=True)
                if data.get("wt") is not True or data.get("rtc") is not True: raise RuntimeError("browser failure")
                pc=rtc.slots[rtcport]
                pair=pc.sctp.transport.transport._connection._nominated[1]
                assert pair.local_addr==("127.0.0.1",rtcport) and pair.remote_candidate.type=="prflx",pair
                print("PASS independent RTC origin ICE nomination",pair,flush=True)
            finally:
                try: os.killpg(p.pid,signal.SIGTERM)
                except ProcessLookupError: pass
                await p.wait()
                front.close(); await front.wait_closed()
                h3.close()
                for port,pc in list(rtc.slots.items()): await rtc.close(pc,port)

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--ruby-http-port",type=int)
    cli.add_argument("--ruby-http-host")
    asyncio.run(smoke(cli.parse_args()))

