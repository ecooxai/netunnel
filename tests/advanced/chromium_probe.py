"""Optional independent Chromium WebTransport smoke; same Netunnel UDP wrapper as probe.py."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
from probe import LOOP, Peer, QuicConfiguration, H3_ALPN, QuicProtocolVersion, port, route, serve
import socket

JS = """
(async()=>{let r;try{
  if (!isSecureContext || !self.WebTransport) throw Error("WebTransport unavailable on localhost");
  const w = new WebTransport(URL_HERE,{serverCertificateHashes:[{algorithm:"sha-256",value:new Uint8Array(PIN_HERE)}]});
  await w.ready;
  const data = crypto.getRandomValues(new Uint8Array(4096));
  const s = await w.createBidirectionalStream(), out = s.writable.getWriter(), input = s.readable.getReader();
  await out.write(data); await out.close();
  const got=[]; while(true){const a=await input.read(); if(a.done)break; got.push(...a.value)}
  if(got.length!==data.length||!data.every((n,i)=>n===got[i])) throw Error("stream mismatch");
  const dg=crypto.getRandomValues(new Uint8Array(64)), wr=w.datagrams.writable.getWriter(), rd=w.datagrams.readable.getReader();
  const reply=rd.read(); await wr.write(dg); const {value}=await reply;
  if(!value || value.length!==dg.length || !dg.every((n,i)=>n===value[i])) throw Error("datagram mismatch");
  w.close(); r="PASS Chromium native WebTransport 4096-byte bidi + 64-byte datagram";
} catch(e){r="FAIL Chromium: "+e.name+": "+e.message} await fetch("/report",{method:"POST",body:r})})()
"""

async def go():
    chrome = os.getenv("NETUNNEL_TEST_CHROMIUM") or shutil.which("chromium")
    if not chrome:
        raise RuntimeError("no chromium executable; set NETUNNEL_TEST_CHROMIUM")
    with tempfile.TemporaryDirectory(prefix="netunnel-browser-") as temp:
        d=Path(temp); cert=d/"cert.pem"; key=d/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes",
            "-days","2","-sha256","-keyout",str(key),"-out",str(cert),"-subj","/CN=localhost",
            "-addext","subjectAltName=DNS:localhost,IP:127.0.0.1"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        pin=list(hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).digest())
        q=QuicConfiguration(is_client=False,alpn_protocols=H3_ALPN,supported_versions=[QuicProtocolVersion.VERSION_1],max_datagram_frame_size=65536)
        q.load_cert_chain(str(cert),str(key))
        origin=port(socket.SOCK_DGRAM)
        server=await serve(LOOP,origin,configuration=q,create_protocol=Peer)
        try:
            async with route(origin,False,"Chromium WebTransport") as edge:
                result=asyncio.get_running_loop().create_future()
                js=JS.replace("URL_HERE",json.dumps(f"https://{LOOP}:{edge}/echo")).replace("PIN_HERE",json.dumps(pin))
                page=("<!doctype html><meta charset=utf-8><script>"+js+"</script>").encode()
                async def http(reader,writer):
                    try:
                        head=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),3)
                        if head.startswith(b"POST /report HTTP/1."):
                            length=int(next(h.split(b":",1)[1] for h in head.lower().split(b"\r\n") if h.startswith(b"content-length:")))
                            msg=(await reader.readexactly(min(length,1000))).decode()
                            if not result.done(): result.set_result(msg)
                            body=b"ok"
                        else: body=page
                        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: "+str(len(body)).encode()+b"\r\n\r\n"+body)
                        await writer.drain()
                    except (asyncio.IncompleteReadError,asyncio.TimeoutError): pass
                    finally: writer.close()
                site=await asyncio.start_server(http,LOOP,0)
                with (d/"stderr.log").open("wb") as log:
                    p=await asyncio.create_subprocess_exec(chrome,"--headless","--disable-background-networking",
                        "--disable-extensions","--no-first-run","--disable-sync","--disable-gpu","--user-data-dir="+str(d/"browser"),
                        f"http://{LOOP}:{site.sockets[0].getsockname()[1]}/",stdout=subprocess.DEVNULL,stderr=log)
                    try:
                        done,_=await asyncio.wait({result,asyncio.create_task(p.wait())},timeout=25,
                                                 return_when=asyncio.FIRST_COMPLETED)
                        if result not in done:
                            errmsg=(d/"stderr.log").read_text(errors="replace")
                            hint = "browser exited early" if p.returncode is not None else "no browser result in 25s"
                            if "sandbox" in errmsg.lower(): hint += " (see Chromium sandbox availability)"
                            raise RuntimeError(hint)
                        if not result.result().startswith("PASS"): raise RuntimeError(result.result())
                        print(result.result(),flush=True)
                    finally:
                        if p.returncode is None: p.terminate(); await p.wait()
                        site.close(); await site.wait_closed()
        finally: server.close()

if __name__ == "__main__":
    asyncio.run(go())

