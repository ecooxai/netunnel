#!/usr/bin/env python3
"""Black-box loopback-only verification of the default Netunnel test dashboard."""
import argparse
import hashlib
import http.client
import json
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess

ROOT=Path(__file__).resolve().parent.parent
CLI=ROOT/"netunnel"
LOOP="127.0.0.1"

def free():
    with socket.socket() as s:s.bind((LOOP,0));return s.getsockname()[1]

def reachable(port):
    try:
        with socket.create_connection((LOOP,port),.2):return True
    except OSError:return False

def call(port,method,path,body=None,headers=None):
    c=http.client.HTTPConnection(LOOP,port,timeout=4)
    try:
        c.request(method,path,body,headers or {})
        r=c.getresponse()
        return r.status,r.read(),dict(r.getheaders())
    finally:c.close()

def launch(port,*aliases):
    return subprocess.Popen([CLI,"test",*aliases,"-p",str(port)],stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,text=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--chromium",help="verify real Chromium auto-checks, local WS, click transfers")
    a=p.parse_args()
    if not shutil.which("deno"):p.error("Deno 2 required")
    assert subprocess.run([CLI,"test","--full","-p","10000"],capture_output=True).returncode!=0
    assert subprocess.run([CLI,"test","--full","-s","relay.example.test"],capture_output=True).returncode!=0
    port=free()
    proc=launch(port)
    try:
        assert select.select([proc.stdout],[],[],12)[0],"launcher did not print local URL"
        url=proc.stdout.readline().strip()
        assert url==f"http://{LOOP}:{port}/",url
        status,raw,headers=call(port,"GET","/")
        assert status==200 and b"Local full-dashboard fixture" in raw and b"Pulse Arcade" in raw
        assert "ws://127.0.0.1:" in headers["Content-Security-Policy"]
        assert call(port,"GET","/health",headers={"Host":"untrusted.example"})[0]==421
        assert call(port,"POST","/api/echo",b"x",{"Origin":"https://untrusted.example"})[0]==403
        conf=json.loads(call(port,"GET","/api/advanced")[1])
        assert conf=={"webtransportUrl":None,"rtcAvailable":False,"rtcOfferUrl":None,"h2PingUrl":None,"h3PingUrl":None}
        target="/api/echo/a%2Fb?same=1&same=2&semi=x;y"
        payload=bytes((i*17)&255 for i in range(2056))
        got=json.loads(call(port,"POST",target,payload,{"Origin":url.rstrip("/"),"Content-Type":"application/octet-stream"})[1])
        assert got=={"target":target,"method":"POST","type":"application/octet-stream","bytes":len(payload),
                     "sha256":hashlib.sha256(payload).hexdigest()},got
        status,bulk,hdr=call(port,"GET","/api/download")
        assert status==200 and len(bulk)==1048576 and hdr["X-Content-SHA256"]==hashlib.sha256(bulk).hexdigest()
        status,digest,_=call(port,"POST","/api/upload",bulk,{"Origin":url.rstrip("/"),"Content-Type":"application/octet-stream"})
        metrics=json.loads(digest)
        assert status==200 and metrics["bytes"]==1048576 and metrics["sha256"]==hdr["X-Content-SHA256"]
        duplicate=subprocess.run([CLI,"test","--dashboard","-p",str(port),"-t","1s"],capture_output=True,timeout=8)
        assert duplicate.returncode!=0 and f"127.0.0.1:{port} is already in use".encode() in duplicate.stderr
        assert f"-p {3302 if port==3301 else 3301}".encode() in duplicate.stderr
        if a.chromium:
            subprocess.run(["node",str(Path(__file__).with_name("full_test_browser.cjs")),a.chromium,url],
                           check=True,timeout=60)
        print("PASS exact loopback dashboard and HTTP metadata, unconfigured protocols, wrong Host/Origin, occupied port")
    finally:
        if proc.poll() is None:proc.send_signal(signal.SIGINT)
        try:out,err=proc.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill();proc.communicate(timeout=4);raise
        if proc.returncode:print("Launcher:",out,err)
    assert proc.returncode==0 and not reachable(port),"Ctrl+C did not close the Deno listener"
    timed=subprocess.run([CLI,"test","--dashboard","-p",str(port),"-t","1s"],capture_output=True,timeout=14)
    assert timed.returncode==0 and not reachable(port),(timed.stderr,timed.stdout)
    for alias in ("--full","--dashboard"):
        proc=launch(port,alias)
        try:
            assert select.select([proc.stdout],[],[],12)[0],"full alias did not announce readiness"
            assert proc.stdout.readline().strip()==f"http://{LOOP}:{port}/"
            assert call(port,"GET","/health")[0]==200
        finally:
            if proc.poll() is None:proc.send_signal(signal.SIGTERM)
            try:out,err=proc.communicate(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill();proc.communicate(timeout=4);raise
        assert proc.returncode==0 and not reachable(port),(alias,out,err)
    print("PASS default dashboard, both legacy aliases, Ctrl+C, SIGTERM and timed shutdown; no public listeners or grants")

if __name__=="__main__":main()
