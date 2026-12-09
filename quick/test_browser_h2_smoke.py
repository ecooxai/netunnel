#!/usr/bin/env python3
"""Exact synthetic guest CSP/CORS through real Caddy Chromium H2, offline only."""
import argparse
import base64
import concurrent.futures
import contextlib
import hashlib
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading

from caddy_ask import Ask,Ledger
from client import Control,forward
from fixture_policy import PAGE,PROFILE,page_is_current
from https_staging_smoke import https,run_caddy
from relay import Relay
from smoke import serving
from staging import STAGE_PORT,STAGE_ZONE
from test_origin import Handler,make_server

NAME="h2-fixture"
HOST="qt-"+NAME+"."+STAGE_ZONE

def free():
    with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
def pin(ca,host):
    ctx=ssl.create_default_context(cafile=ca)
    with socket.create_connection(("127.0.0.1",STAGE_PORT),3) as r:
        with ctx.wrap_socket(r,server_hostname=host) as q:
            chain=q.getpeercert()
            assert chain["subjectAltName"]==(("DNS",host),),chain
            cert=q.getpeercert(binary_form=True)
    pub=subprocess.check_output(["openssl","x509","-inform","DER","-noout","-pubkey"],input=cert)
    der=subprocess.check_output(["openssl","pkey","-pubin","-outform","DER"],input=pub)
    return base64.b64encode(hashlib.sha256(der).digest()).decode()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--caddy",required=True)
    p.add_argument("--chromium",required=True)
    p.add_argument("--broker-profile",action="store_true",help="exercise the typed synthetic lease without Caddy overrides")
    a=p.parse_args()
    assert page_is_current(),"fixture hash drift"
    with tempfile.TemporaryDirectory(prefix="quick-safe-h2-demo-") as td:
        d=Path(td);secret=secrets.token_urlsafe(32)
        folder=d/"candidate";folder.mkdir();(folder/PAGE.name).write_bytes(PAGE.read_bytes())
        ledger=Ledger(d/"ledger.sqlite3")
        with contextlib.ExitStack() as stack:
            relay=stack.enter_context(serving(Relay(0,ttl=50,ledger=ledger,stage_secret=secret)))
            gate=stack.enter_context(serving(Ask(0,relay,STAGE_ZONE)))
            local=make_server(free())
            if a.broker_profile:
                class Tampered(Handler):
                    def do_GET(self):
                        if self.path=="/query?forge=1":
                            self.reply(200,b'{"arbitrary":"do not share this via CORS"}',"application/json")
                        else:super().do_GET()
                local.RequestHandlerClass=Tampered
            origin=stack.enter_context(serving(local))
            overlay=None if a.broker_profile else (f"{HOST}:{STAGE_PORT}",folder)
            ca=stack.enter_context(run_caddy(a.caddy,d,gate.server_port,relay.server_port,secret,fixture=overlay))
            bridge=stack.enter_context(contextlib.closing(Control(stage=True,lab_port=STAGE_PORT,lab_ca=ca)))
            if a.broker_profile:bridge.fixture=PROFILE
            target=bridge.enrollment(local_port=origin.server_port,nickname=NAME)
            stop=threading.Event()
            worker=threading.Thread(target=forward,args=(bridge,origin.server_port,*target[:3]),
                                    kwargs={"stop_event":stop},daemon=True)
            worker.start()
            try:
                spki=pin(ca,HOST)
                if a.broker_profile:
                    _,_,before=https(ca,HOST,"/echo","OPTIONS",headers={"Origin":"null",
                           "Access-Control-Request-Method":"POST","Access-Control-Request-Headers":"content-type"})
                    assert "Access-Control-Allow-Origin" not in before,"unverified fixture exposed CORS"
                url=f"https://{HOST}:{STAGE_PORT}/"
                subprocess.run(["node",str(Path(__file__).with_name("test_browser.cjs")),a.chromium,url,spki],
                               check=True,timeout=40)
                print("PASS Chromium actual opaque origin + HTTP/2 on navigation and four physical button paths")
                def cors(path,method="GET",origin="null",body=None,extra=None):
                    h={"Origin":origin}
                    if extra:h.update(extra)
                    return https(ca,HOST,path,method,body,h)
                st,_,hs=cors("/echo","OPTIONS",extra={"Access-Control-Request-Method":"POST",
                                                     "Access-Control-Request-Headers":"content-type"})
                assert st==204 and hs["Access-Control-Allow-Origin"]=="null"
                assert "Access-Control-Allow-Credentials" not in hs
                assert "Access-Control-Allow-Origin" not in cors("/echo","OPTIONS",extra={
                    "Access-Control-Request-Method":"DELETE","Access-Control-Request-Headers":"content-type"})[2]
                assert "Access-Control-Allow-Origin" not in cors("/ping",origin="https://neighbor.example")[2]
                assert "Access-Control-Allow-Origin" not in cors("/v1/enroll")[2]
                if a.broker_profile:
                    bad,raw,headers=cors("/query?forge=1")
                    assert bad==502 and b"arbitrary" not in raw and "Access-Control-Allow-Origin" not in headers
                    assert cors("/echo","POST",body=b"hello",extra={"Content-Type":"text/plain"})[0]==403
                    print("PASS falsely claimed fixture output does not grant CORS or expose bytes")
                other=stack.enter_context(contextlib.closing(Control(stage=True,lab_port=STAGE_PORT,lab_ca=ca)))
                alias=other.enrollment(local_port=origin.server_port,nickname="regular-guard")
                second=threading.Thread(target=forward,args=(other,origin.server_port,*alias[:3]),
                                        kwargs={"stop_event":stop},daemon=True);second.start()
                try:
                    st,_,hs=https(ca,alias[0]+"."+STAGE_ZONE,"/ping",headers={"Origin":"null"})
                    assert st==200 and "Access-Control-Allow-Origin" not in hs
                finally:stop.set();second.join(3)
                print("PASS exact host/method/origin restrictions, no credential permission, ordinary tenant unchanged")
            finally:stop.set();worker.join(3)

if __name__=="__main__":main()
