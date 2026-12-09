#!/usr/bin/env python3
"""Name reservation and compact CLI verification without any external services."""
import concurrent.futures
import json
from pathlib import Path
import subprocess
import tempfile
import time

from caddy_ask import Ledger,ALLOC_PER_HOUR,ALLOC_PER_DAY,HOUR,DAY
from publish import Public,address
from client import forward
from unittest.mock import patch
from staging import STAGE_CONTROL,STAGE_LEGACY_CONTROL,STAGE_PORT,STAGE_ZONE
CLI=Path(__file__).resolve().parents[1]/"netunnel"

class Redirect:
    status=302
    def read(self,*_):raise AssertionError("read untrusted redirect")
    def getheader(self,*_):raise AssertionError("followed redirect")

class RedirectConnection:
    def __init__(self):self.calls=0;self.closed=False
    def request(self,method,path,body,headers):
        self.calls+=1
        assert method=="POST" and path=="/v1/poll"
        assert headers["Host"]==f"{STAGE_CONTROL}:{STAGE_PORT}"
    def getresponse(self):return Redirect()
    def close(self):self.closed=True

def malformed(fn,label):
    try:fn()
    except ValueError: return
    raise AssertionError(label)

def main():
    now=int(time.time())
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"names.db"
        led=Ledger(path)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            reserved=list(pool.map(lambda _:Ledger(path).allocate(named="qt-demo",now=now),range(6)))
        assert set(reserved)=={"qt-demo",*(f"qt-demo-{n}" for n in range(2,7))}
        led=Ledger(path)
        assert led.allocate(named="qt-demo-7",now=now)=="qt-demo-7"
        assert led.allocate(named="qt-demo",now=now)=="qt-demo-8"
        assert led.allocate(named="qt-demo",now=now) is None
        assert led.allocate(named="qt-demo",now=now+HOUR+1)=="qt-demo-9"
        assert led.allocate(stems=["qt-3300-"+24*"a"],now=now+HOUR+1)=="qt-3300-"+24*"a"
        assert led.allocate(stems=["qt-3300-"+24*"a"],now=now+HOUR+1) is None
        assert Ledger(path).allocate(named="qt-demo",now=now+DAY+1)=="qt-demo-10"
        print("PASS concurrent SQLite deterministic names and collision skip, durable hourly quota, order and no recycle")
        counting=Ledger(Path(d)/"rolling-day.db")
        for i in range(ALLOC_PER_DAY):
            when=now+(i//ALLOC_PER_HOUR)*(HOUR+1)
            assert counting.allocate(named="qt-daily",now=when)
        assert counting.allocate(named="qt-daily",now=now+8*HOUR) is None
        assert Ledger(Path(d)/"rolling-day.db").allocate(named="qt-daily",now=now+DAY+1)=="qt-daily-25"
        print("PASS rolling daily allocation cap released by age, not restart")
    assert address(STAGE_CONTROL)==(None,STAGE_CONTROL,STAGE_ZONE,STAGE_PORT)
    assert address(STAGE_LEGACY_CONTROL)==(None,STAGE_LEGACY_CONTROL,STAGE_ZONE,STAGE_PORT)
    assert address(STAGE_LEGACY_CONTROL+":10443")==address(STAGE_LEGACY_CONTROL)
    assert address("relay.example.test:443")== (None,"relay.example.test","relay.example.test",443)
    assert address("127.0.0.1:443",STAGE_CONTROL)==("127.0.0.1",STAGE_CONTROL,STAGE_ZONE,443)
    assert address("[::1]",STAGE_CONTROL)==("::1",STAGE_CONTROL,STAGE_ZONE,STAGE_PORT)
    for target in ("https://evil.example/", "evil.example/x","a@b.example","a.example:0"):
        malformed(lambda:address(target),target)
    malformed(lambda:address("127.0.0.1"),"IP missing TLS name")
    fake=Public(STAGE_CONTROL)
    fake.conn=RedirectConnection()
    malformed(lambda: fake.rpc("poll",route="qt-demo",token="abc"),"accepted redirect")
    assert fake.conn.calls==1 and fake.conn.closed
    label="qt-demo"
    def offer(url):
        return 201,json.dumps({"route":label,"token":"a"*43,"ttl_seconds":600,"url":url}).encode()
    for u in ("https://qt-demo.wrong.example:10443/",f"https://{label}.{STAGE_ZONE}/",
              f"https://{label}.{STAGE_ZONE}:10443/evil","http://example.test"):
        fake.rpc=lambda *_:offer(u)
        malformed(lambda:fake.enrollment(local_port=3300,nickname="demo"),u)
    fake.rpc=lambda *_:offer(f"https://{label}.{STAGE_ZONE}:10443/")
    assert fake.enrollment(local_port=3300,nickname="demo")[0]==label
    for args in (("-p","10000"),("-n","rubytest","-p","3300"),("-n","qt-demo","-p","3300")):
        denied=subprocess.run([CLI,"-s",STAGE_CONTROL,*args],capture_output=True,timeout=3)
        assert denied.returncode!=0
    print("PASS compact CLI validations, explicit verified DNS name for IP, exact returned URL checks and redirect refusal")
    class MissingBridgeRoute:
        def rpc(self,operation,**kwargs):
            assert operation=="poll"
            return 401,b""
    try:
        forward(MissingBridgeRoute(),3300,"qt-demo","a"*43,120)
    except ValueError as error:
        assert "during poll (HTTP 401)" in str(error) and "control routing and headers" in str(error)
    else:raise AssertionError("an immediate bridge-side 401 was hidden")
    with patch("client.time.monotonic",side_effect=[0,119.9,119.95]):
        forward(MissingBridgeRoute(),3300,"qt-demo","a"*43,120)
    print("PASS early 401 reported precisely, expected near-expiry 401 remains a clean stop")


if __name__=="__main__":main()
