#!/usr/bin/env python3
"""Quick durations, idle expiry, authenticated close and foreground retry."""
import argparse
import json
from pathlib import Path
import secrets
import tempfile
import time

from caddy_ask import Ask,Ledger
from caddy_ask_smoke import ask
from client import LeaseGone
from publish import seconds,supervise
from relay import LOOP,Relay
from smoke import send,serving
from staging import CLOSE_POLL,HEARTBEAT_IDLE,READY_PATH,STAGE_CONTROL,STAGE_INGRESS,STAGE_PORT,STAGE_ZONE

class Clock:
    def __init__(self):self.now=0
    def __call__(self):return self.now
    def step(self,delta):self.now+=delta

class Pilot:
    def __init__(self,relay,ingress):
        self.relay=relay
        self.ingress=ingress
    def call(self,op,info=None,payload=b""):
        h={STAGE_INGRESS:self.ingress,"Content-Type":"application/json"}
        if info:h.update({"X-Quick-Route":info["route"],"Authorization":"Bearer "+info["token"]})
        return send(self.relay.server_port,f"{STAGE_CONTROL}:{STAGE_PORT}","/v1/"+op,payload,"POST",**h)
    def enroll(self,**args):
        result,raw,_=self.call("enroll",payload=json.dumps(args,separators=(",",":")).encode())
        assert result==201,(result,raw)
        return json.loads(raw)
    def ready(self,info):
        host=f'{info["route"]}.{STAGE_ZONE}:{STAGE_PORT}'
        return send(self.relay.server_port,host,READY_PATH,**{STAGE_INGRESS:self.ingress})[0]

def durations(td):
    clock=Clock(); secret=secrets.token_urlsafe(32)
    with serving(Relay(0,ttl=5,ledger=Ledger(td/"model.sqlite3"),stage_secret=secret,clock=clock)) as relay, \
         serving(Ask(0,relay,STAGE_ZONE)) as gate:
        x=Pilot(relay,secret)
        a=x.enroll(name="connected",port=3300,duration_seconds=None)
        b=x.enroll(name="timed",port=3300,duration_seconds=60)
        assert a["ttl_seconds"] is None and b["ttl_seconds"]==60
        assert x.ready(a)==404
        assert x.call("poll",a)[0]==204 and x.ready(a)==200
        assert ask(gate.server_port,a["route"]+"."+STAGE_ZONE)==204
        assert x.call("poll",b)[0]==204
        for t in range(10,60,10):
            clock.step(10)
            assert x.call("poll",a)[0]==x.call("poll",b)[0]==204
        clock.step(10)
        assert x.call("poll",a)[0]==204
        assert x.call("poll",b)[0]==410 and x.ready(b)==404
        print("PASS simulated fixed 1min from broker registration, unaffected by successful polls")
        still=x.enroll(name="too-old",port=3300,duration_seconds=None)
        for _ in range(365):
            clock.step(10);assert x.call("poll",a)[0]==204
            assert x.call("poll",still)[0]==204
        assert x.ready(a)==200 and clock.now>=3600
        assert ask(gate.server_port,a["route"]+"."+STAGE_ZONE)==204
        assert ask(gate.server_port,still["route"]+"."+STAGE_ZONE)==403
        print("PASS simulated connected >1h with heartbeats; only previously approved live name remains eligible")
        wrong=dict(a,token=still["token"])
        assert x.call("poll",wrong,CLOSE_POLL)[0]==401
        assert x.call("poll",a,CLOSE_POLL)[0]==204
        assert x.ready(a)==404 and x.call("poll",a)[0]==410
        clock.step(HEARTBEAT_IDLE)
        assert x.ready(still)==404 and x.call("poll",still)[0]==410
        assert ask(gate.server_port,a["route"]+"."+STAGE_ZONE)==403
        legacy=x.enroll(port=3300)
        assert legacy["ttl_seconds"]==5
        print("PASS authenticated close, simulated idle release and compatibility for legacy finite enrollment")

def real_deadline(td):
    secret=secrets.token_urlsafe(32)
    with serving(Relay(0,ledger=Ledger(td/"realtime.sqlite3"),stage_secret=secret)) as relay:
        x=Pilot(relay,secret)
        connected=x.enroll(port=3300,duration_seconds=None)
        timed=x.enroll(port=3300,duration_seconds=1)
        assert x.call("poll",connected)[0]==x.call("poll",timed)[0]==204
        start=time.monotonic();time.sleep(1.1)
        assert x.ready(timed)==404 and x.call("poll",timed)[0]==410
        assert x.ready(connected)==200
        while time.monotonic()<start+HEARTBEAT_IDLE+.6:time.sleep(.2)
        # Inspect the sweeper before any next request can trigger cleanup.
        with relay.lock:assert connected["route"] not in relay.leases
        print("PASS observed real 1-second expiry and actual unattended 15-second idle sweep")

def retry():
    clock=Clock(); logs=[]; announced=[]; attempts=[]; allocations=[]; ended=[]
    class Control:
        zone=STAGE_ZONE
        port=STAGE_PORT
        def enrollment(self,*,local_port,nickname,duration):
            allocations.append((clock(),duration))
            k=len(allocations)
            label="qt-demo" if k==1 else f"qt-demo-{k}"
            return label,"a"*43,duration,f"https://{label}.{self.zone}:{self.port}/"
        def close(self):pass
    def drive(ctl,local,route,token,ttl,*,absolute_deadline,reconnect,on_poll):
        attempts.append((clock(),route,token,absolute_deadline))
        on_poll()
        if len(attempts)==1:raise ConnectionResetError("test connection reset")
        if len(attempts)==2:raise LeaseGone("test lease gone")
        clock.step(30)
    supervise(Control(),3300,"demo",30,clock=clock,sleep=clock.step,drive=drive,
              probe=lambda *_:True,announce=announced.append,report=logs.append,
              on_close=lambda route,token:ended.append(route))
    assert allocations==[(0,30),(10,20)],allocations
    assert [t for t,_,_,_ in attempts]==[0,5,10]
    assert attempts[0][1:]==attempts[1][1:] and {z[3] for z in attempts}=={30}
    assert len(announced)==2 and "qt-demo-2" in announced[1]
    assert ended==["qt-demo-2"] and all("Retrying in 5 seconds" in msg for msg in logs)
    print("PASS fake clock: errors retry at 5s, same token retained, confirmed gone replaces once, deadline unchanged")
    clock=Clock(); urls=[]
    def healthy(ctl,local,route,token,ttl,*,absolute_deadline,reconnect,on_poll):
        assert ttl is None and absolute_deadline is None
        on_poll()
        for _ in range(6):
            clock.step(900);on_poll()
        raise KeyboardInterrupt
    try:supervise(Control(),3300,"demo",None,clock=clock,sleep=clock.step,drive=healthy,
                  probe=lambda *_:True,announce=urls.append,report=lambda m:(_ for _ in ()).throw(AssertionError(m)))
    except KeyboardInterrupt:pass
    assert len(urls)==1 and clock.now==5400
    print("PASS fake clock: healthy foreground prints once and imposes no hard deadline")

def main():
    assert [seconds("1h"),seconds("1min"),seconds("24h")]==[3600,60,86400]
    for s in ("0s","1","-1h","1hour","25h","1h30m","99999999999min"," 1h"):
        try:seconds(s)
        except argparse.ArgumentTypeError:pass
        else:raise AssertionError(s)
    retry()
    with tempfile.TemporaryDirectory(prefix="quick-duration-") as d:
        durations(Path(d));real_deadline(Path(d))
if __name__=="__main__":main()
