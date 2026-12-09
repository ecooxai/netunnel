#!/usr/bin/env python3
"""Exercise the actual loopback Caddy Ask HTTP endpoint without DNS/ACME."""
import concurrent.futures
import contextlib
import sqlite3
import secrets
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

from caddy_ask import Ask,DAY,HOUR,Ledger,LOOP,PER_DAY,PER_HOUR
from relay import Relay
from smoke import send,serving

ZONE="dotnet.ddnsgeek.com"

def ask(port,domain,host=None):
    return send(port,host or f"{LOOP}:{port}","/allow?domain="+domain)[0]

def main():
    with tempfile.TemporaryDirectory(prefix="quick-cert-gate-") as td:
        f=Path(td)/"ledger.sqlite3"
        ledger=Ledger(f)
        with serving(Relay(0,ttl=180,ledger=ledger,stage_secret=secrets.token_urlsafe(32))) as relay, serving(Ask(0,relay,ZONE)) as gate:
            p=gate.server_port
            assert gate.server_address==(LOOP,p)
            labels=[relay.enroll(f"peer-{i}")["route"] for i in range(4)]
            name=labels[0]+"."+ZONE
            invalid=(ZONE,"rubytest."+ZONE,"enroll."+ZONE,"*."+ZONE,
                     "qt-"+"a"*32+"."+ZONE,name+".",name.upper(),name+":443",
                     name+"&domain="+name,name.replace(".", "%2E",1),
                     labels[0]+".quick.localhost")
            for domain in invalid:
                assert ask(p,domain)==403,domain
            assert ask(p,name,"localhost:"+str(p))==403
            assert send(p,f"{LOOP}:{p}","/allow?domain="+name,Origin="https://outside.example")[0]==403
            assert send(p,f"{LOOP}:{p}","/allow?domain="+name,method="POST")[0]==501
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as threads:
                results=list(threads.map(lambda x:ask(p,x+"."+ZONE),labels))
            approved=[label for label,st in zip(labels,results) if st==204]
            denied=[label for label,st in zip(labels,results) if st==403]
            assert len(approved)==PER_HOUR and len(denied)==len(labels)-PER_HOUR,results
            for i in range(16):assert ask(p,approved[0]+"."+ZONE)==204
            assert ask(p,denied[0]+"."+ZONE)==403
            print("PASS exact issued label only, local authority required, concurrent unique approval cap and idempotent retry")
            # One active lease misses the freshness window; unrelated fresh lease still valid.
            with relay.lock:
                relay.leases[approved[0]].deadline=time.monotonic()+45
                relay.leases[approved[0]].started=time.monotonic()-121
            assert ask(p,approved[0]+"."+ZONE)==403
            assert ask(p,approved[1]+"."+ZONE)==204
            with relay.lock: relay.leases[approved[1]].deadline=time.monotonic()-1
            assert ask(p,approved[1]+"."+ZONE)==403
            with patch.object(ledger,"authorize",side_effect=sqlite3.OperationalError("unavailable")):
                assert ask(p,denied[0]+"."+ZONE)==503
            print("PASS stale, expired and unavailable ledger deny, without invalidating other lease")
        restored=Ledger(f)
        with serving(Relay(0,ledger=restored)) as relay, serving(Ask(0,relay,ZONE)) as gate:
            p=gate.server_port
            assert ask(p,approved[0]+"."+ZONE)==403
            with patch("relay.secrets.token_hex",return_value=approved[0][3:]):
                assert relay.enroll("new-tenant") is None
            try_again=relay.enroll("new-tenant")["route"]
            assert try_again not in labels and ask(p,try_again+"."+ZONE)==403
            print("PASS restart preserves budget and never assigns a retired hostname to another tenant")
        clocks=Ledger(Path(td)/"windows.sqlite3")
        now=int(time.time())
        names=["qt-"+("%032x"%i) for i in range(1,6)]
        assert all(clocks.reserve(x) for x in names)
        assert not clocks.authorize("qt-"+"b"*32,now)
        assert all(clocks.authorize(x,now) for x in names[:PER_HOUR])
        assert not clocks.authorize(names[2],now)
        later=now+HOUR+1
        assert all(clocks.authorize(x,later) for x in names[2:PER_DAY])
        assert not clocks.authorize(names[PER_DAY],now+2*HOUR+2)
        assert clocks.authorize(names[PER_DAY],now+DAY+1)
        print("PASS distinct approval budgets enforce rolling hour and day across restarts")

if __name__=="__main__":main()
