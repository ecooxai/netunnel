#!/usr/bin/env python3
"""Owner-only capacity replacement, persistent revocation and timed prompt; no external DNS."""
import argparse
import concurrent.futures
import io
import json
import os
from pathlib import Path
import pty
import secrets
import select
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from caddy_ask import Ledger
from client import LeaseRevoked
from owner import for_relay,selection
from publish import supervise
from relay import Relay
from smoke import send,serving
from staging import (CLOSE_POLL,STAGE_CLIENT_IP,STAGE_CONTROL,STAGE_INGRESS,STAGE_LEGACY_CONTROL,
                     STAGE_OWNER,STAGE_PORT,STRICT_PER_IP_ACTIVE)

IP="192.0.2.34"
MAPPED="::ffff:192.0.2.34"
OWNER_A=secrets.token_urlsafe(32)
OWNER_B=secrets.token_urlsafe(32)
INGRESS=secrets.token_urlsafe(32)
KEY=secrets.token_bytes(32)
AUTHORITY=f"{STAGE_CONTROL}:{STAGE_PORT}"

class Clock:
    def __init__(self):self.now=100
    def __call__(self):return self.now
    def step(self,s):self.now+=s

def open_ledger(p):return Ledger(p,cert_limit=20,cert_window_days=7)
def post(relay,action,owner=None,lease=None,data=None,ip=IP,replace=None):
    h={"Content-Type":"application/json",STAGE_INGRESS:INGRESS,STAGE_CLIENT_IP:ip}
    if owner:h[STAGE_OWNER]=owner
    if lease:h.update({"X-Quick-Route":lease["route"],"Authorization":"Bearer "+lease["token"]})
    if data is None:data=b'{"port":3300}' if action=="enroll" else b""
    if replace:data=json.dumps({"port":3300,"replace":replace}).encode()
    result,raw,_=send(relay.server_port,AUTHORITY,"/v1/"+action,data,"POST",**h)
    return result,json.loads(raw) if raw.startswith(b"{") else raw

def heartbeats(relay,leases):
    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as workers:
        values=list(workers.map(lambda lease:post(relay,"poll",lease=lease)[0],leases))
    assert values==[204]*len(leases),values

def brokers(td):
    path=td/"ledger";ledger=open_ledger(path);clock=Clock()
    with serving(Relay(0,ledger=ledger,stage_secret=INGRESS,ip_key=KEY,clock=clock,max_active=15)) as relay:
        rows=[]
        for i in range(STRICT_PER_IP_ACTIVE):
            status,lease=post(relay,"enroll",owner=OWNER_A,ip=MAPPED if i%2 else IP)
            assert status==201,(status,lease)
            rows.append(lease)
        heartbeats(relay,rows)
        code,none=post(relay,"enroll",owner=OWNER_B)
        assert code==409 and none=={"error":"active-limit","choices":[],"offer":None}
        assert post(relay,"enroll")[0]==429
        code,yes=post(relay,"enroll",owner=OWNER_A)
        assert code==409 and len(yes["choices"])==15 and len(yes["offer"])==32
        assert {item["name"] for item in yes["choices"]}=={item["route"] for item in rows}
        picked=yes["choices"][0];choice={"id":picked["id"],"offer":yes["offer"]}
        assert post(relay,"enroll",owner=OWNER_B,replace=choice)[1]=={"error":"selection-unavailable"}
        victim=next(l for l in rows if l["route"]==picked["name"])
        assert post(relay,"poll",lease=victim)[0]==204
        for _ in range(3):
            clock.step(10);heartbeats(relay,rows)
        assert post(relay,"enroll",owner=OWNER_A,replace=choice)[1]=={"error":"selection-unavailable"}
        assert post(relay,"poll",lease=victim)[0]==204
        active=post(relay,"enroll",owner=OWNER_A)[1]
        pick=next(x for x in active["choices"] if x["name"]==victim["route"])
        choice={"id":pick["id"],"offer":active["offer"]}
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as racers:
            attempts=list(racers.map(lambda _:post(relay,"enroll",owner=OWNER_A,replace=choice),range(2)))
        assert sorted(status for status,_ in attempts)==[201,409],attempts
        new=next(data for status,data in attempts if status==201)
        assert new["route"] not in {x["route"] for x in rows}
        assert post(relay,"poll",lease=victim)[0]==423
        assert post(relay,"poll",lease=dict(victim,token=OWNER_B))[0]==410
        assert post(relay,"reply",lease=victim,data=b"{}")[0]==423
        survivors=[x for x in rows if x is not victim]+[new]
        heartbeats(relay,survivors)
        with ledger.connection() as conn:
            assert conn.execute("SELECT count(*) FROM signup_ip").fetchone()[0]==0
            assert conn.execute("SELECT count(*) FROM names WHERE approved IS NOT NULL").fetchone()[0]==1
        # Exhaust all remaining CA approvals without touching existing routes.
        for i in range(19):
            label=f"qt-cap-{i}"
            assert ledger.allocate(named=label,strict=True)==label
            assert ledger.authorize(label)
        refused=post(relay,"enroll",owner=OWNER_A)
        assert refused[0]==409 and refused[1]=={"error":"replacement-budget-unavailable"}
        heartbeats(relay,survivors)
        assert post(relay,"poll",lease=survivors[0],data=CLOSE_POLL)[0]==204
        assert post(relay,"enroll",owner=OWNER_A)[0]==201,"no hourly per-IP limit after an active slot is freed"
        print("PASS 15 concurrent+heartbeat, scoped NAT ownership, stale offer, atomic replacement, CA budget safety")
    with serving(Relay(0,ledger=open_ledger(path),stage_secret=INGRESS,ip_key=KEY,max_active=15)) as relay:
        assert post(relay,"poll",lease=victim)[0]==423,"revocation must survive restart"
        assert post(relay,"poll",lease=dict(victim,token=OWNER_B))[0]==410
        status,_=post(relay,"enroll")
        assert status==201,"legacy no-owner request still accepted"
    print("PASS durable authenticated 423, old client compatibility and never reusing a retired hostname")

def owner_storage(td):
    with patch.dict(os.environ,{"XDG_CONFIG_HOME":str(td)}):
        one=for_relay(STAGE_CONTROL,10443)
        assert for_relay(STAGE_CONTROL,10443)==one
        assert for_relay(STAGE_LEGACY_CONTROL,10443)==one
        assert for_relay("other.example.test",10443)!=one
        f=td/"netunnel"/"owner-v1"
        assert f.stat().st_mode&0o777==0o600
        f.chmod(0o644)
        try:for_relay(STAGE_CONTROL,10443)
        except ValueError:pass
        else:raise AssertionError("insecure credential was used")
    print("PASS persistent mode0600 installation token, per-authority derivation and exact legacy alias identity")

def client_terminal():
    class Control:
        zone="example.test"
        port=10443
        called=0
        def close(self):pass
        def enrollment(self,**_):
            self.called+=1
            return "qt-owner","a"*43,None,"https://qt-owner.example.test:10443/"
    b=Control();log=[]
    def drive(*_,**__):raise LeaseRevoked("revoked")
    assert supervise(b,3300,None,None,drive=drive,report=log.append)==1
    assert b.called==1 and log==["revoked"],(b.called,log)
    print("PASS replaced compact client exits without reenrollment")

class TTY:
    def isatty(self):return True
    def fileno(self):return 99

def choice_timing():
    clock=Clock()
    text=io.StringIO()
    opts=[{"name":"qt-owner","id":"a"*32}]
    def timeout(ready,write,error,seconds):clock.step(seconds);return [],[],[]
    assert selection(opts,"b"*32,TTY(),text,clock=clock,wait=timeout) is None and clock.now==130
    wait=lambda *a:([99],[],[])
    assert selection(opts,"b"*32,TTY(),text,wait=wait,read=lambda *_:b"1\0\n") is None
    assert selection(opts,"b"*32,TTY(),text,wait=wait,read=lambda *_:b"1\n")=={"id":"a"*32,"offer":"b"*32}
    assert selection(opts,"b"*32,io.StringIO(),text) is None
    print("PASS prompt synthetic clock caps idle at 30s; NUL and non-TTY never select")
    root=Path(__file__).resolve().parent
    master,slave=pty.openpty()
    code=('import sys; from owner import selection; '
          'print(selection([{"name":"qt-pty","id":"a"*32}],"b"*32,sys.stdin,sys.stderr))')
    proc=subprocess.Popen([sys.executable,"-B","-c",code],cwd=root,stdin=slave,stderr=slave,stdout=subprocess.PIPE,text=True)
    os.close(slave)
    try:
        assert select.select([master],[],[],3)[0],"PTY did not prompt"
        os.read(master,2048);os.write(master,b"1\n")
        out,_=proc.communicate(timeout=3)
        assert proc.returncode==0 and "'id': '"+("a"*32)+"'" in out,out
    finally:
        os.close(master)
        if proc.poll() is None:proc.kill();proc.wait()
    print("PASS real PTY entering choice confirms only that selected offer")

def real_no_input():
    root=Path(__file__).resolve().parent
    master,slave=pty.openpty()
    code=('import sys; from owner import selection; '
          'print(selection([{"name":"qt-pty","id":"a"*32}],"b"*32,sys.stdin,sys.stderr))')
    begin=time.monotonic()
    proc=subprocess.Popen([sys.executable,"-B","-c",code],cwd=root,stdin=slave,stderr=slave,stdout=subprocess.PIPE,text=True)
    os.close(slave)
    try:
        assert select.select([master],[],[],3)[0],"PTY did not prompt"
        os.read(master,2048)
        out,_=proc.communicate(timeout=33)
        elapsed=time.monotonic()-begin
        assert proc.returncode==0 and out.strip()=="None" and 30<=elapsed<33,(out,elapsed)
        print(f"PASS actual PTY no input exits in {elapsed:.2f}s; no selection")
    finally:
        os.close(master)
        if proc.poll() is None:proc.kill();proc.wait()

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--real-timeout",action="store_true",help="observe a real 30-second TTY timeout")
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="quick-owner-") as t:
        root=Path(t);brokers(root);owner_storage(root);client_terminal();choice_timing()
    if args.real_timeout:real_no_input()
