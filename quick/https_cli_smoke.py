#!/usr/bin/env python3
"""Rehearse the exact compact CLI through isolated Caddy normal TLS and name validation."""
import argparse
import contextlib
import collections
import http.server
import os
from pathlib import Path
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import time

from caddy_ask import Ask,Ledger
from https_staging_smoke import Fixture,available,https,run_caddy
from relay import LOOP,Relay
from smoke import BODY,TARGET,serving
from staging import STAGE_CONTROL,STAGE_PORT,STAGE_ZONE

ROOT=Path(__file__).resolve().parent.parent
BOOT=r'''
import re,runpy,socket,sys
default=socket.getaddrinfo
def isolated(host,*args,**kw):
    if host in ("dotnet.ddnsgeek.com","t.dotnet.ddnsgeek.com") or re.fullmatch(r"qt-[a-z0-9-]+\.dotnet\.ddnsgeek\.com",str(host)):
        return default("127.0.0.1",*args,**kw)
    if host != "127.0.0.1":
        raise AssertionError(f"unexpected outgoing name {host!r}")
    return default(host,*args,**kw)
socket.getaddrinfo=isolated
sys.argv=sys.argv[1:]
runpy.run_path(sys.argv[0],run_name="__main__")
'''

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--caddy",required=True)
    parser.add_argument("--reconnect",action="store_true",help="briefly pause the isolated Caddy process")
    parser.add_argument("--dial-ip",action="store_true",help="dial loopback IP, still require apex DNS SAN")
    a=parser.parse_args()
    if available(STAGE_PORT):sys.exit("local port 10443 occupied; no service altered")
    seen=collections.Counter()
    class Counting(Fixture):
        def do_GET(self):
            seen["GET"]+=1;super().do_GET()
        def do_POST(self):
            seen["POST"]+=1;super().do_POST()
    with tempfile.TemporaryDirectory(prefix="quick-compact-smoke-") as work:
        d=Path(work);ingress=secrets.token_urlsafe(32);caddy=[]
        ledger=Ledger(d/"ledger.sqlite3")
        with serving(Relay(0,ttl=30,ledger=ledger,stage_secret=ingress)) as broker, \
             serving(Ask(0,broker,STAGE_ZONE)) as gate, \
             serving(http.server.ThreadingHTTPServer((LOOP,0),Counting)) as origin, \
             run_caddy(a.caddy,d,gate.server_port,broker.server_port,ingress,process_hook=caddy.append) as ca:
            env=dict(os.environ,SSL_CERT_FILE=str(ca),XDG_CONFIG_HOME=str(d/"owner-config"))
            host_args=(["-s",f"127.0.0.1:{STAGE_PORT}","--tls-name",STAGE_CONTROL]
                       if a.dial_ip else ["-s",STAGE_CONTROL])
            cmd=[sys.executable,"-B","-c",BOOT,str(ROOT/"netunnel"),*host_args,
                 "-n","cli","-p",str(origin.server_port)]
            child=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env)
            host="qt-cli."+STAGE_ZONE
            observed=[]
            try:
                assert select.select([child.stdout],[],[],16)[0],"CLI did not reach guest over trusted TLS"
                actual=child.stdout.readline().rstrip("\n")
                assert actual==f"https://{host}:{STAGE_PORT}/",actual
                assert not seen,"readiness probe reached the local app"
                status,body,headers=https(ca,host,TARGET,"POST",BODY,{"Content-Type":"application/octet-stream"})
                assert status==200 and BODY.hex().encode() in body and seen=={"POST":1}
                if a.reconnect:
                    # Pause our Caddy only, not the user's edge. Recover before
                    # 15s idle cutoff, forcing one client TLS/API timeout.
                    caddy[0].send_signal(signal.SIGSTOP)
                    try:time.sleep(5.6)
                    finally:caddy[0].send_signal(signal.SIGCONT)
                    wait=time.monotonic()+7
                    # The timeout was logged even though playing no stdout update.
                    while time.monotonic()<wait:
                        if select.select([child.stderr],[],[],.1)[0]:
                            observed.append(child.stderr.readline())
                            if "Retrying in 5 seconds." in observed[-1]:break
                        elif observed: # TextIO may already buffer the second line.
                            observed.append(child.stderr.readline())
                            if "Retrying in 5 seconds." in observed[-1]:break
                    assert any("Retrying in 5 seconds." in x for x in observed),observed
                    time.sleep(5.2)
                    with ledger.connection() as conn:
                        assert conn.execute("SELECT count(*) FROM names").fetchone()[0]==1
                    status,recovered,_=https(ca,host,TARGET,"POST",BODY,{"Content-Type":"application/octet-stream"})
                    assert status==200 and BODY.hex().encode() in recovered and seen=={"POST":2}
                    assert not select.select([child.stdout],[],[],.3)[0],"unexpected second URL line"
                    print("PASS real Caddy pause forced error; foreground reconnected and served same HTTPS URL")
            finally:
                if caddy:
                    with contextlib.suppress(ProcessLookupError):caddy[0].send_signal(signal.SIGCONT)
                if child.poll() is None:child.send_signal(signal.SIGINT)
                try:out,err=child.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill();out,err=child.communicate(timeout=3);raise AssertionError("CLI did not stop")
                if child.returncode!=0:print("Compact CLI diagnostic:",err)
            assert child.returncode==0 and out=="" and "anyone with the temporary HTTPS link" in "".join(observed)+err
            assert https(ca,host,"/")[0]==404,"Ctrl+C did not immediately revoke the visitor route"
            print("PASS exact compact CLI via "+("IP with verified apex TLS name" if a.dial_ip else "apex DNS and default :10443")
                  +", one guest URL line after verified readiness")
            print("PASS independent guest HTTPS POST touched only dedicated local application")
    assert not available(STAGE_PORT),"Caddy listener survived"
if __name__=="__main__":main()
