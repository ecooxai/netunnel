#!/usr/bin/env python3
"""Fifteen simultaneous owner leases through separate loopback Caddy. No DNS or public CA."""
import argparse
import concurrent.futures
import contextlib
import http.server
from pathlib import Path
import queue
import resource
import secrets
import tempfile
import threading
import time

from caddy_ask import Ask,Ledger
from client import ActiveLimit,Control,LeaseRevoked,forward
from https_staging_smoke import Fixture,available,https,run_caddy
from relay import LOOP,Relay
from smoke import BODY,TARGET,serving
from staging import STAGE_PORT,STAGE_ZONE,STRICT_PER_IP_ACTIVE

def control(ca,owner):
    channel=Control(stage=True,lab_port=STAGE_PORT,lab_ca=ca)
    channel.owner_token=owner
    return channel

def caddy_resources(child):
    vals=Path(f"/proc/{child.pid}/stat").read_text().split()
    return (int(vals[13])+int(vals[14]),int(vals[23])*resource.getpagesize()//1024)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--caddy",required=True)
    a=p.parse_args()
    if available(STAGE_PORT):raise SystemExit("local 10443 occupied; refusing to disturb existing listener")
    with tempfile.TemporaryDirectory(prefix="netunnel-owner-caddy-") as t:
        d=Path(t);ledger=Ledger(d/"ledger.sqlite3",cert_limit=20,cert_window_days=7)
        ingress=secrets.token_urlsafe(32);owner=secrets.token_urlsafe(32);foreign=secrets.token_urlsafe(32)
        caddy=[]
        with serving(Relay(0,ledger=ledger,stage_secret=ingress,ip_key=secrets.token_bytes(32),max_active=15)) as relay, \
             serving(Ask(0,relay,STAGE_ZONE)) as gate, \
             serving(http.server.ThreadingHTTPServer((LOOP,0),Fixture)) as app, \
             run_caddy(a.caddy,d,gate.server_port,relay.server_port,ingress,strict_ip=True,process_hook=caddy.append) as ca:
            stop=threading.Event();errors=queue.Queue();threads=[];leases=[];port=app.server_port
            def run(channel,lease):
                try:forward(channel,port,*lease[:3],stop_event=stop,reconnect=True)
                except BaseException as e:errors.put((lease[0],e))
                finally:channel.close()
            try:
                for _ in range(STRICT_PER_IP_ACTIVE):
                    channel=control(ca,owner);lease=channel.enrollment(local_port=port)
                    worker=threading.Thread(target=run,args=(channel,lease),daemon=True)
                    worker.start();threads.append(worker);leases.append(lease)
                assert len(leases)==15
                with contextlib.closing(control(ca,foreign)) as other:
                    try:other.enrollment(local_port=port)
                    except ActiveLimit as cap:assert cap.options==[] and cap.offer is None
                    else:raise AssertionError("foreign owner learned full service's leases")
                began=time.monotonic();cpu0=time.process_time();ticks0,_=caddy_resources(caddy[0])
                def probe(lease):
                    host=lease[0]+"."+STAGE_ZONE
                    for _ in range(5):
                        try:
                            start=time.monotonic()
                            status,received,_=https(ca,host,TARGET,"POST",BODY,
                                                    {"Content-Type":"application/octet-stream"})
                            if status==200 and BODY.hex().encode() in received:
                                return time.monotonic()-start
                        except OSError:pass
                        time.sleep(.2)
                    raise AssertionError("test lease did not deliver exact bytes")
                data=[]
                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    for _ in range(3):data+=list(pool.map(probe,leases))
                wait_until=began+7
                while time.monotonic()<wait_until:time.sleep(.1)
                elapsed=time.monotonic()-began
                ticks1,caddy_mem=caddy_resources(caddy[0])
                py_mem=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                assert errors.empty(),list(errors.queue)
                # Verify end-to-end authenticated replacement preserves every other lease.
                with contextlib.closing(control(ca,owner)) as same:
                    try:same.enrollment(local_port=port)
                    except ActiveLimit as cap:
                        selected=next(x for x in cap.options if x["name"]==leases[0][0])
                        new=same.enrollment(local_port=port,replace={"offer":cap.offer,"id":selected["id"]})
                    else:raise AssertionError("16th owner lease did not need replacement")
                    assert new[0] not in {r[0] for r in leases}
                    assert errors.get(timeout=2)[0]==leases[0][0]
                    assert https(ca,leases[0][0]+"."+STAGE_ZONE,"/")[0]==404
                lat=sorted(data)
                print(f"PASS 15 live through Caddy + 45 valid POSTs, p95={lat[42]*1000:.1f}ms "
                      f"({elapsed:.2f}s); Python harness maxRSS={py_mem/1024:.1f}MiB "
                      f"CPU={time.process_time()-cpu0:.2f}s; Caddy RSS={caddy_mem/1024:.1f}MiB CPU ticks={ticks1-ticks0}.")
                print("PASS owner-authenticated same-path replacement aborted old lease through Caddy; no public traffic.")
            finally:
                stop.set()
                for worker in threads:worker.join(3)
if __name__=="__main__":main()
