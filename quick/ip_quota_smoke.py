#!/usr/bin/env python3
"""Direct peer trust and persisted CA migration after changing to concurrent admissions."""
from pathlib import Path
import secrets
import socket
import tempfile
import time

from caddy_ask import DAY,Ledger
from relay import LOOP,Relay
from smoke import send,serving
from staging import STAGE_CLIENT_IP,STAGE_CONTROL,STAGE_INGRESS,STAGE_PORT,key_id,peer_key

def test_private_peer(base):
    key=secrets.token_bytes(32)
    secret=secrets.token_urlsafe(32)
    ledger=Ledger(base/"runtime",cert_limit=20,cert_window_days=7)
    source="192.0.2.34"
    control=f"{STAGE_CONTROL}:{STAGE_PORT}"
    with serving(Relay(0,ledger=ledger,stage_secret=secret,ip_key=key,max_active=15)) as relay:
        def request(headers):
            return send(relay.server_port,control,"/v1/enroll",b"{}","POST",
                        **{"Content-Type":"application/json",**headers})[0]
        assert request({STAGE_CLIENT_IP:source})==403
        assert request({STAGE_INGRESS:secret,"X-Forwarded-For":source})==403
        for value in ("", "bad", "192.0.2.34, 198.51.100.34", "192.0.2.34:55", "224.0.0.1", "fe80::8%eth0", "::"):
            assert request({STAGE_INGRESS:secret,STAGE_CLIENT_IP:value})==403
        raw=(f"POST /v1/enroll HTTP/1.1\r\nHost: {control}\r\n{STAGE_INGRESS}: {secret}\r\n"
             f"{STAGE_CLIENT_IP}: {source}\r\n{STAGE_CLIENT_IP}: 198.51.100.1\r\n"
             "Content-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").encode()
        with socket.create_connection((LOOP,relay.server_port),2) as s:
            s.sendall(raw)
            assert b" 403 " in s.recv(120).splitlines()[0]
        assert request({STAGE_INGRESS:secret,STAGE_CLIENT_IP:source,"X-Forwarded-For":"198.51.100.1"})==201
        with relay.lock:
            assert next(iter(relay.leases.values())).peer==peer_key(source,key)
        assert peer_key(source,key)==peer_key("::ffff:"+source,key)
        assert peer_key("2001:0db8:0:0:0:0:0:2",key)==peer_key("2001:db8::2",key)
    with ledger.connection() as conn:
        assert conn.execute("SELECT count(*) FROM signup_ip").fetchone()[0]==0
    assert source.encode() not in (base/"runtime").read_bytes()
    try:Relay(0,ledger=ledger,stage_secret=secret,ip_key=secrets.token_bytes(32))
    except ValueError as e:assert "differs" in str(e)
    else:raise AssertionError("stable key guard failed closed")
    print("PASS normalized trusted direct peer, missing/duplicate/spoofed headers denied, and no per-IP history written")

def test_ledger(base):
    p=base/"migration";old=Ledger(p);now=int(time.time())
    for i in range(2):
        label=f"qt-historic-{i}"
        assert old.allocate(named=label,now=now)==label and old.authorize(label,now=now)
    # Historical signup hashes are ephemeral; existing approvals are permanent.
    with old.connection() as conn:conn.execute("INSERT INTO signup_ip VALUES(?,?)",(b"x"*32,now-3600))
    db=Ledger(p,cert_limit=20,cert_window_days=7);db.bind_ip_key(key_id(b"K"*32));db.prune_ips(now)
    with db.connection() as conn:
        assert conn.execute("SELECT label,approved,reserved_at FROM names ORDER BY label").fetchall()==[
            ("qt-historic-0",now,now),("qt-historic-1",now,now)]
        assert conn.execute("SELECT count(*) FROM signup_ip").fetchone()[0]==0
    for i in range(19):
        n=f"qt-certificate-{i}"
        assert db.allocate(named=n,now=now,strict=True)==n
        assert db.authorize(n,now=now)==(i<18)
    assert db.authorize("qt-historic-0",now=now,allow_new=False)
    assert not db.authorize("qt-certificate-18",now=now,allow_new=False)
    replaced=Ledger(p,cert_limit=20,cert_window_days=7)
    assert not replaced.authorize("qt-certificate-18",now=now+7*DAY-1)
    assert replaced.authorize("qt-certificate-18",now=now+7*DAY)
    print("PASS legacy certificate rows retained and 20/7-day CA enforcement survives restart")

if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="quick-ip-trust-") as d:
        path=Path(d);test_private_peer(path);test_ledger(path)
