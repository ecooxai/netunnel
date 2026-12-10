#!/usr/bin/env python3
"""Disposable compact test-mode lifecycle checks. Optional isolated Caddy HTTPS."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import subprocess
import sys
import tempfile

from caddy_ask import Ask,Ledger
from https_cli_smoke import BOOT
from https_staging_smoke import available,https,run_caddy
from relay import LOOP,Relay
from smoke import send,serving
from staging import STAGE_CONTROL,STAGE_PORT,STAGE_ZONE
from test_origin import DOWNLOAD,MARKER,MAX_REQ

CLI=Path(__file__).resolve().parents[1]/"netunnel"
TARGET="/query?semi=a;b&dup=x&dup=y&esc=%2f"
ECHO="/echo?literal=a;b&lower=%2f"
PAYLOAD=bytes((i*29+7)&255 for i in range(24*1024))

def free():
    with socket.socket() as s:s.bind((LOOP,0));return s.getsockname()[1]

def open_process(cmd,env=None):
    return subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env)

def stop(child):
    if child.poll() is None:child.send_signal(signal.SIGINT)
    try:output,errors=child.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill();child.communicate(timeout=3);raise AssertionError("launcher did not clean up")
    assert child.returncode==0,(output,errors)
    return output,errors

def ready(child):
    assert select.select([child.stdout],[],[],20)[0],"no launcher URL"
    return child.stdout.readline().rstrip("\n")

def API(call):
    code,raw,_=call("/")
    assert code==200 and b"Netunnel HTTP Test" in raw
    code,raw,_=call("/ping")
    assert code==200 and json.loads(raw)["marker"]==MARKER
    code,raw,_=call(TARGET)
    assert code==200 and json.loads(raw)["target"]==TARGET
    code,raw,_=call(ECHO,"POST",PAYLOAD)
    assert code==200 and json.loads(raw)=={"marker":MARKER,"method":"POST","target":ECHO,
                                          "bytes":len(PAYLOAD),"sha256":hashlib.sha256(PAYLOAD).hexdigest()}
    code,raw,_=call("/download")
    assert code==200 and raw==DOWNLOAD
    assert call("/echo","POST",b"X"*(MAX_REQ+1))[0]==413

def local(chromium=None):
    p=free()
    bad=subprocess.run([CLI,"test","--quick","-p","10000"],capture_output=True,timeout=3)
    assert bad.returncode!=0
    child=open_process([CLI,"test","--quick","-p",str(p)])
    try:
        assert ready(child)==f"http://{LOOP}:{p}/"
        API(lambda path,method="GET",body=None:send(p,f"{LOOP}:{p}",path,body,method))
        if chromium:
            subprocess.run(["node",str(Path(__file__).with_name("test_browser.cjs")),
                            chromium,f"http://{LOOP}:{p}/"],check=True,timeout=40)
        duplicate=subprocess.run([CLI,"test","--quick","-p",str(p)],capture_output=True,timeout=3)
        assert duplicate.returncode!=0 and f"127.0.0.1:{p} is already in use".encode() in duplicate.stderr
        assert f"-p {3302 if p==3301 else 3301}".encode() in duplicate.stderr
    finally:stop(child)
    assert not available(p)
    ended=subprocess.run([CLI,"test","--quick","-p",str(p),"-t","1s"],capture_output=True,timeout=4)
    assert ended.returncode==0
    assert not available(p)
    print("PASS local compact test: bounded fixture, exact HTTP APIs, busy/reserved port, Ctrl+C and timed cleanup")

def caddy(binary):
    p=free()
    with tempfile.TemporaryDirectory(prefix="netunnel-test-mode-") as work:
        d=Path(work);secret=secrets.token_urlsafe(32)
        with serving(Relay(0,ledger=Ledger(d/"ledger.sqlite3"),stage_secret=secret)) as broker, \
             serving(Ask(0,broker,STAGE_ZONE)) as gate, \
             run_caddy(binary,d,gate.server_port,broker.server_port,secret) as ca:
            # Legacy test -s still enrolls the compact fixture. An explicit
            # --quick selects the same behavior without a compatibility notice.
            for opts,name in (([],"legacy"),(["--quick"],"fixture")):
                cmd=[sys.executable,"-B","-c",BOOT,str(CLI),"test",*opts,"-s",f"127.0.0.1:{STAGE_PORT}",
                     "--tls-name",STAGE_CONTROL,"-n",name,"-p",str(p)]
                child=open_process(cmd,dict(os.environ,SSL_CERT_FILE=str(ca),XDG_CONFIG_HOME=str(d/"owner-config")))
                host="qt-"+name+"."+STAGE_ZONE
                try:
                    assert ready(child)==f"https://{host}:{STAGE_PORT}/"
                    API(lambda path,method="GET",body=None:https(ca,host,path,method,body))
                finally:_,stderr=stop(child)
                assert ("Legacy test -s" in stderr)==(not opts),stderr
                assert https(ca,host,"/")[0]==404
                assert not available(p)
    print("PASS actual compact test through standalone Caddy exact guest TLS, including POST and cleanup")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--caddy",help="optional isolated Caddy executable; needs local :10443")
    parser.add_argument("--chromium",help="click and verify all local browser actions")
    a=parser.parse_args()
    local(a.chromium)
    if a.caddy:caddy(a.caddy)
if __name__=="__main__":main()
