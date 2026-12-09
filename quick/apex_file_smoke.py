#!/usr/bin/env python3
"""Validate the exact apex CLI with a synthetic /tmp subfolder; no public DNS."""
import argparse
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile

from caddy_ask import Ask,Ledger
from https_cli_smoke import BOOT
from https_staging_smoke import available,https,run_caddy
from relay import LOOP,Relay
from smoke import serving
from staging import STAGE_CONTROL,STAGE_PORT,STAGE_ZONE
from test_origin_smoke import open_process,ready,stop

CLI=Path(__file__).resolve().parents[1]/"netunnel"
INDEX=b"<!doctype html><title>Isolated file fixture</title><h1>netunnel synthetic index</h1>"

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--caddy",required=True)
    a=cli.parse_args()
    if available(STAGE_PORT):sys.exit("local 10443 occupied; leave that listener unchanged")
    with tempfile.TemporaryDirectory(prefix="quick-apex-file-") as td:
        d=Path(td);fixture=d/"share";fixture.mkdir();(fixture/"index.html").write_bytes(INDEX)
        # A sibling sentinel is never served by this origin.
        (d/"not-shared.txt").write_text("synthetic sibling sentinel")
        secret=secrets.token_urlsafe(32);ledger=Ledger(d/"ledger.sqlite3")
        with socket.socket() as p:p.bind((LOOP,0));port=p.getsockname()[1]
        denied=subprocess.run([CLI,"file","/tmp","-s",STAGE_CONTROL,"-p",str(port)],
                              capture_output=True,timeout=4)
        assert denied.returncode!=0 and b"whole system temporary directory" in denied.stderr,denied.stderr
        with serving(Relay(0,ledger=ledger,stage_secret=secret)) as broker, \
             serving(Ask(0,broker,STAGE_ZONE)) as gate, \
             run_caddy(a.caddy,d,gate.server_port,broker.server_port,secret) as ca:
            argv=[sys.executable,"-B","-c",BOOT,str(CLI),"file",str(fixture),"-s",STAGE_CONTROL,
                  "-p",str(port),"-n","apex-file"]
            cmd=open_process(argv,dict(os.environ,SSL_CERT_FILE=str(ca),XDG_CONFIG_HOME=str(d/"owner-config")))
            guest="qt-apex-file."+STAGE_ZONE
            try:
                assert ready(cmd)==f"https://{guest}:{STAGE_PORT}/"
                assert https(ca,guest,"/")[:2]==(200,INDEX)
                assert https(ca,guest,"/index.html")[:2]==(200,INDEX)
                assert https(ca,guest,"/not-shared.txt")[0]==404
            finally:
                _,errors=stop(cmd)
            assert str(fixture) in errors
            assert https(ca,guest,"/")[0]==404 and not available(port)
    assert not available(STAGE_PORT)
    print("PASS exact apex DNS+TLS and default :10443 with public-shaped URL, isolated /tmp artifact index, cleanup. No public traffic.")

if __name__=="__main__":main()
