#!/usr/bin/env python3
"""Offline smoke of a distribution; optionally run AArch64 frp through QEMU."""
import argparse
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time

def free_ports(count):
    with contextlib.ExitStack() as stack:
        sockets=[stack.enter_context(socket.socket()) for _ in range(count)]
        for s in sockets:s.bind(('127.0.0.1',0))
        return [s.getsockname()[1] for s in sockets]

def get(port,path,host='127.0.0.1'):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=0.8)
    try:
        conn.request('GET',path,headers={'Host':host})  # raw TCP does not rewrite Host
        response=conn.getresponse()
        return response.status,response.read()
    finally:
        conn.close()

def wait_http(port,path,match,processes,timeout=25,host='127.0.0.1'):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        for p in processes:
            if p.poll() is not None:raise RuntimeError(f'process exited: {p.args[0]}, {p.returncode}')
        try:
            status,body=get(port,path,host)
            if status==200 and match in body:return
        except (OSError,http.client.HTTPException):pass
        time.sleep(.12)
    raise RuntimeError(f'no expected response: {port}{path}')

@contextlib.contextmanager
def child(command,env):
    p=subprocess.Popen(command,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:yield p
    finally:
        p.terminate()
        try:p.wait(timeout=3)
        except subprocess.TimeoutExpired:p.kill();p.wait()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive',type=Path)
    p.add_argument('--frp-emulator',help='absolute path to a trusted qemu-aarch64[-static] when testing Arm on x64')
    a=p.parse_args()
    with tempfile.TemporaryDirectory() as work:
        tmp=Path(work); env={**os.environ,'HOME':str(tmp),'XDG_STATE_HOME':str(tmp/'state'),'PYTHONDONTWRITEBYTECODE':'1'}
        env.pop('NETUNNEL_BIN_DIR',None)
        # Keep this purely local, even on build hosts configured with an HTTP proxy.
        for key in list(env):
            if key.lower() in {'http_proxy','https_proxy','all_proxy','no_proxy'}:env.pop(key)
        with tarfile.open(a.archive) as tf:
            names=tf.getmembers()
            root=a.archive.name.removesuffix('.tar.gz')
            for m in names:
                if not m.isfile() or not m.name.startswith(root+'/') or '..' in Path(m.name).parts:
                    raise ValueError('unsafe archive layout')
            tf.extractall(tmp,filter='data')
        d=tmp/root; launcher=d/'netunnel'; frp=d/'.netunnel/bin'
        info=json.loads((d/'BUILD-INFO.json').read_text())
        actual={str(f.relative_to(d)) for f in d.rglob('*') if f.is_file()}
        if actual!=set(info['files_sha256'])|{'BUILD-INFO.json'}:raise ValueError('unexpected payload members')
        for name,h in info['files_sha256'].items():
            if hashlib.sha256((d/name).read_bytes()).hexdigest()!=h:raise ValueError('bad hash '+name)
        translated=bool(a.frp_emulator)
        os_arch={'x86_64':'x64','aarch64':'arm64','arm64':'arm64'}.get(platform.machine().lower())
        if not translated and os_arch!=info['architecture']:raise ValueError('native architecture mismatch')
        if translated and info['architecture']!='arm64':raise ValueError('emulator option only for ARM64')
        for cmd in ([launcher,'--help'],[launcher,'test','--help'],[launcher,'file','--help']):
            subprocess.run(cmd,env=env,check=True,stdout=subprocess.DEVNULL,timeout=10)
        extra=[a.frp_emulator] if translated else []
        for cmd in ('frpc','frps'):
            v=subprocess.check_output([*extra,str(frp/cmd),'-v'],env=env,text=True,timeout=20).strip()
            if v!=info['frp_version']:raise RuntimeError('bad frp version: '+v)
        testport,fileport,control,remote=free_ports(4)
        share=tmp/'share';share.mkdir()
        target=secrets.token_hex(20).encode();(share/'fixture.txt').write_bytes(target)
        with child([launcher,'test','--quick','-p',str(testport)],env) as test:
            wait_http(testport,'/',b'Netunnel HTTP Test',[test])
        deno=shutil.which('deno',path=env.get('PATH'))
        if deno and subprocess.check_output([deno,'--version'],env=env,timeout=5).startswith(b'deno 2.'):
            with child([launcher,'test','-p',str(testport)],env) as dashboard:
                authority=f'127.0.0.1:{testport}'
                wait_http(testport,'/',b'Local full-dashboard fixture',[dashboard],host=authority)
                status,body=get(testport,'/api/advanced',authority)
                assert status==200 and json.loads(body)=={'rtcAvailable':False,'h2PingUrl':None,
                       'h3PingUrl':None,'rtcOfferUrl':None,'webtransportUrl':None}
            print('PASS bundled local full dashboard default (Deno 2)')
        with child([launcher,'file',share,'-p',str(fileport)],env) as files:
            wait_http(fileport,'/fixture.txt',target,[files])
            token=secrets.token_hex(24)
            auth=f'auth.method = "token"\nauth.token = "{token}"\n'
            serv=tmp/'s.toml';serv.write_text(f'bindAddr = "127.0.0.1"\nbindPort = {control}\nproxyBindAddr = "127.0.0.1"\n'+auth)
            client=tmp/'c.toml';client.write_text(f'serverAddr = "127.0.0.1"\nserverPort = {control}\nloginFailExit = false\n'+auth+
                f'[[proxies]]\nname = "pack-smoke"\ntype = "tcp"\nlocalIP = "127.0.0.1"\nlocalPort = {fileport}\nremotePort = {remote}\n')
            with child([*extra,frp/'frps','-c',serv],env) as server, child([*extra,frp/'frpc','-c',client],env) as tunnel:
                wait_http(remote,'/fixture.txt',target,[files,server,tunnel],timeout=45)
        mode='QEMU (Python launcher on host)' if translated else 'native'
        print(f"PASS {info['architecture']} {info['source_commit']}: inventory+hashes, CLI help, test and file HTTP origins, frpc/frps {info['frp_version']} versions and end-to-end loopback TCP forwarding ({mode})")
if __name__=='__main__':main()
