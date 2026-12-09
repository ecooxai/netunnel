#!/usr/bin/env python3
"""Optional single-origin HTTP/1.1 TLS listener. Run on the node holding its cert."""
import argparse
import ipaddress
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
from pathlib import Path

def port(raw):
    n=int(raw)
    if not 1024 <= n <= 65535 or n == 10000:
        raise argparse.ArgumentTypeError('choose 1024..65535, excluding the management port 10000')
    return n

def path(raw):
    out=Path(raw).resolve(strict=True)
    if not re.fullmatch(r'/[A-Za-z0-9/_.-]+',str(out)):
        raise ValueError('certificate path contains characters unsafe for socat')
    if not stat.S_ISREG(out.stat().st_mode) or not os.access(out,os.R_OK):
        raise ValueError('certificate inputs need to be readable regular files')
    return str(out)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--listen',required=True,type=ipaddress.IPv4Address)
    p.add_argument('--port',required=True,type=port)
    p.add_argument('--backend-port',required=True,type=port,
                   help='preassigned framed raw TCP loopback listener at this edge')
    p.add_argument('--host',required=True,help='DNS SAN expected on the server certificate; not an HTTP router')
    p.add_argument('--cert',required=True,help='local PEM fullchain')
    p.add_argument('--key',required=True,help='local PEM private key path; never copied')
    p.add_argument('--ca-file',help='explicit alternate trust anchor for an isolated test only')
    p.add_argument('--check',action='store_true',help='validate inputs and dependency without opening any sockets')
    a=p.parse_args()
    if a.listen.is_unspecified or a.listen.is_multicast or a.listen.is_reserved:
        raise ValueError('use one specific, non-multicast interface IPv4 address')
    if a.port==a.backend_port:
        raise ValueError('edge TLS and backend TCP ports must differ')
    if len(a.host)>253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',label) for label in a.host.split('.')):
        raise ValueError('host must be a lowercase ASCII DNS name')
    backend=shutil.which('socat')
    if not backend or not shutil.which('openssl'):
        raise ValueError('socat with OpenSSL support and openssl CLI are required')
    if b'WITH_OPENSSL 1' not in subprocess.check_output([backend,'-V']):
        raise ValueError('socat lacks TLS support')
    cert,key=path(a.cert),path(a.key)
    if os.stat(key).st_mode & (stat.S_IWGRP|stat.S_IRWXO):
        raise ValueError('private key must not be group-writable or world-accessible')
    san=subprocess.check_output(['openssl','x509','-in',cert,'-noout','-ext','subjectAltName'],
                                stderr=subprocess.DEVNULL,timeout=10)
    if not re.search(rb'(?:^|[ ,])DNS:[^,\s]+',san,re.M):
        raise ValueError('certificate has no DNS Subject Alternative Name')
    args=['openssl','verify','-purpose','sslserver','-verify_hostname',a.host]
    if a.ca_file: args+=['-no-CAfile','-no-CApath','-no-CAstore','-CAfile',path(a.ca_file)]
    subprocess.run([*args,'-untrusted',cert,cert],stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL,check=True,timeout=10)
    # Fail without exposing keys or prompting for passwords. socat expects a
    # daemon-readable PEM; this step also verifies the private/public key match.
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert,key,password=b'')
    if a.check:
        print('PASS TLS dependency, certificate trust/hostname, and local key pair; no listener opened')
        return
    # verify=0 means do not require a VISITOR client certificate. Normal web
    # clients still verify the certificate this listener serves. Netunnel mTLS
    # on its independent control port is not changed.
    addr=(f'OPENSSL-LISTEN:{a.port},pf=ip4,bind={a.listen},reuseaddr,fork,'
          f'max-children=64,min-version=TLS1.2,verify=0,cert={cert},key={key}')
    target=f'TCP4:127.0.0.1:{a.backend_port},connect-timeout=3,nodelay'
    print(f'Direct HTTP/1.1 TLS listener {a.listen}:{a.port} -> fixed loopback TCP {a.backend_port}',flush=True)
    os.execv(backend,[backend,'-T','60',addr,target])

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        sys.exit(f'netunnel direct edge: {exc}')
