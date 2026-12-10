#!/usr/bin/env python3
"""Build offline Linux Netunnel distributions from an exact public Git tree."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import tempfile
import urllib.request

FRP = '0.72.0'
DIGEST = {
    'x64': ('amd64', 62, 'daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804'),
    'arm64': ('arm64', 183, '02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf'),
}
# Public runtime and templates only. Never recurse through the checkout or the cache.
SOURCE = (
    'netunnel', 'netunnel_io.py', 'README.md', 'THIRD_PARTY.md', 'LICENSES/frp-Apache-2.0.txt',
    'release/README.md', 'quick/README.md', 'quick/caddy_ask.py', 'quick/client.py',
    'quick/file_origin.py', 'quick/fixture_policy.py', 'quick/local_mode.py', 'quick/owner.py', 'quick/publish.py',
    'quick/relay.py', 'quick/websocket_mode.py', 'quick/staging.py', 'quick/test_origin.py', 'quick/test_page.html',
    'quick/full_test.py', 'quick/full_profile.py', 'demo/origin/main.ts', 'demo/public/index.html', 'demo/public/app.js', 'demo/public/style.css',
    'demo/deploy/quick-uds-ingress.py', 'demo/deploy/quick-individual-uds.Caddyfile',
    'demo/deploy/quick-apex-add.caddy', 'deploy/Netunnel.Caddyfile',
)
def sha(data):
    return hashlib.sha256(data).hexdigest()

def build(repo, revision, version, machine, cache, out):
    def git(*args):
        return subprocess.check_output(['git','-C',str(repo),*args])
    if not re.fullmatch(r'v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?',version):
        raise ValueError('use a release version such as v0.1.0')
    if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9._/-]*',revision):
        raise ValueError('invalid commit or ref')
    commit=git('rev-parse','--verify',revision+'^{commit}').decode().strip()
    epoch=int(git('show','-s','--format=%ct',commit))
    files={n:git('show',commit+':'+n) for n in SOURCE}
    upstream,elf_machine,expected=DIGEST[machine]
    stem=f'frp_{FRP}_linux_{upstream}'
    url=f'https://github.com/fatedier/frp/releases/download/v{FRP}/{stem}.tar.gz'
    src=cache/(stem+'.tar.gz')
    if src.exists():
        data=src.read_bytes()
    else:
        with urllib.request.urlopen(url,timeout=90) as r:
            data=r.read(128*1024*1024+1)
    if sha(data)!=expected:
        raise ValueError(f'upstream checksum mismatch for {stem}; not using archive')
    if not src.exists():
        cache.mkdir(parents=True,exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=cache,delete=False) as f:
            f.write(data)
        os.replace(f.name,src)
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
        def member(name):
            entry=archive.getmember(stem+'/'+name)
            if not entry.isfile() or not 0<entry.size<128*1024*1024:
                raise ValueError('invalid upstream member: '+name)
            with archive.extractfile(entry) as f:
                return f.read()
        for name in ('frpc','frps'):
            exe=member(name)
            if exe[:6]!=b'\x7fELF\x02\x01' or struct.unpack_from('<H',exe,18)[0]!=elf_machine:
                raise ValueError('binary architecture mismatch: '+name)
            files['.netunnel/bin/'+name]=exe
        files['LICENSES/frp-upstream-LICENSE.txt']=member('LICENSE')
    prefix=f'netunnel-{version}-linux-{machine}'
    about={'format':1,'version':version,'source_commit':commit,'source_repository':'https://github.com/ecooxai/netunnel',
           'architecture':machine,'frp_version':FRP,'frp_archive_url':url,'frp_archive_sha256':expected,
           'runtime':'Python 3.11 or later; openssl command for profile issuance; Deno 2 on PATH for full diagnostics (test --quick requires no Deno)',
           'files_sha256':{n:sha(b) for n,b in sorted(files.items())}}
    files['BUILD-INFO.json']=(json.dumps(about,indent=2,sort_keys=True)+'\n').encode()
    out.mkdir(parents=True,exist_ok=True)
    dest=out/(prefix+'.tar.gz')
    with tempfile.NamedTemporaryFile(dir=out,delete=False) as f:
        try:
            with gzip.GzipFile(fileobj=f,filename='',mode='wb',compresslevel=6,mtime=0) as gz:
                with tarfile.open(fileobj=gz,mode='w|',format=tarfile.USTAR_FORMAT) as tf:
                    for name,body in sorted(files.items()):
                        info=tarfile.TarInfo(prefix+'/'+name)
                        info.mtime=epoch
                        info.mode=0o755 if name=='netunnel' or name.startswith('.netunnel/bin/') else 0o644
                        info.size=len(body)
                        tf.addfile(info,io.BytesIO(body))
        except BaseException:
            os.unlink(f.name)
            raise
    os.replace(f.name,dest)
    return dest,sha(dest.read_bytes())

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',default='.',type=Path)
    p.add_argument('--ref',default='HEAD')
    p.add_argument('--version',required=True)
    p.add_argument('--arch',choices=(*DIGEST,'all'),default='all')
    p.add_argument('--cache',type=Path,default=Path.home()/'.cache/netunnel-release')
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    arches=list(DIGEST) if a.arch=='all' else [a.arch]
    items=[build(a.repo,a.ref,a.version,arch,a.cache,a.out) for arch in arches]
    manifest=''.join(f'{s}  {f.name}\n' for f,s in sorted(items))
    (a.out/('SHA256SUMS' if a.arch=='all' else f'SHA256SUMS.{a.arch}')).write_text(manifest,encoding='ascii')
    print(manifest,end='')
if __name__=='__main__':
    main()
