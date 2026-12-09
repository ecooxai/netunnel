"""Installation owner credential and strict terminal-only selection."""
import base64
import hmac
import os
from pathlib import Path
import re
import secrets
import select
import stat
import tempfile
import time

from staging import OWNER_SELECT_SECONDS,STAGE_CONTROLS,STAGE_ZONE,VALUE

def owner_file():
    config=os.environ.get("XDG_CONFIG_HOME")
    folder=(Path(config) if config and Path(config).is_absolute() else Path.home()/".config")/"netunnel"
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    meta=folder.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid!=os.getuid() or meta.st_mode&0o077:
        raise ValueError("Netunnel owner directory must be private (0700)")
    dest=folder/"owner-v1"
    if not dest.exists():
        # Publish only completely written tokens, including on concurrent first invocation.
        f,name=tempfile.mkstemp(prefix=".owner-",dir=folder)
        try:
            with os.fdopen(f,"wb") as out:out.write(secrets.token_urlsafe(32).encode()+b"\n")
            try:os.link(name,dest,follow_symlinks=False)
            except FileExistsError:pass
        finally:os.unlink(name)
    fd=os.open(dest,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as source:
        meta=os.fstat(source.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.getuid() or meta.st_mode&0o077:
            raise ValueError("Netunnel owner credential must be owner-only (0600)")
        raw=source.read(46).removesuffix(b"\n")
    try:value=raw.decode("ascii")
    except UnicodeError:raise ValueError("invalid private owner credential") from None
    if not VALUE.fullmatch(value):raise ValueError("invalid private owner credential")
    return raw

def for_relay(host,port):
    audience=STAGE_ZONE if host in STAGE_CONTROLS else host
    key=owner_file()
    digest=hmac.digest(key,f"netunnel Quick owner v1 {audience}:{port}".encode(),"sha256")
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")

def selection(choices,offer,inp,out,*,clock=time.monotonic,wait=select.select,read=os.read):
    if not choices:
        print("No running tunnel you own can free a slot.",file=out,flush=True)
        return None
    if not inp.isatty():
        print("Tunnel limit reached. No tunnel was stopped; a terminal is required to choose.",file=out,flush=True)
        return None
    print("Tunnel limit reached. Choose one of your running tunnels to stop:",file=out,flush=True)
    for n,item in enumerate(choices,1):
        print(f"  {n}. {item['name']}",file=out,flush=True)
    print("Enter its number within 30 seconds, or press Enter to cancel: ",file=out,end="",flush=True)
    end=clock()+OWNER_SELECT_SECONDS
    fd=inp.fileno()
    data=b""
    while clock()<end:
        ready,_,_=wait([fd],[],[],max(0,end-clock()))
        if not ready or clock()>=end:break
        data+=read(fd,64)
        if not data:break
        if b"\n" in data or b"\r" in data:
            value=re.split(b"[\r\n]",data,maxsplit=1)[0]
            if re.fullmatch(rb"[1-9][0-9]?",value) and int(value)<=len(choices):
                return {"id":choices[int(value)-1]["id"],"offer":offer}
            break
        if len(data)>2:break
    print("\nNo selection. No tunnel was stopped.",file=out,flush=True)
    return None
