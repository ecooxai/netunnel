"""Verification and browser policy for the immutable Netunnel test fixture only."""
import base64
import hashlib
import json
from pathlib import Path
import re

PROFILE="synthetic-http-v1"
PAGE=Path(__file__).with_name("test_page.html")
PAGE_SHA="d3bfd54be2485d82a197157bb374da6030a7e73262297767f8f5228f0e6af78e"
SCRIPT="sha256-5bIB58OLxJ19v+f+oOGaMcFKP+N7Ro+LSRPxucComQQ="
STYLE="sha256-rvWKWVkwJ0/gP6BS/HR7A6T/yFTJ4LRyMv1qHpfmspw="
MARKER="netunnel-http-fixture"
DATA_BYTES=bytes((i*37+11)&255 for i in range(64*1024))

def csp(authority):
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*:[0-9]+",authority):
        raise ValueError("invalid fixture authority")
    return ("sandbox allow-scripts; default-src 'none'; script-src '"+SCRIPT+"'; style-src '"+STYLE+
            "'; connect-src https://"+authority+"; worker-src 'none'; object-src 'none'; "+
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

def page_is_current():
    data=PAGE.read_bytes()
    if hashlib.sha256(data).hexdigest()!=PAGE_SHA:return False
    tags=tuple("sha256-"+base64.b64encode(hashlib.sha256(re.search(
        b"<"+tag+b">(.*?)</"+tag+b">",data,re.S).group(1)).digest()).decode()
        for tag in (b"script",b"style"))
    return tags==(SCRIPT,STYLE)

def wire(method,target,data):
    """Exact expected replies for the vetted, data-independent API."""
    path=target.partition("?")[0]
    if method=="GET" and target=="/ping" and not data:
        value={"ok":True,"marker":MARKER,"origin":"HTTP/1.0","visitor_protocol":"not measured here"}
    elif method=="GET" and path=="/query" and not data:
        value={"marker":MARKER,"method":"GET","target":target}
    elif method=="GET" and target=="/download" and not data:
        return "application/octet-stream",DATA_BYTES
    elif method=="POST" and path=="/echo" and len(data)<=32*1024:
        value={"marker":MARKER,"method":"POST","target":target,"bytes":len(data),
               "sha256":hashlib.sha256(data).hexdigest()}
    else:return None
    return "application/json",json.dumps(value,ensure_ascii=True,separators=(",",":")).encode()
