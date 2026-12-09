"""Explicit fixed-target HTTPS staging choices; no arbitrary URL or origin."""
import hashlib
import hmac
import ipaddress
import os
import re
import stat

STAGE_ZONE="dotnet.ddnsgeek.com"
STAGE_CONTROL=STAGE_ZONE
STAGE_LEGACY_CONTROL="t."+STAGE_ZONE
STAGE_CONTROLS=frozenset((STAGE_CONTROL,STAGE_LEGACY_CONTROL))
STAGE_PORT=10443
STAGE_INGRESS="X-Netunnel-Quick-Ingress"
STAGE_CLIENT_IP="X-Netunnel-Quick-Client-IP"
STAGE_OWNER="X-Netunnel-Quick-Owner"
OWNER_SELECT_SECONDS=30
STRICT_PER_IP_ACTIVE=15
STAGE_CSP="sandbox allow-scripts"
READY_PATH="/__netunnel_quick_ready"
MAX_STAGE_TTL=600
MAX_EXPLICIT_DURATION=24*60*60
HEARTBEAT_IDLE=15
CLOSE_POLL=b'{"action":"close"}'
LEGACY_DURATION=object()
QUICK_ROUTE="qt-[a-z0-9](?:[a-z0-9-]{0,58}[a-z0-9])?"
SLUG=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,18}[a-z0-9])?")
RESERVED={"api","admin","assets","control","dashboard","dotnet","enroll","localhost","quick",
          "root","t","rubytest","status","www"}
def valid_slug(value):
    return (isinstance(value,str) and SLUG.fullmatch(value) is not None
            and value not in RESERVED and not value.startswith("qt-"))
VALUE=re.compile(r"[A-Za-z0-9_-]{43}")

def ingress_secret(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        if info.st_uid!=os.getuid() or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode):
            raise ValueError("ingress secret must be an owner-only regular file")
        with os.fdopen(fd,"rb",closefd=False) as fp:secret=fp.read(46).removesuffix(b"\n")
        value=secret.decode("ascii")
        if not VALUE.fullmatch(value):
            raise ValueError("ingress secret must be one 43-character base64url token")
        return value
    finally:os.close(fd)


def peer_key(value,key):
    """Canonicalize the trusted direct peer; never persist the raw IP."""
    if not isinstance(value,str) or len(value)>45 or "%" in value or value.strip()!=value:
        raise ValueError("invalid private client identity")
    try:addr=ipaddress.ip_address(value)
    except ValueError:raise ValueError("invalid private client identity") from None
    if isinstance(addr,ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr=addr.ipv4_mapped
    if addr.is_unspecified or addr.is_multicast or str(addr)=="255.255.255.255":
        raise ValueError("invalid private client identity")
    return hmac.digest(key,b"netunnel-quick-ip-v1\x00"+addr.packed,"sha256")

def key_id(key):
    return hashlib.sha256(b"netunnel-quick-ip-ledger-v1\x00"+key).hexdigest()


def owner_digest(owner,key):
    if not isinstance(owner,str) or not VALUE.fullmatch(owner):
        raise ValueError("invalid owner credential")
    return hmac.digest(key,b"netunnel-quick-owner-v1\x00"+owner.encode("ascii"),"sha256")
