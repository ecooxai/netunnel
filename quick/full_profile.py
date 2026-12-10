"""Load a bounded, private diagnostic profile without exposing raw file paths."""
import ipaddress
import json
import os
from pathlib import Path
import re
import stat

LABEL=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
URL=re.compile(r"https://([a-z0-9.-]+)(?::([0-9]{1,5}))?(/[a-zA-Z0-9/_-]*)?")
FEATURE_PATHS={"webtransportUrl":"/wt","rtcOfferUrl":"/rtc/offer",
               "h2PingUrl":"/api/ping","h3PingUrl":"/api/ping"}
MAX_RUNTIME=12*3600


def pairs(items):
    result={}
    for k,v in items:
        if k in result:raise ValueError("duplicate JSON key")
        result[k]=v
    return result


def read_file(path,name,maximum,private):
    try:
        fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or
                st.st_mode&(0o077 if private else 0o022)):
                raise ValueError()
            raw=f.read(maximum+1)
        if not 0<len(raw)<=maximum:raise ValueError()
        return raw
    except (OSError,ValueError):
        note=" and accessible only by its owner (chmod 600)" if private else " and not be writable by others"
        raise ValueError(name+" must be a bounded, regular owned file"+note) from None


def read_json(path,name,private):
    raw=read_file(path,name,16*1024,private)
    try:return json.loads(raw,object_pairs_hook=pairs)
    except (ValueError,RecursionError):raise ValueError("invalid "+name+" JSON") from None


def dns(host):
    return isinstance(host,str) and len(host)<=253 and len(host.split("."))>=2 and all(LABEL.fullmatch(x) for x in host.split("."))


def gateway(host):
    if dns(host):return True
    if not isinstance(host,str):return False
    try:return str(ipaddress.ip_address(host))==host
    except ValueError:return False


def nat_port(value):
    return type(value) is int and 1<=value<=65535 and value!=10000


def endpoint(value,expected,path,base=None):
    if base and isinstance(value,str) and value==path:value=base+path
    m=URL.fullmatch(value) if isinstance(value,str) else None
    if not m or len(value)>400 or m[1]!=expected:
        raise ValueError("diagnostic URLs require the exact profile HTTPS hostname")
    port=int(m[2]) if m[2] else 443
    if not nat_port(port) or (m[3] or "/")!=path:
        raise ValueError("unexpected diagnostic URL port or path")
    return "https://"+expected+(f":{port}" if port!=443 else "")+(path if path!="/" else "")


def load(profile_path,public_origin,features_path,requested_port=None,duration=None):
    profile=Path(profile_path).expanduser().absolute()
    settings=Path(features_path).expanduser().absolute()
    p=read_json(profile,"client profile",True)
    if (not isinstance(p,dict) or set(p)!={"version","role","domain","name","gateway","port","token","routes"}
        or type(p["version"]) is not int or p["version"]!=1 or p["role"]!="client"):
        raise ValueError("managed test requires an operator-issued native client profile")
    if (not isinstance(p["name"],str) or not LABEL.fullmatch(p["name"]) or
        not dns(p["domain"]) or not gateway(p["gateway"]) or not nat_port(p["port"]) or
        not isinstance(p["token"],str) or not re.fullmatch(r"[a-f0-9]{64}",p["token"])):
        raise ValueError("invalid client profile identity")
    host=p["name"]+"."+p["domain"]
    if not dns(host):raise ValueError("invalid profile hostname")
    public=endpoint(public_origin,host,"/")
    routes=p["routes"]
    if not isinstance(routes,dict) or set(routes) not in ({"http"},{"http","tcp"}):
        raise ValueError("managed test accepts a native HTTP route and optional TCP bridge, not UDP or other services")
    local=routes["http"].get("target") if isinstance(routes["http"],dict) else None
    if not nat_port(local) or local<1024 or requested_port not in (None,local):
        raise ValueError("managed test origin port must match the profile HTTP target, be at least 1024, and not be 10000")
    server_ports=[p["port"]]
    for key,r in routes.items():
        shapes={"http":{"port","target"},"tcp":{"port","target","wire_port"}}
        if (not isinstance(r,dict) or set(r)!=shapes[key] or r["target"]!=local or
            not all(nat_port(v) for v in r.values())):
            raise ValueError("all issued routes must target the same dedicated loopback test port")
        server_ports.extend(r[k] for k in ("port","wire_port") if k in r)
    if len(set(server_ports))!=len(server_ports):raise ValueError("conflicting client route ports")
    if duration is None:duration=MAX_RUNTIME
    if type(duration) is not int or not 1<=duration<=MAX_RUNTIME:
        raise ValueError("managed test duration must be positive and cannot exceed 12h")
    f=read_json(settings,"diagnostic features",False)
    if not isinstance(f,dict) or set(f)!=set(FEATURE_PATHS)|{"rtcAvailable"} or f["rtcAvailable"] is not True:
        raise ValueError("features JSON must explicitly configure H2, H3, WebTransport and WebRTC")
    features={"rtcAvailable":True}
    for k,path in FEATURE_PATHS.items():
        features[k]=endpoint(f[k],host,path,public)
    if features["h2PingUrl"]==features["h3PingUrl"]:
        raise ValueError("use a distinct same-host H3 discovery URL to verify both HTTP versions")
    credentials={i:read_file(profile.parent/i,label,64*1024,restricted)
                 for i,label,restricted in (("identity.key","client private key",True),
                                            ("identity.pem","client certificate",False),
                                            ("ca.pem","client trusted CA",False))}
    return local,public,features,p,credentials,duration


def snapshot(work,profile,credentials,features):
    # Deno can read only its separately enumerated source, asset and features files.
    # Neither file mutations nor substitutions in the original profile can
    # redirect the already validated client to another local service.
    private=work/"client"
    private.mkdir(mode=0o700)
    for path,blob in credentials.items():(private/path).write_bytes(blob)
    file=private/"profile.json";file.write_text(json.dumps(profile,separators=(",",":")))
    for f in private.iterdir():f.chmod(0o600)
    config=work/"features.json";config.write_text(json.dumps(features,separators=(",",":")))
    config.chmod(0o600)
    return file,config

