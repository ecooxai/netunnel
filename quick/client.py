#!/usr/bin/env python3
"""Enroll and publish one loopback HTTP application in the Netunnel quick lab."""
import argparse
import base64
import http.client
import json
import re
import socket
import ssl
import sys
import time
import websocket_mode as ws
from relay import (ASSIGNMENT,CREDENTIAL,ENROLL,JOB_ID,LOOP,MAX_JSON,MAX_REQ,MAX_RESP,
                   MIME,SAFE_PATH,TTL,ZONE,payload)
from staging import (CLOSE_POLL,LEGACY_DURATION,MAX_EXPLICIT_DURATION,MAX_STAGE_TTL,
                     STAGE_CONTROL,STAGE_OWNER,STAGE_PORT,STAGE_ZONE,valid_slug)

def port(value):
    n=int(value)
    if n==10000 or not 1<=n<=65535:
        raise argparse.ArgumentTypeError("invalid or reserved port")
    return n

class LoopbackTLS(http.client.HTTPSConnection):
    """A lab-only transport: dial pinned loopback but verify the logical DNS name."""
    def __init__(self,host,port,ca):
        super().__init__(host,STAGE_PORT,timeout=5,context=ssl.create_default_context(cafile=ca))
        self.lab_port=port
    def connect(self):
        raw=socket.create_connection((LOOP,self.lab_port),self.timeout)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:raw.close();raise

class Control:
    def __init__(self,port=None,*,stage=False,lab_port=None,lab_ca=None):
        if stage:
            if port is not None:raise ValueError("cannot override the fixed HTTPS staging port")
            if bool(lab_port)!=bool(lab_ca):raise ValueError("loopback tests need port and local CA together")
            self.zone=STAGE_ZONE
            self.host=STAGE_CONTROL
            self.port=STAGE_PORT
            self.scheme="https"
            self.conn=(LoopbackTLS(self.host,lab_port,lab_ca) if lab_port else
                       http.client.HTTPSConnection(self.host,self.port,timeout=5,
                                                   context=ssl.create_default_context()))
        else:
            if lab_port or lab_ca:raise ValueError("invalid use of private lab transport")
            self.zone=ZONE
            self.host=ENROLL
            self.port=18482 if port is None else port
            self.scheme="http"
            self.conn=http.client.HTTPConnection(LOOP,self.port,timeout=5)
    def close(self):self.conn.close()
    def rpc(self,operation,body=b"",route=None,token=None):
        if operation not in ("enroll","poll","reply"):raise ValueError("unsupported command")
        headers={"Host":f"{self.host}:{self.port}","Content-Type":"application/json"}
        if route:headers["X-Quick-Route"]=route
        if token:headers["Authorization"]="Bearer "+token
        owner=getattr(self,"owner_token",None)
        if operation=="enroll" and owner:headers[STAGE_OWNER]=owner
        self.conn.request("POST","/v1/"+operation,body,headers)
        result=self.conn.getresponse()
        if 300<=result.status<=399:
            # Do not read Location or forward bearer credentials to another URL.
            self.close()
            raise ValueError("control redirects are not allowed")
        raw=result.read(MAX_JSON+1)
        if len(raw)>MAX_JSON:self.close();raise ValueError("relay response exceeds limit")
        return result.status,raw
    def end_lease(self,route,token):
        st,_=self.rpc("poll",CLOSE_POLL,route,token)
        return st in (204,401,410)
    def enrollment(self,local_port=None,nickname=None,duration=LEGACY_DURATION,replace=None):
        data={}
        if local_port is not None:data["port"]=local_port
        if nickname is not None:data["name"]=nickname
        if duration is not LEGACY_DURATION:data["duration_seconds"]=duration
        if replace is not None:data["replace"]=replace
        fixture=getattr(self,"fixture",None)
        if fixture is not None:data["fixture"]=fixture
        if getattr(self,"ws_path",None) is not None:data["ws_path"]=self.ws_path
        if getattr(self,"ws_origin",None) is not None:data["ws_origin"]=self.ws_origin
        st,raw=self.rpc("enroll",json.dumps(data,separators=(",",":")).encode())
        if st==409:
            try:capacity=json.loads(raw)
            except ValueError:raise EnrollmentDeclined("invalid relay capacity reply") from None
            if not isinstance(capacity,dict):raise EnrollmentDeclined("invalid relay capacity reply")
            if capacity.get("error")=="active-limit":
                opts=capacity.get("choices")
                offer=capacity.get("offer")
                if (not isinstance(opts,list) or len(opts)>15
                    or any(not isinstance(x,dict) or set(x)!={"name","id"}
                           or not isinstance(x["name"],str) or not ASSIGNMENT.fullmatch(x["name"])
                           or not isinstance(x["id"],str) or not JOB_ID.fullmatch(x["id"]) for x in opts)
                    or len({x["id"] for x in opts})!=len(opts)
                    or (opts and (not isinstance(offer,str) or not JOB_ID.fullmatch(offer)))
                    or (not opts and offer is not None)):
                    raise EnrollmentDeclined("invalid relay capacity reply")
                raise ActiveLimit(opts,offer)
            if capacity.get("error")=="selection-unavailable":
                raise EnrollmentDeclined("That tunnel selection expired or is unavailable. Nothing was stopped.")
            if capacity.get("error")=="replacement-budget-unavailable":
                raise EnrollmentDeclined("No replacement certificate or name budget is available. Nothing was stopped.")
            raise EnrollmentDeclined("Relay did not approve a replacement.")
        if st==400 and "ws_path" in data:
            raise EnrollmentDeclined("Quick WebSocket enrollment rejected; upgrade the broker and enable its WebSocket dependency.")
        if st==400 and fixture is not None:
            raise EnrollmentDeclined("This relay does not support the isolated browser test profile. Upgrade it or run netunnel test locally.")
        if st==400 and duration is not LEGACY_DURATION:
            raise ValueError("relay rejected the duration request (HTTP 400); upgrade older brokers before using connected or timed tunnels")
        if st!=201:raise ValueError(f"enrollment rejected (HTTP {st})")
        pinfo=json.loads(raw)
        if not isinstance(pinfo,dict) or set(pinfo)!={"route","token","ttl_seconds","url"}:
            raise ValueError("malformed enrollment")
        route,token,ttl=pinfo["route"],pinfo["token"],pinfo["ttl_seconds"]
        if not isinstance(route,str) or not ASSIGNMENT.fullmatch(route) or not isinstance(token,str) or not CREDENTIAL.fullmatch(token):
            raise ValueError("invalid enrollment response")
        if duration is LEGACY_DURATION:
            if type(ttl) is not int or not 1<=ttl<=(MAX_STAGE_TTL if self.scheme=="https" else TTL):
                raise ValueError("invalid legacy lease duration")
        elif duration is None:
            if ttl is not None:raise ValueError("relay did not grant a connected-only lease")
        elif type(ttl) is not int or not 1<=ttl<=MAX_EXPLICIT_DURATION or ttl!=duration:
            raise ValueError("relay did not grant the requested duration")
        if nickname is not None:
            named="qt-"+nickname
            if not valid_slug(nickname) or (route!=named and not re.fullmatch(re.escape(named)+r"-(?:[2-9]|[1-9][0-9]+)",route)):
                raise ValueError("unexpected allocated name")
        elif local_port is not None and not re.fullmatch(rf"qt-{local_port}-[0-9a-f]{{24}}",route):
            raise ValueError("unexpected random allocation label")
        exact=f"{self.scheme}://{route}.{self.zone}:{self.port}/"
        if pinfo["url"]!=exact:raise ValueError("unexpected visitor URL in enrollment")
        return route,token,ttl,exact

def rpc(server,path,body=b"",route=None,token=None):
    control=Control(server)
    try:return control.rpc(path,body,route,token)
    finally:control.close()

def ask_origin(local,msg):
    if not 1<=local<=65535 or local==10000:raise ValueError("invalid or reserved origin port")
    if not isinstance(msg,dict) or set(msg)!={"id","path","method","type","body"}:
        raise ValueError("malformed job")
    if not isinstance(msg["id"],str) or not JOB_ID.fullmatch(msg["id"]):
        raise ValueError("malformed job ID")
    target,method,content=msg["path"],msg["method"],msg["type"]
    if not isinstance(target,str) or not SAFE_PATH.fullmatch(target) or "#" in target or "\\" in target:
        raise ValueError("not an origin-form path")
    if method not in ("GET","HEAD","POST") or not isinstance(content,str) or (content and not MIME.fullmatch(content)):
        raise ValueError("unsupported request")
    body=payload(msg["body"],MAX_REQ)
    if body and method!="POST":raise ValueError("unexpected request body")
    conn=http.client.HTTPConnection(LOOP,local,timeout=2)
    headers={"Host":f"localhost:{local}"}
    if content:headers["Content-Type"]=content
    try:
        conn.request(method,target,body if method=="POST" else None,headers)
        result=conn.getresponse()
        st=result.status
        if not (200<=st<=299 or 400<=st<=599):
            raise ValueError("redirects, upgrades, and informational replies are not relayed")
        content=result.getheader("Content-Type","application/octet-stream")
        if not MIME.fullmatch(content):
            content="application/octet-stream"
        if result.getheader("Content-Encoding") not in (None,"identity"):
            raise ValueError("encoded replies are not relayed")
        if result.length is not None and result.length>MAX_RESP:
            raise ValueError("origin reply exceeds limit")
        raw=result.read(MAX_RESP+1)
        if len(raw)>MAX_RESP:raise ValueError("origin reply exceeds limit")
    except (OSError,ValueError,http.client.HTTPException):
        st,content,raw=502,"text/plain",b"origin not reachable or response unsupported\n"
    finally:conn.close()
    return json.dumps({"id":msg["id"],"status":st,"type":content,
                       "body":base64.b64encode(raw).decode()},
                      separators=(",",":")).encode()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server-port",type=port,help="custom loopback lab port")
    p.add_argument("--staging-https",action="store_true",help="connect to fixed HTTPS staging endpoint")
    p.add_argument("--local-port",type=port,required=True)
    a=p.parse_args()
    if a.staging_https and a.server_port is not None:p.error("cannot override the fixed HTTPS staging endpoint")
    ctl=Control(a.server_port,stage=a.staging_https)
    if not a.staging_https and ctl.port==a.local_port:p.error("origin and enrollment ports must differ")
    if a.staging_https:
        print(f"Publishing only 127.0.0.1:{a.local_port}; anyone with the temporary HTTPS link can visit.",
              file=sys.stderr,flush=True)
    try:run(ctl,a.local_port)
    except (ValueError,OSError,http.client.HTTPException) as exc:p.error(str(exc))
    finally:ctl.close()

def run(ctl,local):
    route,token,ttl,url=ctl.enrollment(local_port=local if ctl.scheme=="https" else None)
    kind="HTTPS staging" if ctl.scheme=="https" else "local lab"
    print(f"{url} ({kind}; expires in {ttl}s)",flush=True)
    forward(ctl,local,route,token,ttl)

class EnrollmentDeclined(ValueError):
    """A deliberate terminal decision about enrollment."""

class ActiveLimit(EnrollmentDeclined):
    def __init__(self,options,offer):
        self.options=options
        self.offer=offer
        super().__init__("Running tunnel limit reached")

class LeaseRevoked(ValueError):
    """An existing owner intentionally stopped this lease."""

class LeaseGone(ValueError):
    """Server confirms that this lease no longer exists."""

def forward(ctl,local,route,token,ttl,stop_event=None,*,absolute_deadline=None,
            reconnect=False,on_poll=None):
    deadline=(absolute_deadline if absolute_deadline is not None else
              (None if ttl is None else time.monotonic()+ttl))
    def forbidden(operation):
        # A 401 near the expected expiry is normal; much earlier means
        # the credential or its route header did not survive the control path.
        # Preserve that distinction for the owner instead of silently dropping
        # the poller and reporting a misleading guest readiness timeout.
        if deadline is None or time.monotonic()<deadline-min(1.0,ttl/10):
            raise ValueError(f"relay rejected the active tunnel during {operation} (HTTP 401); check control routing and headers")
    session=None
    if getattr(ctl,"ws_path",None):
        session=ws.OriginSession(local,ctl.ws_path,getattr(ctl,"ws_origin",None),f"https://{route}.{ctl.zone}:{ctl.port}")
    try:
        while (deadline is None or time.monotonic()<deadline) and (stop_event is None or not stop_event.is_set()):
            if session:session.maintain()
            st,raw=ctl.rpc("poll",route=route,token=token)
            if st==401:forbidden("poll");return
            if st==410:
                if reconnect:raise LeaseGone("relay no longer holds this tunnel (HTTP 410)")
                return
            if st==423:raise LeaseRevoked("Tunnel intentionally stopped by its owner. It will not reopen.")
            if st==204:
                if on_poll:on_poll()
                time.sleep(.15);continue
            if st!=200:raise ValueError(f"relay poll failed (HTTP {st})")
            msg=json.loads(raw)
            replay_ws=isinstance(msg,dict) and "ws" in msg
            reply=ws.job_reply(session,msg) if replay_ws else ask_origin(local,msg)
            st,_=ctl.rpc("reply",reply,route,token)
            if st==401:forbidden("reply");return
            if st==410:
                if reconnect:raise LeaseGone("relay no longer holds this tunnel (HTTP 410)")
                return
            if st==423:raise LeaseRevoked("Tunnel intentionally stopped by its owner. It will not reopen.")
            if st not in (204,409):raise ValueError(f"relay reply failed (HTTP {st})")
            if on_poll:on_poll()
    finally:
        if session:session.finish()

if __name__=="__main__":
    try:main()
    except KeyboardInterrupt:pass
