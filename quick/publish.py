"""Command-line front end for a user-selected, normally verified Quick HTTPS relay."""
import argparse
import contextlib
import http.client
import ipaddress
import math
import os
import re
import secrets
import socket
import ssl
import sys
import time
import websocket_mode as ws

from client import ActiveLimit,Control,EnrollmentDeclined,LeaseGone,LeaseRevoked,forward,port
from owner import for_relay,selection
from staging import MAX_EXPLICIT_DURATION,READY_PATH,STAGE_CONTROLS,STAGE_PORT,STAGE_ZONE,valid_slug

DURATION=re.compile(r"([1-9][0-9]{0,5})(s|sec|m|min|h|hr)")
def seconds(text):
    m=DURATION.fullmatch(text)
    if not m:raise argparse.ArgumentTypeError("time must look like 1min or 1h (positive integer with unit)")
    multiplier={"s":1,"sec":1,"m":60,"min":60,"h":3600,"hr":3600}[m[2]]
    value=int(m[1])*multiplier
    if value>MAX_EXPLICIT_DURATION:raise argparse.ArgumentTypeError("time cannot exceed 24h")
    return value

DNS_LABEL=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
def dns(host):
    if not isinstance(host,str) or len(host)>253 or len(host.split("."))<2 or not all(DNS_LABEL.fullmatch(x) for x in host.split(".")):
        raise ValueError("use a fully qualified ASCII hostname")
    return host

def address(value,tls_name=None):
    # Split without accepting URL schemes, credentials, paths, query or fragments.
    m=re.fullmatch(r"(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?",value)
    if not m:raise ValueError("server must be a DNS hostname or IP[:port], not a URL")
    original=m[1]; external=int(m[2]) if m[2] else STAGE_PORT
    if not 1<=external<=65535:raise ValueError("invalid relay port")
    candidate=original.removeprefix("[").removesuffix("]")
    try:fixed=str(ipaddress.ip_address(candidate))
    except ValueError:
        if tls_name is not None:raise ValueError("--tls-name is for IP dialing only")
        fixed=None
    if fixed is not None and tls_name is None:
        raise ValueError("IP dialing requires --tls-name with the relay certificate's DNS name")
    host=dns(tls_name if fixed is not None else candidate.lower())
    zone=STAGE_ZONE if host in STAGE_CONTROLS else host
    return fixed,host,zone,external

def tls_context():
    ctx=ssl.create_default_context()
    ctx.hostname_checks_common_name=False
    return ctx

class NumericTLS(http.client.HTTPSConnection):
    def __init__(self,numeric,host,port):
        super().__init__(host,port,timeout=5,context=tls_context())
        self.numeric=numeric
    def connect(self):
        raw=socket.create_connection((self.numeric,self.port),self.timeout)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:raw.close();raise

class Public(Control):
    def __init__(self,endpoint,tls_name=None):
        fixed,self.host,self.zone,self.port=address(endpoint,tls_name)
        self.scheme="https"
        self.conn=NumericTLS(fixed,self.host,self.port) if fixed else http.client.HTTPSConnection(
            self.host,self.port,timeout=5,context=tls_context())

def ready(host,edge_port):
    conn=http.client.HTTPSConnection(host,edge_port,timeout=3,context=tls_context())
    try:
        conn.request("GET",READY_PATH,headers={"Host":f"{host}:{edge_port}"})
        result=conn.getresponse()
        return result.status==200 and result.read(64)==b"netunnel-quick-ready\n"
    except (ssl.SSLError,OSError,http.client.HTTPException):return False
    finally:conn.close()

RETRY_SECONDS=5.0

def supervise(ctl,local,nickname,duration,*,clock=time.monotonic,sleep=time.sleep,
              drive=forward,probe=ready,announce=None,report=None,on_close=None,
              one_enrollment=False,choose=None):
    """Hold a lease across broken control connections; replace only on confirmed 410."""
    if announce is None:announce=lambda url:print(url,flush=True)
    if report is None:report=lambda detail:print(detail,file=sys.stderr,flush=True)
    deadline=None
    active=None
    attempted=False
    announced=None
    try:
        while deadline is None or clock()<deadline:
            detail=None
            try:
                if active is None:
                    if one_enrollment and attempted:
                        report("Single-enrollment test mode: already attempted enrollment; not resubmitting.")
                        return 1
                    offered=duration if deadline is None else math.floor(deadline-clock())
                    if offered is not None and offered<=0:
                        if deadline is not None:sleep(max(0,deadline-clock()))
                        break
                    enrolling_at=clock()
                    attempted=True
                    try:active=ctl.enrollment(local_port=local,nickname=nickname,duration=offered)
                    except ActiveLimit as capacity:
                        if one_enrollment or choose is None:
                            report("Tunnel limit reached; not replacing a running tunnel.")
                            return 1
                        selected=choose(capacity.options,capacity.offer)
                        if selected is None:return 1
                        try:active=ctl.enrollment(local_port=local,nickname=nickname,duration=offered,replace=selected)
                        except (ValueError,OSError,http.client.HTTPException) as exc:
                            report(f"{exc} The replacement was not retried.")
                            return 1
                    # The broker starts its timer at registration; the start
                    # of the successful request is a conservative client-side
                    # upper bound that never extends that first reservation.
                    if duration is not None and deadline is None:deadline=enrolling_at+duration
                route,token,ttl,url=active
                probe_until=clock()+40
                next_probe=clock()
                def confirm():
                    nonlocal announced,next_probe
                    if url==announced:return
                    now=clock()
                    if now>=probe_until:
                        raise ValueError("guest HTTPS is not ready yet; check relay DNS, certificate and grant quota")
                    if now<next_probe:return
                    next_probe=now+.5
                    if probe(route+"."+ctl.zone,ctl.port) and (deadline is None or clock()<deadline):
                        announce(url)
                        announced=url
                drive(ctl,local,route,token,ttl,absolute_deadline=deadline,
                      reconnect=True,on_poll=confirm)
                if deadline is not None and clock()>=deadline:
                    if not announced:report("Requested time elapsed before a verified guest URL became ready.")
                    break
                detail="Control polling ended unexpectedly"
            except LeaseRevoked as exc:
                active=None
                report(str(exc))
                return 1
            except EnrollmentDeclined as exc:
                report(str(exc))
                return 1
            except LeaseGone as exc:
                active=None
                if one_enrollment:
                    report(f"{exc}. Single-enrollment test mode: not requesting a new URL.")
                    return 1
                detail=f"{exc}; will request a new URL"
            except (ValueError,OSError,http.client.HTTPException) as exc:
                if one_enrollment and active is None:
                    report(f"{exc}. Single-enrollment test mode: not resubmitting enrollment.")
                    return 1
                detail=str(exc)
            if detail is not None:
                ctl.close()
                delay=RETRY_SECONDS if deadline is None else min(RETRY_SECONDS,max(0,deadline-clock()))
                if delay<=0:break
                if delay<RETRY_SECONDS:
                    report(f"{detail}. Duration ends before another five-second retry.")
                    sleep(delay)
                    break
                report(f"{detail}. Retrying in 5 seconds.")
                sleep(delay)
    finally:
        ctl.close()
        if active is not None and on_close is not None:
            on_close(active[0],active[1])
    return 0

def main(argv=None):
    p=argparse.ArgumentParser(prog="netunnel",description="Publish one local port using a Quick HTTPS relay.")
    p.add_argument("-s","--server",required=True,help="relay DNS name[:port], or IP with --tls-name (default port 10443)")
    p.add_argument("-n","--name",help="optional 1..20 character lowercase slug; prefix and collision suffix are allocated")
    p.add_argument("-p","--port",required=True,type=port,help="local loopback HTTP port, never port 10000")
    p.add_argument("-t","--time",type=seconds,help="optional fixed duration, e.g. 1h or 1min (default: while connected)")
    p.add_argument("--tls-name",help="explicit DNS SAN to verify when dialing a relay IP literal")
    p.add_argument("--synthetic-http-test",action="store_true",help=argparse.SUPPRESS)
    p.add_argument("--ws-path",help="enable bounded WebSockets on one exact local endpoint, e.g. /ws")
    p.add_argument("--ws-origin",help="also permit this exact HTTPS browser origin for the WS path")
    a=p.parse_args(argv)
    if a.ws_path:
        if not ws.path_ok(a.ws_path) or a.synthetic_http_test:p.error("invalid WebSocket path or mode")
        try:ws.dependency()
        except ValueError as exc:p.error(str(exc))
    if a.ws_origin is not None and (not a.ws_path or not ws.origin_ok(a.ws_origin)):
        p.error("--ws-origin requires --ws-path and a single exact HTTPS origin")
    if a.name is not None and not valid_slug(a.name):p.error("name must be an unreserved lowercase DNS slug, without the qt- prefix")
    try:
        ctl=Public(a.server,a.tls_name)
        ctl.owner_token=for_relay(ctl.host,ctl.port)
        ctl.ws_path=a.ws_path;ctl.ws_origin=a.ws_origin
        if a.synthetic_http_test:
            from fixture_policy import PROFILE
            ctl.fixture=PROFILE
    except (ValueError,OSError,http.client.HTTPException) as exc:p.error(str(exc))
    print(f"Publishing only 127.0.0.1:{a.port}; anyone with the temporary HTTPS link can visit.",
          file=sys.stderr,flush=True)
    def end_lease(route,token):
        # A failed close falls back to authenticated heartbeat expiry.
        with contextlib.suppress(OSError,ValueError,http.client.HTTPException):
            end=Public(a.server,a.tls_name)
            try:
                end.conn.timeout=2
                end.end_lease(route,token)
            finally:end.close()
    # Internal smoke runners can consume at most one grant, even if the
    # first enrollment reply is lost after the broker committed the name.
    one_enrollment=os.environ.get("NETUNNEL_QUICK_NO_REENROLL")=="1"
    try:return supervise(ctl,a.port,a.name,a.time,on_close=end_lease,
                         one_enrollment=one_enrollment,
                         choose=lambda choices,offer:selection(choices,offer,sys.stdin,sys.stderr))
    except KeyboardInterrupt:return 0

if __name__=="__main__":sys.exit(main())
