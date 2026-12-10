"""Optional, bounded message-mode WebSocket support (not a byte-stream tunnel)."""
import base64
import hashlib
import json
import re
import socket
import threading
import time
from urllib.parse import urlsplit

MAX_MESSAGE = 96 * 1024
MAX_BYTES = 1024 * 1024
MAX_MESSAGES = 256
MAX_FRAMES = 1024
IDLE = 30
LIFETIME = 120
TEARDOWN = 2  # transport only; never extends data admission
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9a-zA-Z-]{1,64}")
PATH = re.compile(r"/(?:[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)?/)*[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)?")
SID = re.compile(r"[0-9a-f]{32}")
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def dependency():
    # Both the optional dependency and its sync protocol API are version-pinned.
    try:
        import websockets
        if websockets.__version__ != "17.4":
            raise ImportError()
    except ImportError:
        raise ValueError("Quick WS requires websockets==17.4 in this Python environment") from None


def path_ok(path):
    return isinstance(path, str) and len(path) <= 160 and (path == "/" or PATH.fullmatch(path)) and not path.startswith(("/v1/", "/.well-known/")) and path != "/v1"


def origin_ok(origin):
    if not isinstance(origin, str) or len(origin) > 200:
        return False
    try:
        u = urlsplit(origin)
        host = u.hostname
        port = u.port
        return bool(u.scheme == "https" and host and re.fullmatch(r"[a-z0-9.-]+",host)
                    and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in host.split("."))
                    and (port is None or 1 <= port <= 65535)
                    and origin == "https://" + host + ((":" + str(port)) if port is not None else ""))
    except ValueError:
        return False


def protocols_valid(items):
    return (isinstance(items, list) and len(items) <= 8 and all(isinstance(x,str) and TOKEN.fullmatch(x) for x in items)
            and len(items) == len(set(items)))


def handshake(h):
    def only(k, required=True):
        a = h.get_all(k, [])
        if len(a)>1 or (required and not a):
            raise ValueError("invalid header count")
        return a[0] if a else None
    if only("Upgrade").lower() != "websocket" or "upgrade" not in [s.strip().lower() for s in only("Connection").split(",")]:
        raise ValueError("not a websocket upgrade")
    if only("Sec-WebSocket-Version") != "13":
        raise ValueError("unsupported version")
    key=only("Sec-WebSocket-Key")
    raw=base64.b64decode(key,validate=True)
    if len(raw)!=16 or base64.b64encode(raw).decode()!=key:
        raise ValueError("invalid handshake key")
    if only("Content-Length",False) not in (None,"0") or h.get("Transfer-Encoding") is not None:
        raise ValueError("upgrade body not supported")
    origin=only("Origin",False)
    subs=only("Sec-WebSocket-Protocol",False)
    offered=[t.strip() for t in subs.split(",")] if subs is not None else []
    if not protocols_valid(offered):
        raise ValueError("invalid subprotocol")
    return key,origin,offered


def accept(key):
    return base64.b64encode(hashlib.sha1((key+GUID).encode("ascii")).digest()).decode()


def packet(op, data):
    return [op,base64.b64encode(data).decode("ascii")]


def unpack(p):
    if not isinstance(p,list) or len(p)!=2 or p[0] not in ("t","b") or not isinstance(p[1],str):
        raise ValueError("invalid WebSocket packet")
    if len(p[1])>4*((MAX_MESSAGE+2)//3): raise ValueError("packet too large")
    data=base64.b64decode(p[1],validate=True)
    if len(data)>MAX_MESSAGE: raise ValueError("packet too large")
    return data.decode("utf-8") if p[0]=="t" else data


def closecode(c):
    return c if type(c) is int and (c in (1000,1001,1002,1003,1007,1008,1009,1010,1011,1012,1013,1014) or 3000<=c<=4999) else 1011


def poll_socket(conn):
    from websockets.exceptions import ConnectionClosed
    try:
        obj=conn.recv(timeout=0)
    except TimeoutError:
        return None
    except ConnectionClosed as err:
        frame=err.rcvd
        return ["c",closecode(int(frame.code) if frame else 1011)]
    return packet("t",obj.encode("utf-8")) if isinstance(obj,str) else packet("b",obj)


def deliver(conn,p):
    if p is None: return
    if isinstance(p,list) and len(p)==2 and p[0]=="c":
        conn.close(closecode(p[1]))
    else:
        conn.send(unpack(p))


class DeadlineReached(ValueError):
    pass


class Budget:
    def __init__(self):
        self.start=self.last=time.monotonic()
        self.count=self.size=0
    def until(self):
        return min(self.start+LIFETIME,self.last+IDLE)
    def alive(self):
        return self.until() > time.monotonic()
    def add(self,p):
        if p is None or (isinstance(p,list) and p and p[0]=="c"):return
        now=time.monotonic()
        if now>=self.until():raise DeadlineReached("WebSocket data deadline reached")
        value=unpack(p)
        self.size+=len(value.encode("utf-8")) if isinstance(value,str) else len(value)
        self.count+=1
        self.last=now
        if self.size>MAX_BYTES or self.count>MAX_MESSAGES:
            raise ValueError("connection budget reached")


class Watch:
    """Interrupt a blocked socket write even when the peer stops reading."""
    def __init__(self,sock,budget):
        self.done=threading.Event()
        def guard():
            while True:
                now=time.monotonic()
                wait=budget.until()+TEARDOWN-now
                if self.done.wait(max(0,wait)):return
                if budget.until()+TEARDOWN<=time.monotonic():
                    try:sock.shutdown(socket.SHUT_RDWR)
                    except OSError:pass
                    return
        threading.Thread(target=guard,daemon=True).start()
    def stop(self):
        self.done.set()


def guarded(base):
    class Limited(base):
        frame_count=0
        def process_event(self,event):
            from websockets.frames import Frame
            if isinstance(event,Frame):
                self.frame_count+=1
                if self.frame_count>MAX_FRAMES:
                    self.socket.shutdown(socket.SHUT_RDWR)
                    raise OSError("WebSocket frame limit reached")
            super().process_event(event)
    return Limited


def visitor_socket(handler):
    from websockets.protocol import Protocol,Side
    from websockets.sync.connection import Connection
    handler.connection.setblocking(True)
    return guarded(Connection)(handler.connection,Protocol(Side.SERVER,max_size=MAX_MESSAGE),
                         ping_interval=None,close_timeout=.75,max_queue=4)


class OriginSession:
    """A single RFC 6455 origin connection per authenticated client loop."""
    def __init__(self,local,path,origin,guest):
        self.local=local
        self.path=path
        self.origin=origin
        self.guest=guest
        self.conn=self.sid=self.budget=self.watch=None
    def finish(self,code=1000):
        if self.conn:
            try:self.conn.close(code)
            except OSError:pass
            finally:
                if self.watch:self.watch.stop()
        self.conn=self.sid=self.budget=self.watch=None
    def maintain(self):
        if self.conn and self.budget.until()+TEARDOWN<=time.monotonic():self.finish(1001)
    def request(self,msg):
        from websockets.exceptions import WebSocketException
        from websockets.client import ClientProtocol
        from websockets.sync.client import ClientConnection
        from websockets.uri import parse_uri
        sid=msg.get("sid")
        if not isinstance(sid,str) or not SID.fullmatch(sid) or not path_ok(self.path):
            raise ValueError("invalid WS job")
        verb=msg["ws"]
        if verb=="open":
            if set(msg)!={"id","sid","ws","path","origin","protocols"}:raise ValueError("invalid opening job")
            target=msg["path"]
            if (not isinstance(target,str) or target.partition("?")[0]!=self.path or not re.fullmatch(r"/[!-~]{0,4095}",target)
                or "#" in target or "\\" in target or not 1<=self.local<=65535 or self.local==10000):
                raise ValueError("invalid local target")
            org,subs=msg["origin"],msg["protocols"]
            if (org is not None and org not in (self.guest,self.origin)) or not protocols_valid(subs):
                raise ValueError("unapproved origin or subprotocol")
            self.finish()
            # Use a single protocol handshake on a pinned socket. The high-level
            # websockets.connect() may follow redirects and open another dial.
            uri=parse_uri(f"ws://localhost:{self.local}"+target)
            protocol=ClientProtocol(uri,origin=org,subprotocols=subs or None,max_size=MAX_MESSAGE)
            sock=socket.create_connection(("127.0.0.1",self.local),timeout=2)
            # The dial deadline is separate from the opening handshake / data idle.
            sock.settimeout(None)
            conn=None
            try:
                conn=guarded(ClientConnection)(sock,protocol,ping_interval=None,
                                               close_timeout=.75,max_queue=4)
                conn.handshake(user_agent_header=None,timeout=2)
            except BaseException:
                if conn:conn.close_socket()
                else:sock.close()
                raise
            self.conn=conn
            self.sid=sid
            self.budget=Budget()
            self.watch=Watch(self.conn.socket,self.budget)
            return {"protocol":self.conn.subprotocol}
        if sid!=self.sid or self.conn is None: raise ValueError("no such local WS session")
        if verb=="end" and set(msg)=={"id","sid","ws","code"}:
            self.finish(closecode(msg["code"]))
            return {}
        if verb!="tick" or set(msg)!={"id","sid","ws","input"}:raise ValueError("invalid WS job")
        try:
            if not self.budget.alive():raise DeadlineReached("expired WS session")
            p=msg["input"]
            self.budget.add(p)
            deliver(self.conn,p)
            out=poll_socket(self.conn)
            self.budget.add(out)
            return {"output":out}
        except DeadlineReached:
            self.finish(1001)
            return {"output":["c",1001]}
        except (ValueError,WebSocketException,OSError):
            self.finish()
            raise


def job_reply(session,msg):
    result,status={},502
    if session and isinstance(msg.get("id"),str) and SID.fullmatch(msg["id"]):
        try:
            result=session.request(msg);status=200
        except (ValueError,OSError,TimeoutError):
            pass
        except Exception as e:
            from websockets.exceptions import WebSocketException
            if not isinstance(e,WebSocketException):raise
    data=json.dumps(result,separators=(",",":")).encode()
    return json.dumps({"id":msg.get("id"),"status":status,"type":"application/json",
                       "body":base64.b64encode(data).decode()},separators=(",",":")).encode()
