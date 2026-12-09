"""Private exact-name Caddy permission gate for the loopback Quick lab."""
import contextlib
import http.server
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
import time
from staging import QUICK_ROUTE

LOOP="127.0.0.1"
FRESH_SECONDS=120
HOUR=3600
DAY=86400
PER_HOUR=2
PER_DAY=4
ALLOC_PER_HOUR=8
ALLOC_PER_DAY=24
LABEL=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ROUTE=QUICK_ROUTE

def validated_zone(name):
    if (len(name)>217 or "." not in name or name.endswith(".localhost") or name=="localhost"
        or any(not LABEL.fullmatch(part) for part in name.split("."))):
        raise ValueError("ask zone needs explicit lowercase DNS suffix, without wildcard, port or trailing dot")
    return name

class Ledger:
    """One durable row per assigned origin, never recycled. No secret/visitor data."""
    def __init__(self,filename):
        raw=Path(filename).expanduser().absolute()
        folder=raw.parent.resolve(strict=True)
        info=folder.stat()
        if info.st_uid!=os.getuid() or info.st_mode & 0o077:
            raise ValueError("ask database directory must be owned and private (0700)")
        self.dbpath=folder/raw.name
        flags=os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
        fd=os.open(self.dbpath,flags,0o600)
        try:
            f=os.fstat(fd)
            if f.st_uid!=os.getuid() or f.st_mode & 0o077 or not stat.S_ISREG(f.st_mode):
                raise ValueError("ask database must be an owner-only regular file")
        finally:os.close(fd)
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("CREATE TABLE IF NOT EXISTS names (label TEXT PRIMARY KEY, approved INTEGER, reserved_at INTEGER)")
            if not any(row[1]=="reserved_at" for row in conn.execute("PRAGMA table_info(names)")):
                conn.execute("ALTER TABLE names ADD COLUMN reserved_at INTEGER")
            conn.execute("CREATE INDEX IF NOT EXISTS approval_time ON names(approved)")
            conn.execute("CREATE INDEX IF NOT EXISTS allocation_time ON names(reserved_at)")
            conn.execute("CREATE TABLE IF NOT EXISTS families (stem TEXT PRIMARY KEY, serial INTEGER NOT NULL)")
    @contextlib.contextmanager
    def connection(self):
        conn=sqlite3.connect(str(self.dbpath),timeout=.25)
        try:
            with conn:yield conn
        finally:conn.close()
    def reserve(self,label):
        with self.connection() as conn:
            return conn.execute("INSERT OR IGNORE INTO names(label) VALUES (?)",(label,)).rowcount==1
    def allocate(self,*,stems=None,named=None,now=None):
        """Serialize quota and name consumption in one durable transaction."""
        now=int(time.time()) if now is None else now
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for window,budget in ((HOUR,ALLOC_PER_HOUR),(DAY,ALLOC_PER_DAY)):
                used,=conn.execute("SELECT count(*) FROM names WHERE reserved_at>?",(now-window,)).fetchone()
                if used>=budget:return None
            if named:
                saved=conn.execute("SELECT serial FROM families WHERE stem=?",(named,)).fetchone()
                start=saved[0] if saved else 1
                candidates=((named if i==1 else f"{named}-{i}",i) for i in range(start,start+256))
            else:candidates=((label,0) for label in stems)
            for label,serial in candidates:
                if not re.fullmatch(ROUTE,label):return None
                if conn.execute("INSERT OR IGNORE INTO names(label,reserved_at) VALUES (?,?)",
                                (label,now)).rowcount:
                    if named:
                        conn.execute("INSERT INTO families(stem,serial) VALUES (?,?) "
                                     "ON CONFLICT(stem) DO UPDATE SET serial=excluded.serial",(named,serial+1))
                    return label
            return None
    def authorize(self,label,now=None,allow_new=True):
        now=int(time.time()) if now is None else now
        with self.connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row=conn.execute("SELECT approved FROM names WHERE label=?",(label,)).fetchone()
            if row is None:return False
            if row[0] is not None:return True
            if not allow_new:return False
            for window,budget in ((HOUR,PER_HOUR),(DAY,PER_DAY)):
                used,=conn.execute("SELECT count(*) FROM names WHERE approved>?",(now-window,)).fetchone()
                if used>=budget:return False
            return conn.execute("UPDATE names SET approved=? WHERE label=? AND approved IS NULL",
                                (now,label)).rowcount==1

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    server_version="QuickAsk"
    sys_version=""
    def setup(self):
        self.request.settimeout(1)
        super().setup()
    def log_message(self,*args): pass
    def respond(self,code):
        self.send_response(code)
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length","0")
        self.end_headers()
    def do_GET(self):
        try:
            match=self.server.expected.fullmatch(self.path)
            if (self.client_address[0]!=LOOP or match is None
                or self.headers.get_all("Host",[])!=[f"{LOOP}:{self.server.server_port}"]
                or self.headers.get_all("Content-Length",[]) not in ([],["0"])
                or self.headers.get("Transfer-Encoding") is not None):
                self.respond(403);return
            if self.headers.get("Origin") is not None:
                self.respond(403);return
            label=match.group(1)
            relay=self.server.relay
            with relay.lock:
                now=relay.clock()
                relay.cleanup(now)
                lease=relay.leases.get(label)
                fresh=bool(lease and now-lease.started<FRESH_SECONDS)
                allowed=bool(lease and (fresh or lease.online)
                             and relay.ledger.authorize(label,allow_new=fresh))
            self.respond(204 if allowed else 403)
        except sqlite3.Error:
            # Any store failure cancels issuance. Caddy sees non-2xx.
            self.respond(503)
        except (OSError,TimeoutError):
            pass

class Ask(http.server.ThreadingHTTPServer):
    request_queue_size=8
    daemon_threads=True
    def __init__(self,port,relay,zone):
        if not 0<=port<=65535 or port in (10000,relay.server_port):
            raise ValueError("ask port must be unreserved and distinct from relay")
        if relay.ledger is None:raise ValueError("certificate approvals require a durable ledger")
        self.relay=relay
        self.expected=re.compile(r"/allow\?domain=("+ROUTE+r")\."+re.escape(validated_zone(zone)))
        self.slots=threading.BoundedSemaphore(8)
        super().__init__((LOOP,port),Handler)
    def process_request(self,request,peer):
        if not self.slots.acquire(blocking=False):
            request.close();return
        try:super().process_request(request,peer)
        except BaseException:
            self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()
