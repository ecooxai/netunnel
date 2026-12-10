"""Supervise the full Deno dashboard in loopback or managed mode."""
import contextlib
import errno
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parent.parent
DEMO=ROOT/"demo"
LOOP="127.0.0.1"

def substitute(text,old,new):
    if text.count(old)!=1:
        raise ValueError("full dashboard source changed; re-audit the isolated loopback projection")
    return text.replace(old,new)

def stage(work,public_origin=None):
    runtime=work/"origin"
    public=work/"public"
    cache=work/"cache"
    for folder in (runtime,public,cache):folder.mkdir(mode=0o700)
    try:
        origin=(DEMO/"origin"/"main.ts").read_text()
        app=(DEMO/"public"/"app.js").read_text()
        page=(DEMO/"public"/"index.html").read_text()
        css=(DEMO/"public"/"style.css").read_bytes()
    except FileNotFoundError:
        raise ValueError("full dashboard assets are missing; use a checkout with demo/origin and demo/public") from None

    if public_origin is None:
        origin=substitute(origin,
            'if (external.protocol!=="https:" || external.href!==external.origin+"/") throw Error("expected exact HTTPS origin");',
            'if (external.origin!=="http://127.0.0.1:"+port || external.href!==external.origin+"/") throw Error("expected exact loopback HTTP origin");')
        origin=substitute(origin,
            'const remote=info.remoteAddr.hostname; // Never trust forwarded addresses for budgets; one tunnel shares the conservative quota.',
            'const remote=info.remoteAddr.hostname;\n  if (remote!=="127.0.0.1" || req.headers.get("host")!==external.host) return response("invalid loopback authority",421);')
        origin=substitute(origin,
            '  if(path==="/api/ping"&&get)return json({ok:true,target});',
            '  if(path==="/api/ping"&&get)return json({ok:true,target});\n'
            '  if(path==="/api/edge-ping"&&get){const probe=new URL(req.url).searchParams.get("probe");'
            'return probe&&/^[a-zA-Z0-9_.-]{1,120}$/.test(probe)?json({ok:true,probe}):response("Invalid probe",400);}')
        origin=substitute(origin,
            'external.origin.replace(/^https:/,"wss:")',
            'external.origin.replace(/^http:/,"ws:")')

        # Use the public dashboard's actual checks and never classify loopback HTTP as H2/Ruby/relay.
        app=substitute(app,"Browser ↔ relay","Browser ↔ local origin")
        app=substitute(app,"HTTPS round trip · measured here","Local HTTP round trip · measured here")
        app=substitute(app,"Relay ↔ Ruby","Reverse relay (not connected)")
        app=substitute(app,"Tunnel round trip · measured at relay","No tunnel in local mode")
        app=substitute(app,"Message echo · Ruby","Message echo · loopback WS")
        app=substitute(app,'k===\'edge\'?\'Relay response verified\':\'Ruby response verified\'',
                       'k===\'edge\'?\'Loopback HTTP response verified\':\'Origin response verified\'')
        # This variant has no TLS negotiation; label it unavailable instead of
        # hitting the same local HTTP endpoint as an H2/H3 fallback repeatedly.
        native_http=app.index("function tickHTTP(raw,want,g){")
        next_section=app.index("function remove(k){",native_http)
        app=app[:native_http]+('function tickHTTP(raw,want,g){if(good(g))'
                               'label(want,"Unavailable in loopback mode","warn")}\n')+app[next_section:]
        app=substitute(app,'function tickHop(k,g){hopStats(k);',
                       'function tickHop(k,g){if(k==="origin"){label(k,"Unavailable in loopback mode","warn");return;}hopStats(k);')
        app=substitute(app,'label(\'h3\',config.h3PingUrl?\'Waiting for QUIC probe\':\'Awaiting negotiated protocol\');',
                       'label(\'h3\',\'Unavailable in loopback mode\',\'warn\');')
        app=app.replace("Not enabled at edge","Unavailable in loopback mode")
        page=substitute(page,"<body>","<body>\n<p role=\"note\" style=\"padding:12px 18px;margin:0;background:#162536;color:#e9f2ff\">"
                        "Local full-dashboard fixture: HTTP/1.1 and WebSocket are live. No reverse relay, H2, H3, "
                        "WebRTC, or WebTransport is configured. Bulk 1 MiB checks run only on click.</p>")
    else:
        # The standalone upstream demo deliberately accepts one fixed browser
        # authority. Project the approved origin (including any nondefault
        # HTTPS port) into this managed run, without loosening the guard.
        app=substitute(app,"const PUBLIC_HOST='dashboard.example.com', localDev=['localhost','127.0.0.1','[::1]'].includes(location.hostname);",
                       "const PUBLIC_ORIGIN="+json.dumps(public_origin)+", localDev=false;")
        app=substitute(app,"if((location.hostname!==PUBLIC_HOST||location.protocol!=='https:')&&!localDev){",
                       "if(location.origin!==PUBLIC_ORIGIN){")
        app=substitute(app,"'This dashboard runs only on HTTPS at '+PUBLIC_HOST+'.'",
                       "'This dashboard is available only at '+PUBLIC_ORIGIN+'.'")
    (runtime/"main.ts").write_text(origin)
    (public/"app.js").write_text(app)
    (public/"index.html").write_text(page)
    (public/"style.css").write_bytes(css)
    return runtime/"main.ts",tuple(public/x for x in ("index.html","app.js","style.css")),cache

def ready(port):
    connection=http.client.HTTPConnection(LOOP,port,timeout=.4)
    try:
        connection.request("GET","/health")
        r=connection.getresponse()
        return r.status==200 and json.loads(r.read(160))=={"ok":True,"service":"netunnel-deno-demo"}
    except (OSError,ValueError,http.client.HTTPException):return False
    finally:connection.close()

def check_public(public,marker):
    from urllib.parse import urlsplit
    u=urlsplit(public)
    path="/api/ping?netunnel_ready="+marker
    tls=ssl.create_default_context()
    tls.hostname_checks_common_name=False
    connection=http.client.HTTPSConnection(u.hostname,u.port or 443,timeout=2,context=tls)
    try:
        connection.request("GET",path)
        r=connection.getresponse()
        return r.status==200 and json.loads(r.read(300))=={"ok":True,"target":path,"managed_ready":marker}
    except (OSError,ValueError,http.client.HTTPException):return False
    finally:connection.close()


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:child.wait(5)
        except subprocess.TimeoutExpired:
            # Kill only this supervisor's isolated process group if the
            # native wrapper or its frpc child could not shut down cleanly.
            with contextlib.suppress(ProcessLookupError):os.killpg(child.pid,signal.SIGKILL)
            child.wait(4)


@contextlib.contextmanager
def cancellable():
    halted=False
    def handle(_signum,_frame):
        nonlocal halted
        halted=True
    old={sig:signal.signal(sig,handle) for sig in (signal.SIGINT,signal.SIGTERM)}
    try:yield lambda:halted
    finally:
        for sig,handler in old.items():signal.signal(sig,handler)


def run(port,duration,*,managed=None):
    if not 1024<=port<=65535 or port==10000:
        raise ValueError("full dashboard needs an unprivileged loopback port other than 10000")
    deno=shutil.which("deno")
    if not deno:
        raise ValueError("full dashboard requires Deno 2 on PATH (not installed automatically); "
                         "netunnel test --quick needs no Deno")
    deno=str(Path(deno).resolve())
    with cancellable() as halted, tempfile.TemporaryDirectory(prefix="netunnel-dashboard-") as td:
        work=Path(td)
        entry,assets,cache=stage(work,public_origin=managed[1] if managed else None)
        env={"DENO_NO_UPDATE_CHECK":"1","DENO_DIR":str(cache),"NO_COLOR":"1"}
        try:
            version=subprocess.check_output([deno,"--version"],env=env,timeout=5,text=True)
        except (OSError,subprocess.SubprocessError) as exc:raise ValueError("could not read the Deno version") from exc
        if not re.match(r"^deno\s+2\.\d+\.\d+",version):
            raise ValueError("full dashboard requires Deno 2; netunnel test --quick needs no Deno")
        with socket.socket() as reservation:
            reservation.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            reservation.bind((LOOP,port))
        log=work/"origin.log"
        url=f"http://{LOOP}:{port}"
        files=[entry,*assets]
        args=[]
        if managed:
            from full_profile import snapshot
            _,url,features,profile,secrets_files,_=managed
            native_file,config=snapshot(work,profile,secrets_files,features)
            marker=secrets.token_hex(16)
            files.append(config)
            args=["--config",str(config),"--readiness-id",marker]
        if halted():return 0
        cmd=[deno,"run","--no-prompt","--no-remote","--no-npm",
             f"--allow-net={LOOP}:{port}","--allow-read="+",".join(map(str,files)),str(entry),
             "--port",str(port),"--public-origin",url,*args]
        deadline=time.monotonic()+duration if duration is not None else None
        def remaining(seconds):
            return time.monotonic()+seconds if deadline is None else min(deadline,time.monotonic()+seconds)
        def time_up():return deadline is not None and time.monotonic()>=deadline
        with contextlib.ExitStack() as task:
            output=task.enter_context(log.open("wb"))
            child=subprocess.Popen(cmd,cwd=work,env=env,stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
            task.callback(stop,child)
            end=remaining(10)
            while time.monotonic()<end and not halted():
                if child.poll() is not None:
                    if re.search(r"AddrInUse|Address already in use",log.read_text(errors="replace"),re.I):
                        raise OSError(errno.EADDRINUSE,"loopback origin already in use")
                    raise ValueError("full dashboard origin failed to start")
                if "Deno demo origin on "+LOOP in log.read_text(errors="replace") and ready(port):break
                time.sleep(.06)
            else:
                if halted():return 0
                if time_up():raise ValueError("test duration ended before the local dashboard became ready; increase -t")
                raise ValueError("full dashboard origin did not become ready")
            native=None
            if managed and not halted() and not time_up():
                native_log=task.enter_context((work/"client.log").open("wb"))
                native=subprocess.Popen([sys.executable,str(ROOT/"netunnel"),"client","--config",str(native_file),
                                         "--name",profile["name"]],cwd=work,stdin=subprocess.DEVNULL,
                                        stdout=native_log,stderr=subprocess.STDOUT,start_new_session=True)
                task.callback(stop,native)
                end=remaining(30)
                while time.monotonic()<end and not halted():
                    if child.poll() is not None:raise ValueError("managed dashboard origin exited")
                    if native.poll() is not None:raise ValueError("native client could not connect; check the issued profile, transport binary and relay")
                    if check_public(url,marker):break
                    time.sleep(.25)
                else:
                    if halted():return 0
                    if time_up():raise ValueError("test duration ended before public HTTPS readiness; increase -t and check the edge")
                    raise ValueError("managed dashboard is not reachable through the exact trusted public origin; check DNS, TLS and edge routing")
            if halted():return 0
            if time_up():raise ValueError("test duration ended before the dashboard URL could be announced; increase -t")
            if managed:
                print("Managed dashboard ready; verify each protocol in Chrome. This URL is public until the test stops.",
                      file=sys.stderr,flush=True)
            else:
                print("Full dashboard loopback mode: HTTP/1.1 and WS only; no public relay or native advanced protocols.",
                      file=sys.stderr,flush=True)
            print(url+"/",flush=True)
            while not halted() and not time_up():
                if child.poll() is not None:raise ValueError("full dashboard origin exited unexpectedly")
                if native is not None and native.poll() is not None:raise ValueError("managed native client exited")
                time.sleep(.08)
    return 0
