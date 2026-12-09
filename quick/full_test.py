"""Launch the real Deno dashboard from a disposable, local-only source projection."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import re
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

def stage(work):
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

def run(port,duration):
    if not 1024<=port<=65535 or port==10000:
        raise ValueError("full dashboard needs an unprivileged loopback port other than 10000")
    deno=shutil.which("deno")
    if not deno:
        raise ValueError("full dashboard requires Deno 2 on PATH (not installed automatically); plain netunnel test needs no Deno")
    deno=str(Path(deno).resolve())
    with tempfile.TemporaryDirectory(prefix="netunnel-full-local-") as td:
        work=Path(td)
        entry,assets,cache=stage(work)
        env={"DENO_NO_UPDATE_CHECK":"1","DENO_DIR":str(cache),"NO_COLOR":"1"}
        try:
            version=subprocess.check_output([deno,"--version"],env=env,timeout=5,text=True)
        except (OSError,subprocess.SubprocessError) as exc:raise ValueError("could not read the Deno version") from exc
        if not re.match(r"^deno\s+2\.\d+\.\d+",version):
            raise ValueError("full dashboard requires Deno 2; plain netunnel test needs no Deno")
        # Hold no sockets across the Deno startup; the Deno bind still owns any race.
        with socket.socket() as reservation:
            reservation.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            reservation.bind((LOOP,port))
        log=work/"origin.log"
        url=f"http://{LOOP}:{port}"
        allowed=",".join(map(str,(entry,*assets)))
        cmd=[deno,"run","--no-prompt","--no-remote","--no-npm",
             f"--allow-net={LOOP}:{port}","--allow-read="+allowed,str(entry),
             "--port",str(port),"--public-origin",url]
        with log.open("wb") as output:
            child=subprocess.Popen(cmd,cwd=work,env=env,stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                end=time.monotonic()+10
                while time.monotonic()<end:
                    if child.poll() is not None:break
                    if "Deno demo origin on "+LOOP in log.read_text(errors="replace") and ready(port):
                        print("Full dashboard loopback mode: HTTP/1.1 and WS only; no public relay or native advanced protocols.",
                              file=sys.stderr,flush=True)
                        print(url+"/",flush=True)
                        break
                    time.sleep(.06)
                else:raise ValueError("full dashboard did not become ready")
                if child.poll() is not None:
                    raise ValueError("full dashboard failed to start: "+log.read_text(errors="replace")[-500:].strip())
                try:
                    result=child.wait(timeout=duration)
                    if result:raise ValueError(f"full dashboard exited with status {result}")
                except subprocess.TimeoutExpired:pass
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:child.wait(4)
                    except subprocess.TimeoutExpired:child.kill();child.wait(4)
    return 0
