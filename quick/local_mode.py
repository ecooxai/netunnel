"""Run isolated local origins, optionally sharing through the existing Quick CLI."""
import argparse
import contextlib
from pathlib import Path
import sys
import threading

from client import port
from publish import address,main as publish,seconds


def public_directory(raw):
    if raw is None:
        raise ValueError("sharing files with -s requires an explicit directory")
    selected=Path(raw).expanduser().resolve(strict=True)
    home=Path.home().resolve()
    if selected==Path(selected.anchor) or selected==home or selected in home.parents:
        raise ValueError("refusing to publish the home directory or its parents; choose a specific subdirectory")
    if selected in {Path("/tmp").resolve(),Path("/var/tmp").resolve()}:
        raise ValueError("refusing to publish a whole system temporary directory; choose a dedicated subfolder")
    protected=(Path("/etc"),Path("/dev"),Path("/proc"),Path("/sys"),Path("/run"))
    if any(x==selected or x in selected.parents for x in protected) or any(
            part.startswith(".") for part in selected.parts):
        raise ValueError("refusing to publish a hidden or system directory; choose a dedicated share folder")
    return selected

@contextlib.contextmanager
def serve(server):
    with server:
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.15},daemon=True)
        thread.start()
        try:yield thread
        finally:
            server.shutdown()
            thread.join()

def main(kind,argv):
    purpose=("Run a synthetic HTTP diagnostic fixture; no private host data." if kind=="test" else
             "Serve selected files read-only over loopback by default.")
    p=argparse.ArgumentParser(prog=f"netunnel {kind}",description=purpose)
    if kind=="file":
        p.add_argument("directory",nargs="?",help="default: current working directory; an explicit non-home directory is required with -s")
    else:
        p.add_argument("--full","--dashboard",action="store_true",
                       help="launch the existing full dashboard locally with Deno 2 (HTTP/1.1 and WS)")
    default_port=3300 if kind=="test" else 8000
    p.add_argument("-p","--port",type=port,default=default_port,help=f"local loopback port (default {default_port})")
    p.add_argument("-s","--server",help="explicitly publish through a verified Quick HTTPS relay")
    p.add_argument("-n","--name",help="optional public name; requires -s")
    p.add_argument("-t","--time",type=seconds,help="duration, e.g. 1min (default: while running)")
    p.add_argument("--tls-name",help="DNS name to verify when -s connects to a relay IP")
    a=p.parse_args(argv)
    if not a.server and (a.name is not None or a.tls_name is not None):
        p.error("-n and --tls-name require -s")
    try:
        if kind=="test" and a.full:
            if a.server:
                p.error("--full is loopback-only; ordinary Quick does not forward the full dashboard's WSS/UDP protocols")
            from full_test import run
            return run(a.port,a.time)
        if a.server is not None:address(a.server,a.tls_name)
        if kind=="file":
            from file_origin import make_server
            selected=public_directory(a.directory) if a.server is not None else a.directory
            server=make_server(directory=selected,port=a.port)
        else:
            from test_origin import make_server
            server=make_server(port=a.port)
        with serve(server) as worker:
            url=f"http://127.0.0.1:{server.server_port}/"
            action="Synthetic HTTP diagnostic" if kind=="test" else f"Read-only files from {server.directory}"
            print(f"{action} at {url}",file=sys.stderr,flush=True)
            if a.server is None:
                print(url,flush=True)
                worker.join(a.time)
                return 0
            opts=["-s",a.server,"-p",str(server.server_port)]
            if kind=="test":opts.append("--synthetic-http-test")
            if a.name is not None:opts+=["-n",a.name]
            if a.tls_name is not None:opts+=["--tls-name",a.tls_name]
            if a.time is not None:opts+=["-t",f"{a.time}s"]
            return publish(opts)
    except KeyboardInterrupt:return 0
    except (OSError,ValueError) as exc:p.error(str(exc))
