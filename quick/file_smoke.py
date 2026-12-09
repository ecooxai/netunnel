"""Exercise file serving on temporary files/loopback only. No external requests."""
import hashlib
import http.client
import os
from pathlib import Path
import tempfile
import threading
from urllib.parse import quote
from file_origin import make_server, MAX_FILE


def main():
    checked = 0
    with tempfile.TemporaryDirectory(prefix="netunnel-file-") as tmp:
        here=Path(tmp); root=here/"public"; root.mkdir()
        secret=here/"outside.txt"; secret.write_bytes(b"must not leak")
        data=bytes(range(256))*1100
        (root/"sample.bin").write_bytes(data)
        (root/"index.html").write_text("FILE_INDEX")
        (root/"nested").mkdir(); (root/"nested"/"index.html").write_text("NESTED_INDEX")
        (root/"noindex").mkdir(); (root/"noindex"/"visible.txt").write_text("NOT_LISTED")
        (root/"dangling-index").mkdir(); (root/"dangling-index"/"index.html").symlink_to(here/"missing-index")
        (root/"linked-index").mkdir(); (root/"linked-index"/"index.html").symlink_to(secret)
        uni="café 猫.txt"; (root/uni).write_text("unicode")
        (root/".env").write_text("NO ENV"); (root/".hidden").mkdir(); (root/".hidden"/"x").write_text("NO")
        (root/"demo-credentials.json").write_text("NO SECRET")
        (root/"key.pem").write_text("NO SECRET"); (root/"id_rsa").write_text("NO SECRET")
        (root/"symlink").symlink_to(secret)
        (root/"linked-dir").symlink_to(here, target_is_directory=True)
        os.link(secret, root/"hardlink")
        os.mkfifo(root/"pipe")
        with open(root/"oversize","wb") as sparse:
            sparse.truncate(MAX_FILE+1)
        keep=os.environ.get("HOME"); cwd=os.getcwd()
        try:
            os.environ["HOME"]=str(root)
            os.chdir(root)
            for directory in (None, "~", str(root)):
                srv=make_server(directory,0)
                assert srv.directory==str(root) and srv.server_address[0]=="127.0.0.1"
                srv.server_close()
            try:
                make_server("/",0)
                raise AssertionError("filesystem root allowed")
            except ValueError: pass
            try:
                make_server(root,10000)
                raise AssertionError("management port allowed")
            except ValueError: pass
        finally:
            os.chdir(cwd)
            if keep is None: del os.environ["HOME"]
            else: os.environ["HOME"]=keep
        srv=make_server(root,0); port=srv.server_address[1]
        th=threading.Thread(target=srv.serve_forever,kwargs={"poll_interval":.02})
        th.start()
        def req(method,target,expected,body=None,headers=None,want=None):
            nonlocal checked
            h=http.client.HTTPConnection("127.0.0.1",port,timeout=2)
            try:
                h.request(method,target,body=body,headers=headers or {})
                r=h.getresponse(); payload=r.read()
                assert r.status==expected,(method,target,r.status,expected)
                assert r.getheader("X-Content-Type-Options")=="nosniff"
                if want is not None: assert payload==want,(target,len(payload))
                assert b"must not leak" not in payload
                checked+=1
                return r,payload
            finally: h.close()
        try:
            req("GET","/",200,want=b"FILE_INDEX")
            req("GET","/nested/",200,want=b"NESTED_INDEX")
            need_index=b"No index.html in this directory. Open a known file URL or add index.html.\n"
            for target in ("/noindex", "/noindex/"):
                r,payload=req("GET",target,404,want=need_index)
                assert r.getheader("Content-Type")=="text/plain; charset=utf-8"
                assert int(r.getheader("Content-Length"))==len(need_index)
                assert b"visible.txt" not in payload and os.fsencode(root) not in payload
                r,_=req("HEAD",target,404,want=b"")
                assert r.getheader("Content-Type")=="text/plain; charset=utf-8"
                assert int(r.getheader("Content-Length"))==len(need_index)
            req("GET","/noindex/visible.txt",200,want=b"NOT_LISTED")
            for target in ("/dangling-index/", "/linked-index/", "/no-such-folder/"):
                req("GET",target,404,want=b"")
            (root/"index.html").rename(root/"saved-index.html")
            try: req("GET","/",404,want=need_index)
            finally: (root/"saved-index.html").rename(root/"index.html")
            req("GET","/",200,want=b"FILE_INDEX")
            req("GET","/"+quote(uni)+"?test=1&test=2",200,want=b"unicode")
            r,payload=req("GET","/sample.bin",200,want=data)
            assert hashlib.sha256(payload).digest()==hashlib.sha256(data).digest()
            r,_=req("HEAD","/sample.bin",200,want=b"");assert int(r.getheader("Content-Length"))==len(data)
            for target in ("/.env","/%2eenv","/.hidden/x","/demo-credentials.json","/key.pem","/id_rsa",
                           "/../outside.txt","/%2e%2e/outside.txt","/%252e%252e/outside.txt",
                           "/nested%2findex.html","/nested%5Cindex.html","/%00","/%zz",
                           "/symlink","/linked-dir/outside.txt","/hardlink","/pipe","/sample.bin/"):
                req("GET",target,404,want=b"")
            req("GET","/oversize",413,want=b"")
            req("GET","/",421,headers={"Host":"arbitrary.example"},want=b"")
            for m in ("POST","PUT","DELETE","PATCH","CONNECT","OPTIONS"):
                req(m,"/will-not-exist",405,want=b"")
            assert not (root/"will-not-exist").exists()
            # Rename selected directory after bind. FD stays on the original
            # subtree; it must not follow the replacement symlink or expose peers.
            root.rename(here/"moved");root.symlink_to(here,target_is_directory=True)
            req("GET","/outside.txt",404,want=b"")
            req("GET","/sample.bin",200,want=data)
        finally:
            srv.shutdown();th.join(2);srv.server_close()
        assert not th.is_alive()
        con=http.client.HTTPConnection("127.0.0.1",port,timeout=1)
        try:
            con.connect();raise AssertionError("listener still open")
        except ConnectionRefusedError: pass
        finally: con.close()
    print(f"FILE_ORIGIN_OK HTTP_checks={checked} binary_bytes={len(data)} closed=true outside_requests=0")

if __name__=='__main__':
    main()
