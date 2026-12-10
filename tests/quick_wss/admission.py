"""Normal application handshakes: explicit origin, no auth, route isolation, quotas and shutdown."""
import base64, contextlib, socket, ssl, time
from urllib.parse import urlsplit, urlunsplit
from websockets.sync.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus
from https_staging_smoke import https
from staging import STAGE_CONTROL, STAGE_PORT

def ordinary_checks(ca, target, origin, *, check_idle):
    def open_here(url, page=origin):
        u = urlsplit(url)
        context = ssl.create_default_context(cafile=ca)
        raw = socket.create_connection(('127.0.0.1', STAGE_PORT), 4)
        try:
            return connect(url, sock=raw, ssl=context, server_hostname=u.hostname, proxy=None,
                           origin=page, compression=None, ping_interval=None,
                           open_timeout=4, close_timeout=1)
        except BaseException:
            raw.close()
            raise

    def denies(status, url=target, page=origin):
        try:
            with open_here(url, page):
                raise AssertionError('unexpected successful WS admission')
        except InvalidStatus as e:
            assert e.response.status_code in status, (e.response.status_code, status)

    assert https(ca, STAGE_CONTROL, '/v1/poll', 'POST', b'', {'Content-Type':'application/json'})[0] in (401,403)
    denies((400,403), page='null')
    denies((403,), page='https://unlisted.example.test')
    u = urlsplit(target)
    denies((404,), url=urlunsplit(u._replace(path='/another-app')))
    print('PASS unauthenticated control, unapproved and opaque browser origin, and wrong leased path denied')

    def connect_unused():
        # Browser close handshakes may finish slightly before the relay drops the old slot.
        until=time.monotonic()+4
        while True:
            try:return open_here(target)
            except InvalidStatus as e:
                if e.response.status_code!=429 or time.monotonic()>=until:raise
                time.sleep(.08)

    with connect_unused() as ws:
        assert ws.recv(timeout=4)=='ready:chat'
        denies((429,))
        if check_idle:
            start=time.monotonic()
            try:
                ws.recv(timeout=37)
            except ConnectionClosed as exc:
                assert exc.rcvd is not None and exc.rcvd.code == 1001, repr(exc)
                print('PASS idle cutoff sent close frame 1001')
                elapsed=time.monotonic()-start
                assert 24<=elapsed<=36,elapsed
            else:raise AssertionError('no idle disconnect')
            print(f'PASS idle connection released after {elapsed:.1f}s and second concurrent socket refused')
    with connect_unused() as ws:
        assert ws.recv(timeout=4)=='ready:chat'
        ws.send('again'); assert ws.recv(timeout=4)=='chat says: again'
    print('PASS closed socket slot reusable on same lease')
