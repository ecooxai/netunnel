#!/bin/bash
set -euo pipefail
umask 077
caddy=${1:?Caddy 2.6.2 or later}
top=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$top"
d=$(mktemp -d /tmp/netunnel-apex-scope.XXXXXXXX)
pids=()
finish(){
 set +e
 for pid in "${pids[@]}";do kill "$pid" 2>/dev/null || :;done
 for pid in "${pids[@]}";do wait "$pid" 2>/dev/null || :;done
 rm -rf -- "$d"
}
trap finish EXIT
ports=$(python3 -B - <<'PY'
import socket as s
items=[]
for i in range(2):
 z=s.socket();z.bind(("127.0.0.1",0));items.append(z)
print(*(z.getsockname()[1] for z in items))
PY
)
read -r relay ask <<<"$ports"
python3 -B -c 'import secrets;print(secrets.token_urlsafe(32))' >"$d/secret"
cat >"$d/Caddyfile" <<CF
{
 admin off
 auto_https disable_redirects
 skip_install_trust
}
https://dotnet.ddnsgeek.com:10443 {
 bind 127.0.0.1
 tls internal
CF
sed "s#/run/netunnel-quick/http.sock#$d/http.sock#g" demo/deploy/quick-apex-add.caddy >>"$d/Caddyfile"
printf 'respond "local legacy sentinel" 404\n}\n' >>"$d/Caddyfile"
python3 -B quick/relay.py --port "$relay" --ask-port "$ask" --ask-zone dotnet.ddnsgeek.com  --ask-db "$d/ledger" --staging-https --ingress-secret-file "$d/secret" >"$d/relay.log" 2>&1 &
pids+=("$!")
python3 -B demo/deploy/quick-uds-ingress.py --socket "$d/http.sock" --port "$relay" --secret-file "$d/secret" >"$d/uds.log" 2>&1 &
pids+=("$!")
XDG_DATA_HOME="$d" XDG_CONFIG_HOME="$d/cfg" "$caddy" run --adapter caddyfile --config "$d/Caddyfile" >"$d/caddy.log" 2>&1 &
pids+=("$!")
ca="$d/caddy/pki/authorities/local/root.crt"
status(){
 path=$1; shift
 curl --disable --noproxy '*' -sS --resolve dotnet.ddnsgeek.com:10443:127.0.0.1  --cacert "$ca" --max-time 4 -o "$d/body" -w '%{http_code}' "https://dotnet.ddnsgeek.com:10443$path" "$@"
}
for _ in {1..30};do
 if test -f "$ca" && test -S "$d/http.sock" && [[ $(status / 2>/dev/null) == 404 ]];then break;fi
 sleep .2
done
test "$(status /)" = 404; grep -Fxq 'local legacy sentinel' "$d/body"
for path in /v1/enroll /v1/poll /v1/reply;do
 test "$(status "$path")" = 404; grep -Fxq 'local legacy sentinel' "$d/body"
done
for path in /v1/enroll/ /v1/polls /other/path;do
 test "$(status "$path" -X POST)" = 404; grep -Fxq 'local legacy sentinel' "$d/body"
done
test "$(status /v1/enroll -X POST)" = 415
test "$(status /v1/enroll -X POST -H 'Content-Type: application/json' --data '{')" = 400
test "$(status /v1/enroll -X POST -H 'Origin: https://example.invalid' -H 'Content-Type: application/json' --data '{}')" = 403
test "$(status /v1/poll -X POST)" = 401
test "$(status /v1/reply -X POST)" = 401
test "$(status '/v1/enroll?not-control' -X POST)" = 404
test "$(status '/v1/%65nroll' --path-as-is -X POST)" = 404
python3 -B - "$d/ledger" <<'PY'
import sqlite3,sys
con=sqlite3.connect(sys.argv[1])
assert con.execute("SELECT COUNT(*) FROM names").fetchone()==(0,)
PY
echo 'PASS actual trusted isolated Caddy + UDS + broker, exact POST-only controls; slash/query/encoding wrong-body/origin rejected; no reserved or approved names.'
