#!/usr/bin/env bash
# packaging/smoke.sh — load + smoke validation for built modules against a
# given nginx binary, inside the distro container.
#
#   smoke.sh --nginx <bin> --workdir <dir> --so <path> [--so <path> ...]
#            [--expect-fail <so>] [--port <n>]
#
# Checks:
#   1. nginx -t with every --so load_module'd (full paths) — must pass.
#   2. nginx runs; curl https://127.0.0.1:PORT/ returns 200 and, when the
#      ssl-fingerprint http module is loaded, a JA4-shaped value; when the
#      xngin module is loaded, a populated $xngin_ja4.
#   3. --expect-fail: nginx -t loading that .so must FAIL (wrong-version
#      signature negative control).
#
# The xngin module and the ssl-fingerprint pair are mutually exclusive —
# both claim SSL app_data slot 0 and the single ctx msg-callback, so a
# co-loaded worker SIGSEGVs.  Callers must pass only one family's .so
# files; mixing them is rejected here.
#
# Exit 0 on success.  Requires: nginx bin, openssl, curl.
set -u

NGINX=""
WORKDIR=""
PORT="${SMOKE_PORT:-18443}"
declare -a SOS=()
EXPECT_FAIL=""

while [ $# -gt 0 ]; do
    case "$1" in
        --nginx)       NGINX="$2"; shift 2 ;;
        --workdir)     WORKDIR="$2"; shift 2 ;;
        --so)          SOS+=("$2"); shift 2 ;;
        --expect-fail) EXPECT_FAIL="$2"; shift 2 ;;
        --port)        PORT="$2"; shift 2 ;;
        *) echo "smoke: unknown arg $1" >&2; exit 2 ;;
    esac
done
[ -n "$NGINX" ] && [ -n "$WORKDIR" ] && [ "${#SOS[@]}" -gt 0 ] || {
    echo "smoke: usage error" >&2; exit 2; }

mkdir -p "$WORKDIR"
have_fp=0 have_xngin=0
LOADS=""
for so in "${SOS[@]}"; do
    LOADS="$LOADS
load_module $so;"
    case "$(basename "$so")" in
        *ssl_fingerprint*) have_fp=1 ;;
        *xngin*)           have_xngin=1 ;;
    esac
done
[ "$have_fp" = 1 ] && [ "$have_xngin" = 1 ] && {
    echo "smoke: xngin and ssl-fingerprint modules are mutually exclusive — refusing to co-load" >&2
    exit 2; }

openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$WORKDIR/key.pem" -out "$WORKDIR/cert.pem" \
    -days 1 -subj "/CN=xngin-smoke" >/dev/null 2>&1 || {
    echo "smoke: cert generation failed" >&2; exit 1; }

CONF_EXTRA=""
[ "$have_fp" = 1 ] && CONF_EXTRA="    ja4 on;"
[ "$have_xngin" = 1 ] && CONF_EXTRA="$CONF_EXTRA
    xngin_tls_inspect on;"
BODY="ok"
[ "$have_fp" = 1 ] && BODY="$BODY ja4=\$http_ssl_ja4"
[ "$have_xngin" = 1 ] && BODY="$BODY xja4=\$xngin_ja4"

cat > "$WORKDIR/nginx.conf" <<EOF
pid $WORKDIR/nginx.pid;
error_log $WORKDIR/error.log warn;
$LOADS
events { worker_connections 64; }
http {
    access_log off;
    server {
        listen 127.0.0.1:$PORT ssl;
        http2 on;
        ssl_certificate     $WORKDIR/cert.pem;
        ssl_certificate_key $WORKDIR/key.pem;
$CONF_EXTRA
        location / { return 200 "$BODY\n"; }
    }
}
EOF

# `http2 on;` exists only since 1.25.1 — if -t rejects it, fall back to
# the old `listen ... http2;` syntax
if ! "$NGINX" -t -q -c "$WORKDIR/nginx.conf" 2>/dev/null; then
    sed -i.bak 's/^\( *listen .*\) ssl;/\1 ssl http2;/; /^ *http2 on;$/d' \
        "$WORKDIR/nginx.conf"
fi
if ! "$NGINX" -t -q -c "$WORKDIR/nginx.conf" >"$WORKDIR/t.log" 2>&1; then
    echo "smoke: nginx -t failed:" >&2
    cat "$WORKDIR/t.log" >&2
    exit 1
fi
echo "smoke: nginx -t OK ($(basename "$NGINX") $( "$NGINX" -v 2>&1 | sed 's/.*nginx\///'))"

"$NGINX" -c "$WORKDIR/nginx.conf" || { echo "smoke: nginx start failed" >&2; exit 1; }
ok=0
for i in $(seq 1 40); do
    resp=$(curl -ks --max-time 2 "https://127.0.0.1:$PORT/" 2>/dev/null) && { ok=1; break; }
    sleep 0.25
done
"$NGINX" -c "$WORKDIR/nginx.conf" -s stop >/dev/null 2>&1
sleep 0.3
[ "$ok" = 1 ] || { echo "smoke: no response; error.log:" >&2; cat "$WORKDIR/error.log" >&2; exit 1; }

echo "smoke: response: $resp"
if [ "$have_fp" = 1 ]; then
    printf '%s' "$resp" | grep -q 'ja4=[tq][0-9][0-9][a-z0-9]*_' || {
        echo "smoke: expected JA4 fingerprint in response" >&2; exit 1; }
fi
# xngin's own msg cb must have produced a JA4 — empty xja4 means the
# install/parse path silently failed
if [ "$have_xngin" = 1 ]; then
    printf '%s' "$resp" | grep -q 'xja4=[tq][0-9][0-9][a-z0-9]*_' || {
        echo "smoke: expected populated \$xngin_ja4" >&2; exit 1; }
fi

if [ -n "$EXPECT_FAIL" ]; then
    # minimal conf so the ONLY possible failure is the module signature
    FAILCONF="$WORKDIR/fail.conf"
    cat > "$FAILCONF" <<EOF
pid $WORKDIR/fail.pid;
error_log $WORKDIR/fail-error.log warn;
load_module $EXPECT_FAIL;
events { worker_connections 64; }
http { }
EOF
    if "$NGINX" -t -q -c "$FAILCONF" >"$WORKDIR/ft.log" 2>&1; then
        echo "smoke: NEGATIVE CONTROL FAILED — wrong-version .so loaded" >&2
        exit 1
    fi
    echo "smoke: negative control OK ($(sed 's/^.*emerg] //' "$WORKDIR/ft.log" | head -1))"
fi

echo "smoke: PASS"
