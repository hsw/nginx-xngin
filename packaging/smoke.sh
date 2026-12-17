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
H2PORT=$((PORT + 1))
FP_LOG_FORMAT=""
FP_LOCS=""
FP_H2_SERVER=""
if [ "$have_fp" = 1 ]; then
    FP_LOG_FORMAT="    log_format fp '\$uri \$status \$xngin_h2fp';"
    FP_LOCS="        location = /postauth {
            auth_request /auth;
            return 200 \"ja4h=\$xngin_ja4h\\n\";
        }
        location = /auth {
            return 200 \"auth=\$xngin_ja4h\";
        }
        location = /legacyoff {
            ja4 off;
            return 200 \"legacy=\$http2_fingerprint canonical=\$xngin_h2fp\\n\";
        }
        location = /legacyon {
            return 200 \"legacy=\$http2_fingerprint canonical=\$xngin_h2fp\\n\";
        }
        location = /preoff {
            ja4 off;
            set \$fpprobe \$http2_fingerprint;
            rewrite ^ /legacyon last;
        }
        location = /preon {
            set \$fpprobe \$http2_fingerprint;
            rewrite ^ /legacyoff last;
        }"
    FP_H2_SERVER="    server {
        listen 127.0.0.1:$H2PORT proxy_protocol;
        http2 on;
        xngin_h2_inspect on;
        access_log $WORKDIR/h2fp.log fp;
        location / { return 200 \"h2=\$xngin_h2fp\\n\"; }
    }"
fi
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
$FP_LOG_FORMAT
    server {
        listen 127.0.0.1:$PORT ssl;
        http2 on;
        ssl_certificate     $WORKDIR/cert.pem;
        ssl_certificate_key $WORKDIR/key.pem;
$CONF_EXTRA
        location / { return 200 "$BODY\n"; }
$FP_LOCS
    }
$FP_H2_SERVER
}
EOF

# `http2 on;` exists only since 1.25.1 — if -t rejects it, fall back to
# the old `listen ... http2;` syntax
if ! "$NGINX" -t -q -c "$WORKDIR/nginx.conf" 2>/dev/null; then
    sed -i.bak \
        -e 's/^\( *listen .*\) ssl;/\1 ssl http2;/' \
        -e 's/^\( *listen .* proxy_protocol\);/\1 http2;/' \
        -e '/^ *http2 on;$/d' \
        "$WORKDIR/nginx.conf"
fi
if ! "$NGINX" -t -q -c "$WORKDIR/nginx.conf" >"$WORKDIR/t.log" 2>&1; then
    echo "smoke: nginx -t failed:" >&2
    cat "$WORKDIR/t.log" >&2
    exit 1
fi
echo "smoke: nginx -t OK ($(basename "$NGINX") $( "$NGINX" -v 2>&1 | sed 's/.*nginx\///'))"

h2c_write() {
    printf '%b' "$1" > "$WORKDIR/h2c-probe.bin"
    cat "$WORKDIR/h2c-probe.bin" >&3
}

h2c_probe() {
    local mode=$1 split=$2
    local ppv1='PROXY TCP4 127.0.0.1 127.0.0.1 12345 80\r\n'
    local ppv2='\r\n\r\n\000\r\nQUIT\n\041\021\000\014\177\000\000\001\177\000\000\001\060\071\000\120'
    local h2open='PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\000\000\000\004\000\000\000\000\000\000\000\006\001\005\000\000\000\001\202\206\204\001\001x'
    exec 3<>"/dev/tcp/127.0.0.1/$H2PORT" || return 1
    if [ "$mode" = v1 ]; then
        if [ "$split" = 1 ]; then
            h2c_write "$ppv1"
            sleep 0.2
            h2c_write "$h2open"
        else
            h2c_write "$ppv1$h2open"
        fi
    else
        if [ "$split" = 1 ]; then
            h2c_write "$ppv2"
            sleep 0.2
            h2c_write "$h2open"
        else
            h2c_write "$ppv2$h2open"
        fi
    fi
    sleep 0.3
    exec 3>&-
    exec 3<&-
}

rm -f "$WORKDIR/h2fp.log" "$WORKDIR/h2c-probe.bin"
"$NGINX" -c "$WORKDIR/nginx.conf" || { echo "smoke: nginx start failed" >&2; exit 1; }
ok=0
for i in $(seq 1 40); do
    resp=$(curl -ks --max-time 2 "https://127.0.0.1:$PORT/" 2>/dev/null) && { ok=1; break; }
    sleep 0.25
done
if [ "$ok" = 1 ] && [ "$have_fp" = 1 ]; then
    post=$(curl -ks --max-time 2 -X POST "https://127.0.0.1:$PORT/postauth" 2>/dev/null || true)
    printf '%s' "$post" | grep -q '^ja4h=po' || {
        echo "smoke: POST/auth_request JA4H regression failed: $post" >&2
        ok=0
    }

    legacyoff=$(curl -ks --max-time 2 --http2 "https://127.0.0.1:$PORT/legacyoff" 2>/dev/null || true)
    printf '%s' "$legacyoff" | grep -q '^legacy= canonical=[^ ]' || {
        echo "smoke: ja4 off legacy h2 regression failed: $legacyoff" >&2
        ok=0
    }
    preoff=$(curl -ks --max-time 2 --http2 "https://127.0.0.1:$PORT/preoff" 2>/dev/null || true)
    printf '%s' "$preoff" | grep -q '^legacy=[^ ]' || {
        echo "smoke: off-to-on redirect legacy h2 regression failed: $preoff" >&2
        ok=0
    }
    preon=$(curl -ks --max-time 2 --http2 "https://127.0.0.1:$PORT/preon" 2>/dev/null || true)
    printf '%s' "$preon" | grep -q '^legacy= canonical=[^ ]' || {
        echo "smoke: on-to-off redirect legacy h2 regression failed: $preon" >&2
        ok=0
    }

    h2c_probe v1 0 || {
        echo "smoke: h2c PROXY v1 probe failed to connect/write" >&2
        ok=0
    }
    h2c_probe v2 1 || {
        echo "smoke: h2c PROXY v2 probe failed to connect/write" >&2
        ok=0
    }
    h2lines=0
    for _ in $(seq 1 20); do
        h2lines=$(grep -Fxc '/ 200 |0|0|m,s,p,a' "$WORKDIR/h2fp.log" 2>/dev/null || true)
        [ "$h2lines" = 2 ] && break
        sleep 0.25
    done
    [ "$h2lines" = 2 ] || {
        echo "smoke: h2c PROXY fingerprint regression failed; h2fp.log:" >&2
        cat "$WORKDIR/h2fp.log" >&2 2>/dev/null || true
        ok=0
    }
fi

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
