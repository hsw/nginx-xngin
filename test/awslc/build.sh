#!/bin/bash
# AWS-LC lane: build nginx + ngx_http_xngin_module against AWS-LC and run
# the integration suite against that build.
#
#   test/awslc/build.sh            # latest AWS-LC release tag, build + test
#   AWSLC_TAG=v5.15.0 ./build.sh   # pinned tag (CI pins one in ci.yml)
#   RUN_TESTS=0 ./build.sh         # build only; prints env exports
#   QUIC=0 ./build.sh              # drop --with-http_v3_module
#   COVERAGE=1 ./build.sh          # gcov build (--coverage -O0 -g); the
#                                  # suite runs with XNGIN_COVERAGE=1, then
#                                  # gcovr --root <repo> --filter module/
#                                  #   <work>/nginx-<ver>/objs/addon/module
#
# XNGIN_AWSLC_WORK picks the work dir (default /tmp/nginx-awslc). The
# nginx tree in it is rebuilt in place: give a coverage build its own
# work dir, or it replaces the plain build there.
#
# Needs cmake, a C toolchain, Go and Perl (AWS-LC codegen). With no system
# cmake:  python3 -m venv /tmp/awslc-tools
#         /tmp/awslc-tools/bin/pip install cmake ninja
#         PATH=/tmp/awslc-tools/bin:$PATH test/awslc/build.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${XNGIN_AWSLC_WORK:-/tmp/nginx-awslc}"
NGINX_VER="${NGINX_VER:-1.31.8}"
AWSLC_TAG="${AWSLC_TAG:-latest}"
QUIC="${QUIC:-1}"
COVERAGE="${COVERAGE:-0}"
RUN_TESTS="${RUN_TESTS:-1}"
CMAKE="${CMAKE:-cmake}"

mkdir -p "$WORK"

# --- 1. resolve the AWS-LC tag (only vN.N.N tags; FIPS tags are
#        AWS-LC-FIPS-* and are filtered out by the glob + regex)
if [ "$AWSLC_TAG" = latest ]; then
    AWSLC_TAG=$(git ls-remote --tags https://github.com/aws/aws-lc.git \
        'refs/tags/v[0-9]*' \
        | awk -F/ '{print $3}' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' \
        | sort -V | tail -1)
    [ -n "$AWSLC_TAG" ] || { echo "could not resolve latest AWS-LC tag" >&2; exit 1; }
fi
# hard floor: v1.58.0 — v1.56+ defines SSL_CLIENT_HELLO_SUCCESS so the
# module takes the real path, but SSL_client_hello_get0_legacy_version /
# SSL_client_hello_get1_extensions_present (ngx_http_xngin_tls.c) only
# exist from v1.58.0; v1.56-1.57 fails to compile, <1.56 silently stubs
# out all TLS fingerprinting.
floor=$(printf '%s\nv1.58.0\n' "$AWSLC_TAG" | sort -V | head -1)
if [ "$floor" != "v1.58.0" ]; then
    echo "AWS-LC $AWSLC_TAG is below the v1.58.0 floor" >&2
    exit 1
fi
echo "== AWS-LC $AWSLC_TAG"

# --- 2. fetch, build + install AWS-LC, unless an install of the same
#        tag is already there (CI restores awslc-install from its cache).
#        The tag is stamped into the install dir so a reused $WORK with
#        another AWSLC_TAG rebuilds instead of testing the old library.
STAMP="$WORK/awslc-install/.awslc-tag"
if [ ! -f "$WORK/awslc-install/lib/libssl.a" ] \
   || [ "$(cat "$STAMP" 2>/dev/null)" != "$AWSLC_TAG" ]; then
    rm -rf "$WORK/awslc-install" "$WORK/aws-lc-build"
    if [ ! -d "$WORK/aws-lc-$AWSLC_TAG" ]; then
        curl -fsSL \
            "https://github.com/aws/aws-lc/archive/refs/tags/$AWSLC_TAG.tar.gz" \
            | tar -xz -C "$WORK"
        mv "$WORK/aws-lc-${AWSLC_TAG#v}" "$WORK/aws-lc-$AWSLC_TAG"
    fi
    GEN_ARGS=()
    if command -v ninja >/dev/null; then GEN_ARGS=(-G Ninja); fi
    "$CMAKE" -S "$WORK/aws-lc-$AWSLC_TAG" -B "$WORK/aws-lc-build" \
        "${GEN_ARGS[@]}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_TESTING=OFF \
        -DCMAKE_INSTALL_PREFIX="$WORK/awslc-install"
    "$CMAKE" --build "$WORK/aws-lc-build" --target install \
        -j"$(sysctl -n hw.ncpu 2>/dev/null || nproc)"
    echo "$AWSLC_TAG" > "$STAMP"
fi

# --- 3. fresh nginx tree — never reuse an OpenSSL-configured tree:
#        ./configure args must be identical across rebuilds or the
#        module .so signature mismatches and load_module fails.
if [ ! -d "$WORK/nginx-$NGINX_VER" ]; then
    curl -fsSL "https://nginx.org/download/nginx-$NGINX_VER.tar.gz" \
        | tar -xz -C "$WORK"
fi

AWSLC_INC="$WORK/awslc-install/include"
# static .a paths are linker-portable (ld64 has no -l:) and need no
# runtime library path.  -L must ALSO point at the AWS-LC libdir:
# nginx's openssl feature check appends its own -lssl -lcrypto to
# CORE_LIBS, and without the -L it resolves to a system/Homebrew
# OpenSSL dylib — AWS-LC installs only .a here so -lssl stays static.
AWSLC_LIBS="$WORK/awslc-install/lib/libssl.a $WORK/awslc-install/lib/libcrypto.a"

CC_OPT="-I$AWSLC_INC"
LD_OPT="-L$WORK/awslc-install/lib $AWSLC_LIBS"
if [ -d /opt/homebrew/include ]; then
    # Homebrew pcre2 / brotli, same as the OpenSSL lane
    CC_OPT="$CC_OPT -I/opt/homebrew/include"
    LD_OPT="$LD_OPT -L/opt/homebrew/lib"
fi
if [ "$COVERAGE" = 1 ]; then
    CC_OPT="$CC_OPT --coverage -O0 -g"
    LD_OPT="$LD_OPT --coverage"
fi

V3_FLAG=--with-http_v3_module
[ "$QUIC" = 1 ] || V3_FLAG=

cd "$WORK/nginx-$NGINX_VER"
./configure --add-dynamic-module="$REPO/module" \
    --with-http_ssl_module --with-http_v2_module $V3_FLAG \
    --with-http_slice_module --with-http_auth_request_module \
    --with-cc-opt="$CC_OPT" \
    --with-ld-opt="$LD_OPT" \
    --prefix="$WORK/install"
make modules -j"$(sysctl -n hw.ncpu 2>/dev/null || nproc)"
make -j"$(sysctl -n hw.ncpu 2>/dev/null || nproc)"
make install

NGINX_BIN="$WORK/install/sbin/nginx"
MODULE_SO="$WORK/nginx-$NGINX_VER/objs/ngx_http_xngin_module.so"
# fail if the build fell back to another TLS library (a stray system
# OpenSSL on the include/library path) or lost HTTP/3
vout=$("$NGINX_BIN" -V 2>&1)
printf '%s\n' "$vout"
if ! grep -q '^built with .*AWS-LC' <<<"$vout"; then
    echo "nginx is not built with AWS-LC" >&2
    exit 1
fi
if [ "$QUIC" = 1 ] && ! grep -q -- '--with-http_v3_module' <<<"$vout"; then
    echo "nginx is built without http_v3_module (QUIC=1)" >&2
    exit 1
fi

# a coverage build's tests wait for nginx to exit, so its counters are
# written before the next test starts
if [ "$COVERAGE" = 1 ]; then
    export XNGIN_COVERAGE=1
fi

if [ "$RUN_TESTS" = 1 ]; then
    exec env XNGIN_NGINX_BIN="$NGINX_BIN" XNGIN_MODULE_SO="$MODULE_SO" \
        python3 -m pytest "$REPO/test/cases" -q
else
    echo "export XNGIN_NGINX_BIN=\"$NGINX_BIN\""
    echo "export XNGIN_MODULE_SO=\"$MODULE_SO\""
    if [ "$COVERAGE" = 1 ]; then
        echo "export XNGIN_COVERAGE=1"
    fi
fi
