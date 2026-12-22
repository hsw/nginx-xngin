#!/usr/bin/env bash
# packaging/build.sh — build + validate + package xngin modules inside a
# distro container.  Invoked by .github/workflows/dist.yml; also runnable
# by hand:
#   docker run --rm -v $PWD:/src -v /tmp/out:/out -e TARGET=debian13 \
#       debian:13-slim bash /src/packaging/build.sh
#
# Produces in $OUT:
#   *.so              dynamic modules (stripped), named
#                     <soname>-<nginxver>-<lane>-<target>-<arch>.so
#   *.deb|*.rpm|*.apk native packages (module + modules-enabled conf)
#   buildinfo-*.txt   build provenance per lane
#
# Lanes:
#   distro   build against the distro's OWN nginx version, replicating its
#            `nginx -V` configure args so the module signature matches.
#            Ships ssl-fingerprint on every distro (floor verified <= 1.18;
#            stream flavour needs >= 1.25/1.26 for ngx_stream_ssl_srv_conf_t);
#            xngin only when the distro nginx is >= 1.29/1.30 — its floor is
#            a hard compile floor (1.28.3 lacks ngx_http_top_early_hints_filter
#            and headers_out.proxy_authenticate).
#   mainline build --with-compat against the newest nginx.org mainline
#   stable   build --with-compat against the newest nginx.org stable
#            (deb/rpm only — nginx.org publishes no apk repo)
#
# The xngin module and the ssl-fingerprint pair are mutually exclusive
# (both claim SSL app_data slot 0 + the single ctx msg-callback — co-load
# SIGSEGVs).  Packages declare the opposing family as a conflict and
# smoke validates each family separately — see docs/packaging.md.
set -euo pipefail

SRC="${SRC:-/src}"
OUT="${OUT:-/out}"
BUILD=/tmp/xngin-build
TARGET="${TARGET:?set TARGET (e.g. debian13, ubuntu24.04, almalinux9, alpine3.24)}"
SKIP_ORG="${SKIP_ORG:-0}"
SKIP_DISTRO="${SKIP_DISTRO:-0}"
SKIP_SMOKE="${SKIP_SMOKE:-0}"
GNUPGHOME=/tmp/gnupg
export GNUPGHOME

XNGIN_FLOOR=1029000        # >= 1.29.x mainline / >= 1.30.x stable
STREAMFP_FLOOR=1025000     # stream preread needs ngx_stream_ssl_srv_conf_t

log()  { printf '\033[1;34m== %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m== WARN: %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[1;31m== FAIL: %s\033[0m\n' "$*" >&2; exit 1; }

. "$SRC/packaging/resolve-version.sh"

# ---------------------------------------------------------------- detect --

detect_family() {
    . /etc/os-release
    OSID="$ID"; OSREL="$VERSION_ID"
    CODENAME=""; ELVER=""; DEBARCH=""; RPMARCH=""; APKARCH=""
    case "$OSID" in
        debian|ubuntu)
            FAMILY=deb; DISTRO_FAMILY="$OSID"; CODENAME="$VERSION_CODENAME"
            DEBARCH=$(dpkg --print-architecture); ARCH="$DEBARCH" ;;
        almalinux|rocky|centos|rhel)
            FAMILY=rpm; ELVER="${OSREL%%.*}"; RPMARCH=$(uname -m)
            [ "$RPMARCH" = aarch64 ] && ARCH=arm64 || ARCH=amd64 ;;
        alpine)
            FAMILY=apk; APKARCH=$(uname -m)
            [ "$APKARCH" = aarch64 ] && ARCH=arm64 || ARCH=amd64 ;;
        *) die "unsupported distro ID=$OSID" ;;
    esac
    log "target=$TARGET family=$FAMILY os=$OSID-$OSREL codename=${CODENAME:-${ELVER:+el$ELVER}} arch=$ARCH"
}

# ------------------------------------------------------------- packages --

install_deps() {
    log "installing build deps ($FAMILY)"
    case "$FAMILY" in
        deb)
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq
            apt-get install -y -qq --no-install-recommends \
                build-essential curl ca-certificates gnupg xz-utils \
                libpcre2-dev zlib1g-dev libssl-dev \
                dpkg-dev procps nginx openssl
            # extras so the distro `nginx -V` replay's =dynamic modules
            # (xslt/gd/geoip/perl) configure; absent candidates degrade to
            # the compat fallback.  libxml2 was renamed on Ubuntu 26.x and
            # libpcre3-dev only exists on PCRE1-era distros.
            local p
            for p in libxml2 libxml2-16 libxslt1-dev libgd-dev \
                     libgeoip-dev libperl-dev libnginx-mod-stream \
                     libpcre3-dev; do
                apt-get install -y -qq --no-install-recommends "$p" \
                    >/dev/null 2>&1 || true
            done
            ;;
        rpm)
            dnf install -y -q epel-release || true
            dnf config-manager --set-enabled crb 2>/dev/null \
                || dnf config-manager --set-enabled powertools 2>/dev/null \
                || true
            dnf install -y -q --allowerasing gcc make curl ca-certificates gnupg2 \
                pcre2-devel zlib-devel openssl-devel rpm-build nginx \
                openssl procps-ng tar gzip
            dnf install -y -q libxslt-devel gd-devel GeoIP-devel \
                perl-devel perl-ExtUtils-Embed || true
            dnf install -y -q nginx-mod-stream || true  # split-out stream core
            dnf install -y -q pcre-devel || true        # old EPEL nginx links PCRE1
            dnf install -y -q redhat-rpm-config || true # nginx -V replays may need -specs
            ;;
        apk)
            apk add -q bash alpine-sdk curl gnupg pcre2-dev zlib-dev \
                openssl-dev nginx openssl coreutils xz procps \
                libxslt-dev gd-dev geoip-dev perl-dev
            apk add -q nginx-mod-stream || true
            # nginx <3.23 lacks --with-compat, so the -V replay must pass
            # --with-file-aio's probe — needs linux/aio_abi.h
            apk add -q linux-headers || true
            ;;
    esac
}

distro_nginx_info() {
    NGINX_BIN=$(command -v nginx || echo /usr/sbin/nginx)
    VD=$("$NGINX_BIN" -v 2>&1 | sed 's/.*nginx\///;s/ .*//')
    VDN=$(ver_num "$VD")
    CONFARGS=$("$NGINX_BIN" -V 2>&1 | sed -n 's/.*configure arguments: //p')
    [ -n "$VD" ] && [ -n "$CONFARGS" ] || die "cannot read nginx -V"
    case "$FAMILY" in
        deb) VDPKG=$(dpkg-query -W -f='${Version}' nginx-common 2>/dev/null \
                  || dpkg-query -W -f='${Version}' nginx) ;;
        rpm) VDPKG=$(rpm -q --qf '%{VERSION}-%{RELEASE}' nginx) ;;
        apk) VDPKG=$(apk list -i nginx | awk 'NR==1{print $1}' | sed 's/^nginx-//') ;;
    esac
    log "distro nginx: $VD (pkg $VDPKG)"
    log "confargs: ${CONFARGS:0:100}..."
}

# --------------------------------------------------------------- fetch --

fetch_nginx() {
    # $1 = version; echoes extracted source dir.  All logging -> stderr.
    local v="$1" k
    local d="$BUILD/src-$v"
    mkdir -p "$BUILD" "$GNUPGHOME"; chmod 700 "$GNUPGHOME"
    if [ ! -f "$BUILD/nginx-$v.tar.gz" ]; then
        curl -fsSL "https://nginx.org/download/nginx-$v.tar.gz" \
             -o "$BUILD/nginx-$v.tar.gz" >&2 || return 1
        curl -fsSL "https://nginx.org/download/nginx-$v.tar.gz.asc" \
             -o "$BUILD/nginx-$v.tar.gz.asc" >&2 || return 1
    fi
    if [ ! -f "$BUILD/.keys-imported" ]; then
        # release tarballs are signed by nginx's developer keys (pre-1.23:
        # Maxim Dounin's).  Only the vendored copies are trusted: a key
        # fetched from nginx.org could be replaced together with the
        # tarball it signs.  gpg accepts a good signature of a key that
        # has expired since, which old releases need (docs/packaging.md)
        for k in "$SRC"/packaging/keys/*.key; do
            gpg --import --batch "$k" >/dev/null 2>&1 \
                || warn "cannot import $k"
        done
        touch "$BUILD/.keys-imported"
    fi
    gpg --batch --verify "$BUILD/nginx-$v.tar.gz.asc" "$BUILD/nginx-$v.tar.gz" \
        > "$BUILD/verify-$v.log" 2>&1 || { cat "$BUILD/verify-$v.log" >&2; return 1; }
    grep -q "Good signature" "$BUILD/verify-$v.log" || {
        cat "$BUILD/verify-$v.log" >&2; return 1; }
    rm -rf "$d"; mkdir -p "$d"
    tar xzf "$BUILD/nginx-$v.tar.gz" -C "$d" --strip-components=1
    echo "$d"
}

# ------------------------------------------------------------ configure --

configure_distro() {
    # replay the distro's own args (module signature replication); module
    # lists (--add-(dynamic-)module) aren't part of the signature and are
    # replaced by ours.  EXTRA_CC_OPT is merged into --with-cc-opt (used
    # by the signature-fix retry to inject ABI defines).
    local dir="$1"; shift
    local addons=("$@")
    eval "set -- $CONFARGS"
    local args=() ccopt="" a
    for a in "$@"; do
        case "$a" in
            --add-module=*|--add-dynamic-module=*) ;;
            --with-cc-opt=*) ccopt="${a#--with-cc-opt=}" ;;
            *) args+=("$a") ;;
        esac
    done
    [ -n "$ccopt${EXTRA_CC_OPT:-}" ] \
        && args+=(--with-cc-opt="$ccopt ${EXTRA_CC_OPT:-}")
    ( cd "$dir" && ./configure "${args[@]}" "${addons[@]}" ) && return 0

    # fallback: some distro flags can't replay here (--with-file-aio's
    # runtime probe, extra-lib module flags).  When the distro binary was
    # built --with-compat the signature is canonical — identical for the
    # same nginx version regardless of optional flags — so our own
    # canonical compat configure produces a loadable module.
    grep -q 'with-compat' <<<"$CONFARGS" || return 1
    warn "distro configure failed — falling back to canonical compat args"
    local relaxed=(--with-compat --with-http_ssl_module
                   --with-http_v2_module --with-stream
                   --with-stream_ssl_module --with-stream_ssl_preread_module)
    grep -q 'with-http_v3_module' <<<"$CONFARGS" \
        && relaxed+=(--with-http_v3_module)
    rm -rf "$dir/objs"
    ( cd "$dir" && ./configure "${relaxed[@]}" "${addons[@]}" ) || return 1
}

configure_org() {
    local dir="$1"
    local args=(--with-compat --with-http_ssl_module --with-http_v2_module
                --with-http_v3_module --with-http_auth_request_module
                --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module
                --add-dynamic-module="$SRC/module" --add-dynamic-module="$SRC/ssl-fingerprint")
    ( cd "$dir" && ./configure "${args[@]}" ) || return 1
}

# ------------------------------------------------------------------ out --

emit_so() {
    local so="$1" ver="$2" lane="$3" name out
    name=$(basename "$so" .so)
    out="$OUT/${name}-${ver}-${lane}-${TARGET}-${ARCH}.so"
    install -m 644 "$so" "$out"
    strip --strip-unneeded "$out" 2>/dev/null || true
    echo "$out"
}

write_buildinfo() {
    local lane="$1" ver="$2" conf="$3" mods="$4" h3="$5"
    {
        echo "target: $TARGET ($OSID $OSREL, $ARCH)"
        echo "lane: $lane"
        echo "nginx: $ver"
        echo "source sha256: $TARSHA256"
        echo "configure: $conf"
        echo "modules: $mods"
        echo "h3: $h3"
        echo "--- os-release"; grep PRETTY /etc/os-release || true
        echo "--- cc"; cc --version 2>/dev/null | head -1 || true
        echo "--- packages"
        case "$FAMILY" in
            deb) dpkg-query -W nginx nginx-common libssl-dev zlib1g-dev libpcre2-dev 2>/dev/null || true ;;
            rpm) rpm -q nginx openssl-devel zlib-devel pcre2-devel 2>/dev/null || true ;;
            apk) apk info -v nginx openssl-dev zlib-dev pcre2-dev 2>/dev/null || true ;;
        esac
    } > "$OUT/buildinfo-${lane}-${TARGET}-${ARCH}.txt"
}

# ---------------------------------------------------------------- smoke --

SMOKE_PORT=18443
smoke() {
    [ "$SKIP_SMOKE" = 1 ] && { warn "smoke skipped"; return 0; }
    local bin="$1" tag="$2"; shift 2
    local args=(--nginx "$bin" --workdir "$BUILD/smoke-$tag" --port "$SMOKE_PORT")
    if [ "${1:-}" = --expect-fail ]; then args+=(--expect-fail "$2"); shift 2; fi
    local so
    for so in "$@"; do args+=(--so "$so"); done
    SMOKE_PORT=$((SMOKE_PORT + 1))
    bash "$SRC/packaging/smoke.sh" "${args[@]}"
}

install_org_nginx() {
    local branch="$1" pkgver="$2" base
    base=$(org_repo_base "$branch") || return 1
    case "$FAMILY" in
        deb)
            install -d -m 0755 /usr/share/keyrings
            gpg --batch --yes --dearmor -o /usr/share/keyrings/nginx.gpg \
                < "$SRC/packaging/keys/nginx_signing.key"
            echo "deb [signed-by=/usr/share/keyrings/nginx.gpg] $base $CODENAME nginx" \
                > /etc/apt/sources.list.d/nginx-org.list
            apt-get update -qq
            apt-get install -y -qq --allow-downgrades "nginx=$pkgver"
            ;;
        rpm)
            cat > "/etc/yum.repos.d/nginx-org-$branch.repo" <<EOF
[nginx-org-$branch]
name=nginx.org $branch
baseurl=$base/
gpgcheck=1
enabled=1
gpgkey=file://$SRC/packaging/keys/nginx_signing.key
EOF
            # EPEL's nginx-core owns the same file paths — erase it first
            # (--allowerasing does not resolve file-level conflicts)
            dnf remove -y -q nginx nginx-core 2>/dev/null || true
            dnf install -y -q "nginx-$pkgver"
            ;;
    esac
}

# --------------------------------------------------------------- build --

DISTRO_EMITTED=()

build_target() {
    local lane="$1" ver="$2" pkgver="${3:-}"
    log "build: lane=$lane nginx=$ver pkg=${pkgver:-n/a}"
    local dir
    dir=$(fetch_nginx "$ver") || die "fetch/verify nginx-$ver failed"
    TARSHA256=$(sha256sum "$BUILD/nginx-$ver.tar.gz" | cut -d' ' -f1)

    local h3=no confdesc
    if [ "$lane" = distro ]; then
        local addons=(--add-dynamic-module="$SRC/ssl-fingerprint")
        [ "$VDN" -ge "$XNGIN_FLOOR" ] && addons+=(--add-dynamic-module="$SRC/module")
        configure_distro "$dir" "${addons[@]}" || die "configure (distro) nginx-$ver"
        confdesc="distro nginx -V args"
        grep -q 'with-http_v3_module' <<<"$CONFARGS" && h3=yes
    else
        # no retry without HTTP/3: the compat signature is the same either
        # way, so nothing later would notice such a module
        configure_org "$dir" || die "configure (org, with HTTP/3) nginx-$ver"
        h3=yes
        confdesc="--with-compat ssl v2 v3 stream+ssl"
    fi

    ( cd "$dir" && make -k modules -j"$(nproc)" ) || true

    # distro-lane signature check: load_module compares the .so's
    # NGX_MODULE_SIGNATURE string against the binary's.  Some distros set
    # compat-block ABI bits WITHOUT --with-compat (alpine <3.23 defines
    # NGX_HTTP_HEADERS in the binary); retry once injecting those defines
    # via --with-cc-opt (cc-opt doesn't affect the signature itself).
    if [ "$lane" = distro ]; then
        local want got
        want=$(strings "$NGINX_BIN" 2>/dev/null | grep -E '^8,[0-9]+,[0-9]+' | head -1)
        got=$(strings "$dir/objs/ngx_http_ssl_fingerprint_module.so" 2>/dev/null \
              | grep -E '^8,[0-9]+,[0-9]+' | head -1)
        if [ -n "$want" ] && [ -n "$got" ] && [ "$want" != "$got" ]; then
            warn "module sig $got != binary $want — retry with ABI defines"
            EXTRA_CC_OPT="-DNGX_HTTP_GZIP -DNGX_HTTP_DAV -DNGX_HTTP_REALIP \
                -DNGX_HTTP_X_FORWARDED_FOR -DNGX_HTTP_HEADERS \
                -DNGX_HTTP_UPSTREAM_ZONE -DNGX_STREAM_UPSTREAM_ZONE" \
                configure_distro "$dir" "${addons[@]}" \
                || die "configure retry (distro) nginx-$ver"
            ( cd "$dir" && make -k modules -j"$(nproc)" ) || true
            got=$(strings "$dir/objs/ngx_http_ssl_fingerprint_module.so" \
                  | grep -E '^8,[0-9]+,[0-9]+' | head -1)
            [ "$want" = "$got" ] \
                || die "module signature $got still != binary $want"
        fi
    fi

    local required=(ngx_http_ssl_fingerprint_module) m
    if [ "$lane" != distro ] || [ "$VDN" -ge "$XNGIN_FLOOR" ]; then
        required+=(ngx_http_xngin_module)
    fi
    local sos=()
    for m in "${required[@]}"; do
        [ -f "$dir/objs/$m.so" ] || die "required $m.so missing (lane=$lane nginx=$ver)"
        sos+=("$dir/objs/$m.so")
    done
    if [ -f "$dir/objs/ngx_stream_ssl_fingerprint_preread_module.so" ]; then
        sos+=("$dir/objs/ngx_stream_ssl_fingerprint_preread_module.so")
    else
        warn "stream fp module not built (lane=$lane nginx=$ver)"
    fi

    local emitted=() so
    for so in "${sos[@]}"; do emitted+=("$(emit_so "$so" "$ver" "$lane")"); done
    [ "$lane" = distro ] && DISTRO_EMITTED=("${emitted[@]}")

    # ---- smoke against the packaged binary ----
    local bin=""
    if [ "$lane" = distro ]; then
        bin="$NGINX_BIN"
    elif install_org_nginx "$lane" "$pkgver" >"$BUILD/orginstall-$lane.log" 2>&1; then
        bin=$(command -v nginx || echo /usr/sbin/nginx)
    else
        warn "nginx.org $lane pkg install failed — building objs/nginx for smoke"
        cat "$BUILD/orginstall-$lane.log" >&2 || true
        ( cd "$dir" && make -j"$(nproc)" ) && bin="$dir/objs/nginx" \
            || warn "no smoke binary for $lane"
    fi
    if [ -n "$bin" ]; then
        # distros that build stream as a dynamic module need its core .so
        # loaded before our stream fp module resolves ngx_stream_core_module
        local preload=() sc
        if [ "$lane" = distro ]; then
            for sc in /usr/lib/nginx/modules/ngx_stream_module.so \
                      /usr/lib64/nginx/modules/ngx_stream_module.so; do
                [ -f "$sc" ] && preload+=("$sc") && break
            done
        fi
        # xngin and the ssl-fingerprint pair MUST NOT co-load (both claim
        # SSL app_data slot 0 and the single ctx msg-callback) — smoke
        # each family separately
        local fp_sos=() xngin_sos=()
        for so in "${sos[@]}"; do
            case "$(basename "$so")" in
                *xngin*) xngin_sos+=("$so") ;;
                *)       fp_sos+=("$so") ;;
            esac
        done
        local ef=()
        if [ "$lane" = mainline ] && [ "${#DISTRO_EMITTED[@]}" -gt 0 ]; then
            ef=(--expect-fail "${DISTRO_EMITTED[0]}")
        fi
        smoke "$bin" "$lane-fp" "${ef[@]}" "${preload[@]}" "${fp_sos[@]}" \
            || die "smoke failed ($lane fp)"
        if [ "${#xngin_sos[@]}" -gt 0 ]; then
            smoke "$bin" "$lane-xngin" "${xngin_sos[@]}" \
                || die "smoke failed ($lane xngin)"
        fi
    else
        warn "smoke skipped for $lane"
    fi

    write_buildinfo "$lane" "$ver" "$confdesc" "$(basename -a "${sos[@]}" | tr '\n' ' ')" "$h3"
    package_target "$lane" "$ver" "$pkgver" "${sos[@]}"
    # org lanes: nginx.org's nginx.conf includes no module directory, so
    # there is no conf for `nginx -t` to check
    if [ "$lane" = distro ]; then
        install_check fp
        install_check xngin
    fi
}

# -------------------------------------------------------------- package --

pkg_basename() {  # lane, module base -> package name
    if [ "$1" = distro ] && [ "$FAMILY" = deb ]; then
        case "$2" in
            ngx_http_xngin_module) echo libnginx-mod-http-xngin ;;
            ngx_http_ssl_fingerprint_module) echo libnginx-mod-http-ssl-fingerprint ;;
            ngx_stream_ssl_fingerprint_preread_module) echo libnginx-mod-stream-ssl-fingerprint ;;
        esac
    elif [ "$FAMILY" = apk ]; then
        case "$2" in
            ngx_http_xngin_module) echo nginx-mod-xngin ;;
            ngx_http_ssl_fingerprint_module) echo nginx-mod-ssl-fingerprint ;;
            ngx_stream_ssl_fingerprint_preread_module) echo nginx-mod-stream-ssl-fingerprint ;;
        esac
    else
        case "$2" in
            ngx_http_xngin_module) echo nginx-module-xngin ;;
            ngx_http_ssl_fingerprint_module) echo nginx-module-ssl-fingerprint ;;
            ngx_stream_ssl_fingerprint_preread_module) echo nginx-module-stream-ssl-fingerprint ;;
        esac
    fi
}
short_name() {
    case "$1" in
        ngx_http_xngin_module) echo http-xngin ;;
        ngx_http_ssl_fingerprint_module) echo http-ssl-fingerprint ;;
        ngx_stream_ssl_fingerprint_preread_module) echo stream-ssl-fingerprint ;;
    esac
}
modconf_name() {  # module-conf filename; stream-fp must sort AFTER the
    # stream core conf in the include glob on every family
    case "$FAMILY:$1" in
        rpm:ngx_stream_ssl_fingerprint_preread_module)
            echo "mod-stream_ssl-fingerprint.conf" ;;   # '_' > '.' sorts
        rpm:*)  echo "mod-$(short_name "$1").conf" ;;
        *)
            local n=50
            [ "$1" = ngx_stream_ssl_fingerprint_preread_module ] && n=70
            echo "$n-mod-$(short_name "$1").conf" ;;
    esac
}
stage_files() {  # $1 stage root, $2 module base, $3 so path
    local mdir cdir
    case "$FAMILY" in
        rpm) mdir=usr/lib64/nginx/modules ;;
        *)   mdir=usr/lib/nginx/modules ;;
    esac
    case "$FAMILY" in
        apk) cdir=etc/nginx/modules ;;
        rpm) cdir=usr/share/nginx/modules ;;
        *)   cdir=etc/nginx/modules-enabled ;;
    esac
    install -D -m 755 "$3" "$1/$mdir/$2.so"
    strip --strip-unneeded "$1/$mdir/$2.so" 2>/dev/null || true
    mkdir -p "$1/$cdir"
    echo "load_module /$mdir/$2.so;" > "$1/$cdir/$(modconf_name "$2")"
}

# package description text, one line per output line.  nginx.org's
# nginx.conf includes no module directory, so the installed load_module
# conf has no effect there; the distros' own nginx.conf does include it.
# $1 = module base
pkg_notes() {
    local mdir=/usr/lib/nginx/modules
    [ "$FAMILY" = rpm ] && mdir=/usr/lib64/nginx/modules
    if [ "$lane" != distro ]; then
        echo "The nginx.conf of nginx.org's nginx does not load this module by"
        echo "itself: add this line at the top of /etc/nginx/nginx.conf:"
        echo "load_module $mdir/$1.so;"
    fi
    echo "Built and attested by CI; verify the package file with"
    echo "gh attestation verify <file> --repo ne4u/nginx-xngin"
}

# extra runtime deps a module needs beyond the nginx core package;
# $1 = module base.  Stream core is only a separate package on distro
# builds (nginx.org links it statically).
mod_dep() {
    [ "$lane" != distro ] && return 0
    case "$FAMILY:$1" in
        deb:ngx_stream_ssl_fingerprint_preread_module) echo "libnginx-mod-stream" ;;
        rpm:ngx_stream_ssl_fingerprint_preread_module) echo "nginx-mod-stream" ;;
        apk:ngx_stream_ssl_fingerprint_preread_module) echo "nginx-mod-stream" ;;
    esac
}

# packages of the OPPOSING family — xngin and the ssl-fingerprint pair
# both claim SSL app_data slot 0 and the single ctx msg-callback, so
# they must never be installed together (co-load SIGSEGVs workers).
# $1 = module base; echoes one package name per line.  A Conflicts on a
# package that isn't built on this lane (distro xngin below floor) is
# harmless — package managers ignore absent names.
mod_conflicts() {
    case "$1" in
        ngx_http_xngin_module)
            pkg_basename "$lane" ngx_http_ssl_fingerprint_module
            pkg_basename "$lane" ngx_stream_ssl_fingerprint_preread_module ;;
        *) pkg_basename "$lane" ngx_http_xngin_module ;;
    esac
}

PACKAGED=()  # "module base|package name|stage root|package file" per package

package_target() {
    local lane="$1" ver="$2" pkgver="${3:-}"; shift 3
    PACKAGED=()
    local so base pkg stage out
    for so in "$@"; do
        base=$(basename "$so" .so)
        pkg=$(pkg_basename "$lane" "$base")
        local xdep; xdep=$(mod_dep "$base")
        local conflicts; conflicts=$(mod_conflicts "$base" | paste -sd, - | tr -d ' ')
        case "$FAMILY" in
            deb)
                local v d
                if [ "$lane" = distro ]; then v="${VDPKG}-xngin1"; d="nginx-common (= $VDPKG)"
                else v="${pkgver}-xngin1"; d="nginx (= $pkgver)"; fi
                [ -n "$xdep" ] && d="$d, $xdep"
                stage="$BUILD/deb-$pkg"; rm -rf "$stage"; mkdir -p "$stage/DEBIAN"
                stage_files "$stage" "$base" "$so"
                cat > "$stage/DEBIAN/control" <<EOF
Package: $pkg
Version: $v
Architecture: $DEBARCH
Maintainer: xngin <noreply@dev.invalid>
Depends: $d
Conflicts: $conflicts
Section: httpd
Priority: optional
Description: xngin $base dynamic module for nginx $ver ($lane build)
$(pkg_notes "$base" | sed 's/^/ /')
EOF
                out="$OUT/${pkg}_${v}_${DEBARCH}.deb"
                dpkg-deb --root-owner-group -b "$stage" "$out" || die "dpkg-deb $pkg"
                ;;
            rpm)
                local depver top
                # distro nginx-core provides nginx(abi); nginx.org packages
                # carry epoch 2
                if [ "$lane" = distro ]; then depver="nginx(abi) = $VD"
                else depver="nginx = 2:$pkgver"; fi
                top="$BUILD/rpm-$pkg"; rm -rf "$top"
                mkdir -p "$top"/{BUILD,RPMS,SOURCES,SPECS}
                stage="$top/payload"; mkdir -p "$stage"
                stage_files "$stage" "$base" "$so"
                ( cd "$stage" && tar cf - . ) > "$top/SOURCES/payload.tar"
                cat > "$top/SPECS/$pkg.spec" <<EOF
Name: $pkg
Version: $ver
Release: 1.el${ELVER}.xngin
Summary: xngin $base dynamic module for nginx
License: Apache-2.0 AND LicenseRef-Commons-Clause
Group: System Environment/Daemons
Requires: $depver${xdep:+
Requires: $xdep}
$(mod_conflicts "$base" | sed 's/^/Conflicts: /')
%define debug_package %{nil}
%global __os_install_post %{nil}
%description
xngin $base dynamic module for nginx ($lane build).
$(pkg_notes "$base")
%install
mkdir -p %{buildroot}
tar xf %{_sourcedir}/payload.tar -C %{buildroot}
%files
/usr/lib64/nginx/modules/$base.so
/usr/share/nginx/modules/$(modconf_name "$base")
EOF
                rpmbuild -bb --define "_topdir $top" "$top/SPECS/$pkg.spec" \
                    > "$top/build.log" 2>&1 || { cat "$top/build.log" >&2; die "rpmbuild $pkg"; }
                find "$top/RPMS" -name '*.rpm' -exec cp {} "$OUT/" \;
                out=$(find "$top/RPMS" -name '*.rpm')
                ;;
            apk)
                [ "$lane" != distro ] && continue
                stage="$BUILD/apk-$pkg"; rm -rf "$stage"; mkdir -p "$stage"
                stage_files "$stage" "$base" "$so"
                # $TARGET: Alpine releases can ship the same nginx version
                # with incompatible module signatures (3.22 and 3.23)
                out="$OUT/${pkg}-${VD}-r0.${TARGET}.${APKARCH}.apk"
                # one value: of a repeated depends: mkpkg keeps the last
                local deps="nginx~=$VD${xdep:+ $xdep}"
                while IFS= read -r cp; do
                    deps+=" !$cp"
                done < <(mod_conflicts "$base")
                if apk --version | grep -q "apk-tools 3"; then
                    # apk3 (alpine >= 3.23): native package builder
                    apk mkpkg --files "$stage" -o "$out" \
                        --info name:"$pkg" --info version:"${VD}-r0" \
                        --info arch:"$APKARCH" \
                        --info description:"xngin $base dynamic module for nginx" \
                        --info license:"Apache-2.0 AND LicenseRef-Commons-Clause" \
                        --info url:https://github.com/ne4u/nginx-xngin \
                        --info depends:"$deps" || die "apk mkpkg $pkg"
                else
                    # apk2 (alpine 3.22): two concatenated gzip streams, as
                    # abuild writes them: the control tar without its
                    # end-of-archive blocks (--cut), then the data tar with
                    # a checksum per file (--hash).  .PKGINFO names the
                    # sha256 of the compressed data stream; without it apk
                    # refuses the package ("BAD signature")
                    local sz=$(( $(du -sk "$stage" | cut -f1) * 1024 ))
                    local ctl="$stage.control" data="$stage.data.tar.gz"
                    rm -rf "$ctl"; mkdir -p "$ctl"
                    ( cd "$stage" \
                        && tar --format=posix --owner=root:0 --group=root:0 \
                               -cf - etc usr \
                        | { abuild-tar --hash || [ $? = 1 ]; } \
                        | gzip -n -9 > "$data" ) \
                        || die "apk data tar $pkg"
                    # abuild-tar --hash returns 1 at the end of its input
                    # even on success, so look at what it wrote instead
                    ( cd "$stage" && find etc usr -type f \
                        | tar -dzf "$data" -T - ) \
                        || die "apk data tar $pkg differs from its files"
                    cat > "$ctl/.PKGINFO" <<EOF
pkgname = $pkg
pkgver = ${VD}-r0
pkgdesc = xngin $base dynamic module for nginx
url = https://github.com/ne4u/nginx-xngin
builddate = $(date +%s)
packager = xngin CI
size = $sz
arch = $APKARCH
origin = $pkg
maintainer = xngin CI
license = Apache-2.0 AND LicenseRef-Commons-Clause
depend = nginx~=$VD${xdep:+
depend = $xdep}
$(mod_conflicts "$base" | sed 's/^/depend = !/')
datahash = $(sha256sum "$data" | cut -d' ' -f1)
EOF
                    ( cd "$ctl" \
                        && tar --format=posix --owner=root:0 --group=root:0 \
                               -cf - .PKGINFO \
                        | abuild-tar --cut | gzip -n -9 | cat - "$data" > "$out" ) \
                        || die "apk control tar $pkg"
                fi
                ;;
        esac
        PACKAGED+=("$base|$pkg|$stage|$out")
    done
}

# Install the packages of one family (the two conflict) with the distro's
# package manager, check that every packaged file arrived unchanged and
# that the distro's own nginx.conf loads the modules, then remove them.
install_check() {  # $1 = fp|xngin; reads PACKAGED
    [ "$SKIP_SMOKE" = 1 ] && { warn "install check skipped ($1)"; return 0; }
    local e base pkg stage file f conf
    local pkgs=() files=() bases=() stages=()
    for e in "${PACKAGED[@]}"; do
        IFS='|' read -r base pkg stage file <<<"$e"
        case "$1:$base" in
            xngin:*xngin*) ;;
            xngin:*|fp:*xngin*) continue ;;
        esac
        pkgs+=("$pkg"); files+=("$file"); bases+=("$base"); stages+=("$stage")
    done
    [ "${#pkgs[@]}" -gt 0 ] || return 0

    log "install check ($1): ${pkgs[*]}"
    case "$FAMILY" in
        deb) dpkg -i "${files[@]}" ;;
        rpm) rpm -i "${files[@]}" ;;
        apk)
            # must come back as a dependency of the stream fp package
            apk del -q nginx-mod-stream || true
            apk add --allow-untrusted "${files[@]}" ;;
    esac || die "package install failed ($1)"

    for stage in "${stages[@]}"; do
        while IFS= read -r f; do
            cmp "$stage/$f" "/$f" || die "/$f missing or changed after install"
        done < <(cd "$stage" && find . -type f ! -path './DEBIAN/*' | sed 's|^\./||')
    done

    # -T: also dump the config, to see that it really includes our conf
    conf=$("$NGINX_BIN" -T 2>"$BUILD/install-$1.log") \
        || { cat "$BUILD/install-$1.log" >&2; die "nginx -t with installed packages ($1)"; }
    for base in "${bases[@]}"; do
        grep -q "^load_module .*/$base\.so;" <<<"$conf" \
            || die "$base is installed but nginx.conf does not load it"
    done

    case "$FAMILY" in
        deb) dpkg --purge "${pkgs[@]}" ;;
        rpm) rpm -e "${pkgs[@]}" ;;
        apk) apk del "${pkgs[@]}" ;;
    esac || die "package removal failed ($1)"
}

# ----------------------------------------------------------------- main --

mkdir -p "$OUT" "$BUILD"
detect_family
install_deps
distro_nginx_info

if [ "$SKIP_DISTRO" != 1 ]; then
    build_target distro "$VD"
fi

if [ "$FAMILY" != apk ] && [ "$SKIP_ORG" != 1 ]; then
    for branch in mainline stable; do
        res=$(resolve_org_version "$branch") \
            || { warn "cannot resolve nginx.org $branch on $TARGET — skipping"; continue; }
        pkgv="${res%% *}"; nv="${res##* }"
        log "resolved nginx.org $branch: $nv (pkg $pkgv)"
        build_target "$branch" "$nv" "$pkgv"
    done
fi

log "artifacts:"
ls -la "$OUT"
log "DONE"
