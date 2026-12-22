# packaging/resolve-version.sh — query the distro's package repos for the
# newest nginx package version available on a given branch.  Sourced by
# build.sh; expects curl + (zcat or xz) on PATH.
#
#   resolve_org_version <mainline|stable>
#       prints "PKGVER NGINXVER" e.g. "1.31.10-1~bookworm 1.31.10" or
#       "1.31.10-1.el9.ngx 1.31.10"; fails on any other version format.
#
# FAMILY/OSREL/ARCH must be set by the caller (see build.sh detect_family).

org_repo_base() {
    # $1 = mainline|stable -> nginx.org repo base URL for this distro
    local branch="$1" sub=""
    [ "$branch" = mainline ] && sub="mainline/"
    case "$FAMILY" in
        deb)  echo "https://nginx.org/packages/${sub}${DISTRO_FAMILY}" ;;
        rpm)  echo "https://nginx.org/packages/${sub}rhel/${ELVER}/${RPMARCH}" ;;
        *)    return 1 ;;
    esac
}

# The version comes from repository metadata nothing has verified yet and
# goes into shell words, URLs and an RPM spec, where %(...) runs a command:
# print it only in the plain <x.y.z>-<release> form.
print_org_version() {
    local LC_ALL=C re='^[0-9]+\.[0-9]+\.[0-9]+-[A-Za-z0-9.+~_]+$'
    [[ "$1" =~ $re ]] || return 1
    printf '%s %s\n' "$1" "${1%%-*}"
}

resolve_org_version() {
    local branch="$1" base
    base=$(org_repo_base "$branch") || return 1
    case "$FAMILY" in
        deb)
            local pkgs
            # nginx.org publishes Packages.xz; older dists may only have .gz
            pkgs=$(curl -fsSL "$base/dists/${CODENAME}/nginx/binary-${DEBARCH}/Packages.xz" 2>/dev/null | xz -dc 2>/dev/null) \
            || pkgs=$(curl -fsSL "$base/dists/${CODENAME}/nginx/binary-${DEBARCH}/Packages.gz" 2>/dev/null | zcat 2>/dev/null) \
            || return 1
            # newest "nginx" binary package version, e.g. 1.31.10-1~bookworm
            local ver
            ver=$(printf '%s\n' "$pkgs" \
                  | awk '/^Package: nginx$/{f=1;next} f&&/^Version:/{print $2; f=0}' \
                  | sort -V | tail -1)
            print_org_version "$ver"
            ;;
        rpm)
            local repomd primary
            primary=$(curl -fsSL "$base/repodata/primary.xml.gz" 2>/dev/null \
                      | zcat 2>/dev/null) || {
                # fall back to repomd.xml -> primary location
                repomd=$(curl -fsSL "$base/repodata/repomd.xml" 2>/dev/null) || return 1
                local loc
                loc=$(printf '%s' "$repomd" \
                      | grep 'type="primary"' -A4 \
                      | sed -n 's/.*href="\([^"]*\)".*/\1/p' | head -1)
                [ -z "$loc" ] && return 1
                primary=$(curl -fsSL "$base/$loc" 2>/dev/null \
                          | zcat 2>/dev/null) || return 1
            }
            local ver rel
            # <name>nginx</name> ... <version epoch="0" ver="X" rel="Y"/>
            ver=$(printf '%s' "$primary" \
                  | awk '/<name>nginx<\/name>/{f=1}
                         f&&/<version /{match($0,/ver="[^"]*"/); v=substr($0,RSTART+5,RLENGTH-6);
                                       match($0,/rel="[^"]*"/); r=substr($0,RSTART+5,RLENGTH-6);
                                       print v"-"r; f=0}' \
                  | sort -V | tail -1)
            print_org_version "$ver"
            ;;
    esac
}

# version string "1.30.4-2ubuntu1" -> integer like nginx's nginx_version
ver_num() {
    local v="${1%%-*}" major minor patch
    IFS=. read -r major minor patch <<EOF
$v
EOF
    printf '%d\n' "$(( ${major:-0} * 1000000 + ${minor:-0} * 1000 + ${patch:-0} ))"
}
