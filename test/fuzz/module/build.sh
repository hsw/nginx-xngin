#!/bin/sh
# Build the module's libFuzzer harnesses against a configured and built
# nginx source tree.
#
#   test/fuzz/module/build.sh <nginx tree> [out dir]
#
# The tree (also NGINX_SRC) must have run ./configure and
# `make -f objs/Makefile binary`. Harness and module parser sources are
# compiled with clang -fsanitize=fuzzer,address,undefined, using the
# tree's include dirs (ALL_INCS) and its -D defines (CFLAGS); they link
# against the tree's objs/nginx objects minus objs/src/core/nginx.o
# (main; fz_common.c stands in for its other symbols) and its libraries.
# Core objects built with sanitizers must come from clang: gcc's
# sanitizer runtime does not mix with clang's. Unsanitized ones from
# any compiler link.
#
# Out dir default: <tree>/objs/xngin-fuzz; one fuzz_<target> per
# harness. Env: FUZZ_CC (default clang), FUZZ_EXTRA_CFLAGS (appended to
# the compile and link flags, e.g. -fprofile-instr-generate
# -fcoverage-mapping).

set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)

src=${1:-${NGINX_SRC:-}}
if [ -z "$src" ]; then
    echo "usage: $0 <configured nginx tree> [out dir]" >&2
    exit 2
fi
src=$(cd "$src" && pwd)
out=${2:-$src/objs/xngin-fuzz}
cc=${FUZZ_CC:-clang}
mk=$src/objs/Makefile

# harness name : module sources it needs (comma-separated); a harness
# defines the few module symbols its sources reference but it does not
# link (ngx_http_xngin_module and the like) itself
TARGETS="ja4t:ngx_http_xngin_ja4t.c
ja4:ngx_http_xngin_tls.c,ngx_http_xngin_h2fp.c,ngx_http_xngin_huffman.c,ngx_http_xngin_ja4t.c
h2fp:ngx_http_xngin_h2fp.c,ngx_http_xngin_huffman.c,ngx_http_xngin_ja4t.c
xnap:ngx_http_xngin_proto.c"

if [ ! -f "$mk" ] || [ ! -f "$src/objs/ngx_auto_config.h" ]; then
    echo "$src is not configured (no objs/Makefile)" >&2
    exit 1
fi

# objs/nginx link recipe: objects and libraries
link=$(awk '
    /^\t\$\(LINK\) -o objs\/nginx/ { on = 1; next }
    on && /^[ \t]*$/ { exit }
    on { gsub(/\\$/, ""); print }
' "$mk")

objs=
libs=
for t in $link; do
    case $t in
    objs/src/core/nginx.o) ;;
    *.o)  objs="$objs $src/$t" ;;
    -*)   libs="$libs $t" ;;
    /*)   libs="$libs $t" ;;
    *)    libs="$libs $src/$t" ;;   # e.g. an in-tree OpenSSL's .a
    esac
done

if [ -z "$objs" ]; then
    echo "no objs/nginx link recipe in $mk" >&2
    exit 1
fi

for o in $objs; do
    if [ ! -f "$o" ]; then
        echo "$o missing: run make -C $src -f objs/Makefile binary" >&2
        exit 1
    fi
done

tree_cc=$(sed -n 's/^CC =[ \t]*//p' "$mk")
tree_cflags=$(sed -n 's/^CFLAGS =//p' "$mk")

case $tree_cflags in
*-fsanitize=*)
    if ! $tree_cc --version 2>/dev/null | grep -qi clang; then
        echo "$src: sanitized core objects built by '$tree_cc', not" \
             "clang; configure a separate tree with --with-cc=clang" >&2
        exit 1
    fi ;;
esac

incs="-I$here -I$repo/module"
# shellcheck disable=SC2013  # words, not lines
for t in $(awk '
    /^ALL_INCS =/ { on = 1; sub(/^ALL_INCS =/, "") }
    on && /^[ \t]*$/ { exit }
    on { gsub(/\\$/, ""); print }
' "$mk"); do
    case $t in
    -I)  ;;
    /*)  incs="$incs -I$t" ;;
    *)   incs="$incs -I$src/$t" ;;
    esac
done

defs=
for t in $tree_cflags; do
    case $t in -D*) defs="$defs $t" ;; esac
done

cflags="-g -O1 -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined"
cflags="$cflags -fno-sanitize=alignment -fno-sanitize-recover=undefined"
cflags="$cflags ${FUZZ_EXTRA_CFLAGS:-}"

# XNGIN_FUZZ: the module's entry points to static parsers, compiled
# for the harnesses only (grep XNGIN_FUZZ module/)
fdefs="-DXNGIN_FUZZ=1"

mkdir -p "$out/obj"

# a fresh archive: the linker pulls only the core objects the harness
# reaches
rm -f "$out/libngx-core.a"
# shellcheck disable=SC2086
ar rcs "$out/libngx-core.a" $objs

# shellcheck disable=SC2086
$cc -c $cflags $defs $incs -o "$out/obj/fz_common.o" "$here/fz_common.c"

# each module source once, whichever harnesses share it
rm -f "$out"/obj/ngx_http_xngin_*.o

for spec in $TARGETS; do
    name=${spec%%:*}
    mods=$(echo "${spec#*:}" | tr ',' ' ')
    mobjs=

    for m in $mods; do
        o=$out/obj/${m%.c}.o
        if [ ! -f "$o" ]; then
            # shellcheck disable=SC2086
            $cc -c $cflags $fdefs $defs $incs -o "$o" "$repo/module/$m"
        fi
        mobjs="$mobjs $o"
    done

    # shellcheck disable=SC2086
    $cc -c $cflags $fdefs $defs $incs -o "$out/obj/fuzz_$name.o" \
        "$here/fuzz_$name.c"

    # shellcheck disable=SC2086
    $cc $cflags -o "$out/fuzz_$name" "$out/obj/fuzz_$name.o" $mobjs \
        "$out/obj/fz_common.o" "$out/libngx-core.a" $libs

    echo "built $out/fuzz_$name"
done
