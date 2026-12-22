# Distro packaging & attestation pipeline

`.github/workflows/dist.yml` builds installable packages + bare `.so`s
for every supported distro inside the distro's own container, validates
each artifact against the matching *packaged* nginx binary, and
attests provenance. Driven by `packaging/build.sh` — runnable locally:

```sh
docker run --rm -v $PWD:/src:ro -v /tmp/out:/out \
    -e TARGET=debian13 debian:13-slim \
    bash /src/packaging/build.sh
```

Env knobs: `SKIP_DISTRO=1`, `SKIP_ORG=1`, `SKIP_SMOKE=1`.

## Lanes

Each cell builds up to three targets:

| lane | nginx | module signature | ships |
|---|---|---|---|
| `distro` | the distro's own nginx version, replaying its `nginx -V` configure args | matches stock `apt/dnf/apk install nginx` | ssl-fingerprint pair everywhere; `xngin` only where the distro nginx ≥ 1.29/1.30 |
| `mainline` | newest nginx.org mainline | `--with-compat` | all three `.so`, for nginx.org package users |
| `stable` | newest nginx.org stable | `--with-compat` | all three `.so` (deb/rpm only — nginx.org has no apk repo) |

Both nginx.org lanes always configure `--with-http_v3_module`, and the
cell fails if that does not configure. There is no fallback without
HTTP/3: with `--with-compat` the module signature would not show the
difference.

The distro lane replays the distro's `nginx -V` arguments verbatim so
the module signature matches the packaged binary. When that can't run
(flags whose feature probes need more than the container offers —
e.g. Alpine's `--with-file-aio`, which needs `linux-headers` for
`linux/aio_abi.h`), and the distro build used `--with-compat`, it falls
back to the canonical compat configure: the compat signature is fixed
for a given nginx version, so the resulting `.so` still loads into the
distro binary. For non-compat distro builds the produced signature is
verified against the installed binary's (`strings | grep '^8,'`); on
mismatch it retries once with the compat-block ABI defines
(`-DNGX_HTTP_HEADERS` et al.) injected via `--with-cc-opt` — covers
distros like Alpine <3.23 that set compat-block bits without
`--with-compat`. Distro tarballs are GPG-verified (`nginx.org/keys/*`
plus vendored `packaging/keys/mdounin.key` for pre-1.23 releases).

## Version floors (verified empirically)

| module | floor | note |
|---|---|---|
| `ngx_http_ssl_fingerprint` | ≤ 1.18 + OpenSSL ≥ 1.1.1 | compile-tested back to 1.18; small `nginx_version` compatibility branches cover the h2 directive and cookie representations |
| `ngx_stream_ssl_fingerprint_preread` | ~1.26 | needs `ngx_stream_ssl_srv_conf_t` (1.25.x) — skipped with a warning below floor |
| `ngx_http_xngin` | ≥ 1.29/1.30 | hard compile floor: `ngx_http_top_early_hints_filter`, `headers_out.proxy_authenticate` |

Today the xngin distro lane lights up on Ubuntu 26.10 (1.30.4) and
Alpine edge/3.24+ (1.30.x); it appears automatically as distros move.

## Validation (`packaging/smoke.sh`)

Per lane, inside the distro container, against the *packaged* nginx
(distro lane) or the matching nginx.org package / fallback objs/nginx
(org lanes):

1. `nginx -t` with the family's `.so` files `load_module`d.
2. Live server + `curl -k https://127.0.0.1/` asserting a JA4-shaped
   `$http_ssl_ja4` (ssl-fingerprint pass) or a populated `$xngin_ja4`
   under `xngin_tls_inspect on;` (xngin pass).
3. The ssl-fingerprint pass also exercises the POST/`auth_request`
   JA4H attribution, `ja4 off` on the legacy h2 alias across internal
   redirects, and live h2c fingerprints behind PROXY protocol v1/v2.
4. Negative control: the mainline lane asserts the distro `.so`
   *fails* `nginx -t` (version signature check works).

**The families are mutually exclusive.** `ngx_http_xngin` and the
`ssl-fingerprint` pair each claim `SSL` app_data slot 0 for their
per-connection hello struct and each install the single per-ctx
`SSL_CTX_set_msg_callback` — co-loaded, they type-confuse each
other's structs and workers SIGSEGV on every request. Smoke therefore
runs per family (and refuses mixed `--so` sets), and every package
declares the opposing family as a conflict (`Conflicts:` on deb/rpm,
`!` depends on apk). Pick exactly one per nginx instance.

## Artifacts

Per cell in `dist-<target>-<arch>`: bare `.so`s
(`<soname>-<nginxver>-<lane>-<target>-<arch>.so`), native packages,
`buildinfo-<lane>-<target>-<arch>.txt` (confargs, tarball sha256,
whether HTTP/3 is on, package versions), then `actions/attest`
provenance per cell. `v*` tags additionally upload everything to a
GitHub release with a `SHA256SUMS` (`gh release create --verify-tag`).

Package naming follows each distro's convention, and conf files are
ordered so the stream fingerprint loads after the distro's stream core
module it depends on:

| family | distro lane | org lane | conf dir |
|---|---|---|---|
| deb | `libnginx-mod-{http-ssl-fingerprint,stream-ssl-fingerprint,http-xngin}` | `nginx-module-*` | `/etc/nginx/modules-enabled/` (`70-` prefix for stream fp) |
| rpm | `nginx-module-*` (`Requires: nginx(abi)`) | `nginx-module-*` (`Requires: nginx = 2:<ver>`) | `/usr/share/nginx/modules/` |
| apk | `nginx-mod-*` via `apk mkpkg` (apk3; `.PKGINFO` tar on apk2) | — | `/etc/nginx/modules/` |

Dependencies are pinned: distro packages require the distro nginx
package (deb `nginx-common (= ver)`, rpm `nginx(abi) = ver`, apk
`nginx~=ver`); stream-fp
distro packages add `libnginx-mod-stream` / `nginx-mod-stream` /
`so:` deps where the distro splits stream into a separate package.

## CI matrix

amd64 on `ubuntu-24.04` + arm64 subset on `ubuntu-24.04-arm`:
debian12/13, ubuntu22.04/24.04/26.04/26.10, almalinux9/10,
alpine3.22/3.23/3.24. `fail-fast: false`; `workflow_dispatch.distros`
narrows the matrix (exact-match on target names).
