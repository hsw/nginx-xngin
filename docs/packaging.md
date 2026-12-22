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
`--with-compat`.

## Signing keys

Source tarballs are GPG-verified, and nginx.org's packages installed for
the smoke test are checked, against the keys in `packaging/keys/` only.
Nothing is fetched from `nginx.org/keys/`: whoever could replace a
tarball there could replace the key with it.

| file | primary key fingerprint | signs |
|---|---|---|
| `nginx_signing.key` | `8540A6F18833A80E9C1653A42FD21310B49F6B46`, `573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62`, `9E9BE90EACBCDE69FE9B204CBCDCD8A38D88A2B3` | nginx.org package repositories |
| `arut.key` | `43387825DDB1BB97EC36BA5D007C8D7C15D87369` | tarballs, e.g. 1.28.3, 1.30.4 |
| `pluknet.key` | `D6786CE303D9A9022998DC6CC8464D549AF75C0A` | tarballs, e.g. 1.26.3, 1.31.x |
| `thresh.key` | `13C82A63B603576156E30A4EA0EA981B66B0D967` | tarballs, e.g. 1.22.1, 1.24.0 |
| `sb.key` | `7338973069ED3F443F4D37DFA64FD5B17ADB39A8` | none of the versions built today |
| `mdounin.key` | `B0F4253373F8F6F510D42178520A9993A1C052F8` | tarballs before 1.23 |

Keep a key after it expires (`thresh.key` does on 2027-05-17): gpg still
accepts its signatures, and the distros' older nginx versions need it.
When a new nginx release is signed with a key that is not here, the build
fails at "fetch/verify"; add the key from
<https://nginx.org/en/pgp_keys.html> after comparing its fingerprint with
a source other than nginx.org (e.g. `validpgpkeys` in Arch Linux's nginx
`PKGBUILD`, or the official Docker image's `Dockerfile` for
`nginx_signing.key`). When nginx.org changes its repository key, the
package install fails with a warning and the smoke test runs against an
nginx built from source until `nginx_signing.key` is updated.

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

The distro lane then installs the packages it built (`install_check` in
`build.sh`) with `dpkg -i`, `rpm -i` or `apk add --allow-untrusted`, one
family at a time, checks that every packaged file arrived unchanged and
that the distro's own `nginx.conf` passes `nginx -t` and loads each
module, and removes them again. nginx.org-lane packages get no such
check: nginx.org's `nginx.conf` includes no module directory.
`SKIP_SMOKE=1` skips this check too.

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
GitHub release with a `SHA256SUMS` (`gh release create --verify-tag`);
the release job fails if two cells built a file with the same name. Pull
request builds are not attested. To verify a file:

```sh
gh attestation verify <file> --repo ne4u/nginx-xngin
```

Package naming follows each distro's convention, and conf files are
ordered so the stream fingerprint loads after the distro's stream core
module it depends on:

| family | distro lane | org lane | conf dir |
|---|---|---|---|
| deb | `libnginx-mod-{http-ssl-fingerprint,stream-ssl-fingerprint,http-xngin}` | `nginx-module-*` | `/etc/nginx/modules-enabled/` (`70-` prefix for stream fp) |
| rpm | `nginx-module-*` (`Requires: nginx(abi)`) | `nginx-module-*` (`Requires: nginx = 2:<ver>`) | `/usr/share/nginx/modules/` |
| apk | `nginx-mod-*` via `apk mkpkg` (apk3, Alpine ≥ 3.23; `abuild-tar` on apk2, Alpine 3.22) | — | `/etc/nginx/modules/` |

The `.apk` files are not signed, so they install with
`apk add --allow-untrusted <file>`.

The conf file has an effect only where `nginx.conf` includes that
directory. The distros' own `nginx.conf` does; the one from nginx.org's
packages does not, so after installing an org-lane package the user adds
the module's line at the top of `/etc/nginx/nginx.conf`:

```nginx
load_module /usr/lib/nginx/modules/ngx_http_xngin_module.so;    # deb
load_module /usr/lib64/nginx/modules/ngx_http_xngin_module.so;  # rpm
```

The package description says so too. The smoke test loads the `.so` by
its full path and does not cover this.

The `.apk` file name carries the Alpine release
(`nginx-mod-xngin-<ver>-r0.alpine3.24.x86_64.apk`): two releases can
ship the same nginx version with different module signatures, as 3.22 and
3.23 do.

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
