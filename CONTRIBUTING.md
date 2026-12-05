# Contributing

## Setup

You need: an nginx source tarball, clang/gcc, Go 1.22+, the Rust
toolchain, and Python 3 with `pip install pytest brotli zstandard h2`
(without `h2` the HTTP/2 cases skip). `AGENTS.md` has the authoritative
build/test commands — read it first.

```sh
# build the module against nginx source
cd nginx-<ver>
./configure --add-dynamic-module=/path/to/repo/module \
            --with-http_ssl_module
make modules

# test everything
python3 -m pytest test/harness -q
(cd agents/go && go test ./... && go vet ./...)
(cd agents/rust && cargo test)
export XNGIN_NGINX_BIN=/path/to/nginx
export XNGIN_MODULE_SO=/path/to/objs/ngx_http_xngin_module.so
python3 -m pytest test/cases -q
```

## Build matrix to check before merging

- **nginx versions**: compiles on mainline >= 1.29 / stable >= 1.30 —
  version-gated APIs live behind `nginx_version >=` `#if`s (see
  `ngx_http_xngin_req.c`/`tls.c`). Test at least one older tree before
  touching those sites.
- **feature configs**: the module must compile with
  `--without-http_ssl_module` (all OpenSSL surfaces are `#if (NGX_SSL)`
  guarded) and with `--with-stream_ssl_module` alone (`NGX_SSL` but no
  `NGX_HTTP_SSL` — tls.c falls to stubs).
- **static build**: `--add-module` must land the HTTP_FILTER module in
  the right chain slot; run the suite once with `XNGIN_MODULE_SO=""`
  against a static binary.
- **sanitizers** (recommended for C changes):
  `./configure --add-dynamic-module=... \
  --with-cc-opt="-fsanitize=address,undefined -fno-omit-frame-pointer \
  -DNGX_DEBUG_PALLOC=1 -I/opt/homebrew/include" \
  --with-ld-opt="-fsanitize=address,undefined -L/opt/homebrew/lib"`
  then run the full suite — pool violations (`NGX_DEBUG_PALLOC`
  poisons freed pool memory) and UB surface in the error log.

## Rules

- **`SPEC.md` is normative.** Any wire-format change updates the spec,
  all three codecs, and `test/conformance/vectors.json` — regenerate
  with `python3 test/conformance/gen_vectors.py`.
- C module: nginx-style C, no external dependencies, no locks on the
  hot path.
- All tests must pass; add coverage for new verdict fields,
  capabilities, or directives.
- The CI `coverage` job reports line, function and branch coverage of
  `module/` in its job summary; the HTML report is in the `coverage`
  artifact. Locally: configure nginx with
  `--with-cc-opt='--coverage -O0 -g' --with-ld-opt='--coverage'`, run
  `test/cases`, then `gcovr --root . --filter module/ --object-directory
  <nginx>/objs/addon/module --html-details coverage/index.html`.
- Never commit secrets, `.env` files, certs/keys, or `history_*.md`.
  `.gitignore` covers the usual cases — double-check `git status`
  before pushing.

## PRs

Keep changes small and focused. Describe *why*, and paste test
evidence in the PR. See `.github/PULL_REQUEST_TEMPLATE.md`.
