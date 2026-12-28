# Contributing

## Setup

You need: an nginx source tarball, clang/gcc, Go 1.26+, the Rust
toolchain, and Python 3 + pytest (add `brotli zstandard h2` for the
compression and HTTP/2 cases, which skip without them). The module's
parser fuzz harnesses need clang with its libFuzzer runtime
(`test/fuzz/README.md`). tshark
(Wireshark 4.2+, Linux) runs `test/harness/test_wireshark_xngin.py`;
it skips without tshark or `os.memfd_create`, but fails when `CI` is
set. The commands below build and test everything;
`.github/workflows/ci.yml` has the exact configure flags and steps CI
runs.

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

### Parallel runs

CI runs the integration suite with pytest-xdist
(`pip install pytest-xdist`), in two steps, with two workers per CPU in
place of the `-n 4` shown here:

```sh
python3 -m pytest test/cases -q -n 4 --dist load -m 'not serial'
python3 -m pytest test/cases -q -m serial
```

- The second command runs the tests marked `serial` alone. Always
  pass `-m 'not serial'` with `-n`: from `-n 8` up, one of them needs
  more ports than a worker's slice holds.
- Each worker hands out ports from its own slice of
  `XNGIN_PORT_RANGE` (`first-last`; default 10000 up to the kernel's
  lowest ephemeral port from `/proc/sys/net/ipv4/ip_local_port_range`,
  or Linux's default 32768 with a warning where that file cannot be
  read), so workers never collide with each other or with the kernel's own
  port picks. A slice must hold at least 200 ports. Two parallel runs
  on one host need disjoint ranges, e.g. `XNGIN_PORT_RANGE=10000-21383`
  for one and `21384-32767` for the other.
- A run without `-n` picks ports with `bind(0)` as before. So do a
  worker xdist starts in place of a crashed one, and every worker when
  the kernel's ephemeral ports start too low to leave the default
  range 200 ports per worker (with a warning).
- The ja4-fp agent tests run `XNGIN_JA4_BIN` when it is set (CI
  builds it before the tests) and build it with `go` otherwise.
- With a `--coverage` build set `XNGIN_COVERAGE=1`: each test then
  waits for nginx to exit, so gcov has written its counters.

### Writing integration tests

- Don't wait for stub stats with a fixed `time.sleep()`. The stub
  rewrites its stats file every 50 ms or so; poll it instead:
  - `agent.fresh_stats()` after a synchronous response: a snapshot
    taken after the call, so it holds that request's NOTIFY/BODY;
  - `wait_stats(agent, pred)` or `wait_stat(agent, key, pred)`
    (`test/harness/resp_tap_util.py`) for async events such as tap
    streams;
  - `stack.wait_log(text)` for access log lines (`name=` for another
    file under `logs/`): nginx writes them after the response, so the
    client can finish first;
  - `stacklib.poll(fetch, pred, timeout)` for anything else.
- A fixed sleep is fine only where time is what the test checks
  (timers, pacing) or for an absence check with nothing later to
  wait on.
- A test that pins a peer's premature close (an `"upstream prematurely
  closed"` error-log line, for one) must close inside the handler with
  `c.shutdown(socket.SHUT_WR)` right after the last send. The backend's
  teardown `close()` can lag a descheduled thread by more than the
  module's fail-close abort (~1ms), which then closes the conn with the
  FIN unread — the EOF is never processed and the line never appears.
- Mark a test `@pytest.mark.serial`, with a comment saying why, when
  it fails under other workers' load (CPU pinning, tight timing
  bounds) or tests the serial-only `bind(0)` port path.

## Build matrix to check before merging

- **nginx versions**: compiles on mainline >= 1.29 / stable >= 1.30 —
  version-gated APIs live behind `nginx_version >=` `#if`s (see
  `ngx_http_xngin_req.c`/`tls.c`). Test at least one older tree before
  touching those sites.
- **feature configs**: the module must compile with
  `--without-http_ssl_module` (all OpenSSL surfaces are `#if (NGX_SSL)`
  guarded), with `--with-stream_ssl_module` alone (`NGX_SSL` but no
  `NGX_HTTP_SSL` — tls.c falls to stubs) and with
  `--without-http-cache` (cache code stays under `#if (NGX_HTTP_CACHE)`;
  tests that need `*_cache` skip there via `stacklib.HAVE_CACHE`).
- **optional filter modules**: the image_filter and gunzip tap tests
  skip unless nginx is built `--with-http_image_filter_module` (libgd)
  and `--with-http_gunzip_module`; only the CI ASan job builds them.
- **standalone `ssl-fingerprint/`**: `test_fp_quic_0rtt.py` skips
  unless nginx is built `--with-http_v3_module`, aioquic is installed
  and `ngx_http_ssl_fingerprint_module.so` is next to
  `XNGIN_MODULE_SO`: add
  `--add-dynamic-module=/path/to/repo/ssl-fingerprint` to the same
  configure. Its 0-RTT cases also skip on nginx's OpenSSL
  compatibility layer for QUIC (OpenSSL before 3.5.1; any version in
  nginx before 1.29.1 and in freenginx), which has no early data. In
  CI only `integration-awslc` runs it; `test/awslc/build.sh` builds
  both modules.
- **modules built without HTTP/3**: an nginx with HTTP/3 and
  `--with-compat` also loads a `--with-compat` module built without
  `--with-http_v3_module`. The `nov3` cases of `test_compat_nov3.py`
  and `test_fp_quic_0rtt.py` test that; they need aioquic and such
  builds of both modules in `nov3/` next to the ordinary `.so` files,
  and skip without them. `test/awslc/build.sh` builds them, so in CI
  they too run only in `integration-awslc`, where
  `XNGIN_REQUIRE_H3_MODULES=1` makes these two files fail instead of
  skip.
- **HTTP/3 on nginx's OpenSSL compatibility layer** is not in CI. After
  a change to the ClientHello hooks run `test_compat_nov3.py` and
  `test_fp_quic_0rtt.py` against an nginx built with OpenSSL before
  3.5.1 as well, and against nginx before 1.29.2 or freenginx, where
  the module takes another hook (`ngx_http_xngin_ch_cb`). The `nov3`
  cases skip there in freenginx and in nginx before 1.29.0.
- **Angie**: the API tree (`#if (NGX_API)`) and
  `module/prometheus_xngin.conf` are tested only on Linux Angie with
  its default `api` and `prometheus` modules and PCRE (CI `integration
  (angie)`); `test_angie_api.py` skips elsewhere.
- **static build**: `--add-module` must land the HTTP_FILTER module in
  the right chain slot; run the suite once with `XNGIN_MODULE_SO=""`
  against a static binary.
- **sanitizers** (recommended for C changes):
  `./configure --add-dynamic-module=... \
  --with-cc-opt="-fsanitize=address,undefined -fno-omit-frame-pointer \
  -DNGX_DEBUG_PALLOC=1 -DXNGIN_FAULT -I/opt/homebrew/include" \
  --with-ld-opt="-fsanitize=address,undefined -L/opt/homebrew/lib"`
  then run the full suite — pool violations (`NGX_DEBUG_PALLOC`
  poisons freed pool memory) and UB surface in the error log.
  `-DXNGIN_FAULT` compiles in the module's fault hook, which the
  `test_fault_*.py` failure-path tests and single cases elsewhere need
  (`grep -rl HAVE_FAULT test/cases`; they skip without it, and CI's
  ASan job has it); pass it through configure's `--with-cc-opt`,
  not a make-time `CFLAGS`: the tests read it from `nginx -V`.
- **parser fuzz harnesses** (C changes to the ClientHello/JA4, JA4T,
  h2/h3/HPACK/QPACK/Huffman or XNAP decoders): build them per
  `test/fuzz/README.md` (clang and its libFuzzer runtime, a separate
  clang-built nginx tree), replay `seeds/<target>` with `-runs=0` and
  run `<target>_diff.py`, as the CI ASan job does. New seeds go into
  the generator's `seeds()`, never in as files.

## Rules

- **`SPEC.md` is normative.** Any wire-format change updates the spec,
  all three codecs, and `test/conformance/vectors.json` — regenerate
  with `python3 test/conformance/gen_vectors.py`, then the fuzz seeds
  made from the vectors with `python3 test/fuzz/module/xnap_diff.py
  --write-corpus test/fuzz/module/seeds/xnap`.
- C module: nginx-style C, no external dependencies, no locks on the
  hot path.
- All tests must pass; add coverage for new verdict fields,
  capabilities, or directives.
- The CI `coverage` job reports line, function and branch coverage of
  `module/` in its job summary; the HTML report is in the `coverage`
  artifact. Locally: configure a fresh nginx tree like the CI
  `coverage` job (`--with-threads --with-file-aio --with-debug
  --with-cc-opt='--coverage -O0 -g -DXNGIN_FAULT'
  --with-ld-opt='--coverage'`, plus `--with-http_v3_module` on OpenSSL
  3.5.1+), run `test/cases` with `XNGIN_COVERAGE=1`, then `gcovr
  --root . --filter module/ <nginx>/objs/addon/module --html-details
  coverage/index.html` (the object dir as a search path:
  `--object-directory` still scans all of `--root` and merges in other
  trees' stale `.gcda`).
- Never commit secrets, `.env` files, certs/keys, or `history_*.md`.
  `.gitignore` covers the usual cases — double-check `git status`
  before pushing.

## PRs

Keep changes small and focused. Describe *why*, and paste test
evidence in the PR. See `.github/PULL_REQUEST_TEMPLATE.md`.

### Changelog

`CHANGELOG.md` is assembled at release time — PRs never edit it.
A user-visible change adds a fragment `changelog.d/<pr>.<category>.md`
(category `breaking`/`added`/`changed`/`fixed`); see
`changelog.d/README.md`. CI fails a PR that touches `CHANGELOG.md`.
