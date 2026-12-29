SDK fuzz targets live with their SDKs so `go test -fuzz` / `cargo fuzz`
work in place:

- Go: `cd agents/go && go test -fuzz=FuzzFrames -fuzztime=30s ./xngin`
- Rust: copy `fuzz_codec.rs` as a cargo-fuzz target (see header comment).
- Module side, agent protocol: run `test/harness/stub_agent.py` with
  garbage/malformed responses (the integration suite already covers
  conn reset + garbage).

## Module parsers (`module/`)

libFuzzer harnesses for the module's C parsers of untrusted bytes live
in `module/`, one `fuzz_<target>.c` each, with a seed corpus in
`module/seeds/<target>/`:

| target | parser | input |
|--------|--------|-------|
| `ja4t` | `ngx_http_xngin_ja4t_parse` | a raw SYN as `TCP_SAVED_SYN` returns it: IPv4 (with IP options) or IPv6 (with extension headers), TCP header + options |
| `ja4` | `ngx_http_xngin_ja4_ensure` (the `ja4_parse` ClientHello walk), `quic_tp` (QUIC builds) | a ClientHello handshake message as the msg callback captures it into `ch_raw` |
| `h2fp` | the h2 recv tee and frame walk, HPACK-lite, the h3 stream walk, QPACK-lite, Huffman lengths (`ngx_http_xngin_h2fp.c`, `ngx_http_xngin_huffman.c`) | first byte picks the mode: h2 conn bytes, h3 uni and request streams, one HPACK block, one QPACK field section, encoder ops for the round trip, a Huffman string (layout: `fuzz_h2fp.c`) |
| `xnap` | the agent-frame payload decoder (`ngx_http_xngin_proto.c`: varints, typed values, KV entries, KVL depth check, VERDICT field lookup) | first byte picks the mode: a frame payload, one typed value, varints |

### Build

`module/build.sh` takes an nginx source tree that ran `./configure` and
`make -f objs/Makefile binary`. It compiles the harness and the module
parser source with `clang -fsanitize=fuzzer,address,undefined` against
the tree's include dirs and `-D` defines, and links the tree's
`objs/nginx` objects without `objs/src/core/nginx.o` (it holds `main`;
`fz_common.c` stands in for its other symbols) plus the tree's
libraries.

Sanitized core objects must come from clang: gcc's sanitizer runtime
does not mix with clang's. clang needs its libFuzzer runtime; on
Debian/Ubuntu that is a separate package:
`apt-get install clang libclang-rt-$(clang -dumpversion | cut -d. -f1)-dev`.
A tree built for the fuzzers:

```sh
curl -fsSL https://nginx.org/download/nginx-<VER>.tar.gz | tar xz
cd nginx-<VER>
./configure --with-cc=clang --with-http_ssl_module --with-http_v2_module \
    --with-http_v3_module \
    --with-cc-opt='-fsanitize=address,undefined -fno-sanitize=alignment,nonnull-attribute -DNGX_DEBUG_PALLOC=1 -fno-omit-frame-pointer -g' \
    --with-ld-opt='-fsanitize=address,undefined'
make -j"$(nproc)" -f objs/Makefile binary
<repo>/test/fuzz/module/build.sh . [out dir]    # default objs/xngin-fuzz
```

`--with-http_v3_module` compiles the module's QUIC-only parsers (the
`ja4` harness then walks the transport parameters too); a tree without
it builds every harness, with those parts left out.

Some parsers are static functions: the module exposes entry points to
them only when compiled with `-DXNGIN_FUZZ`, which `build.sh` passes
(`grep -n XNGIN_FUZZ module/`); a module build never defines it.

`NGX_DEBUG_PALLOC=1` sends every pool allocation to `malloc`, so ASan
sees the exact bounds of pool memory. `FUZZ_CC` picks the compiler,
`FUZZ_EXTRA_CFLAGS` adds flags (e.g. `-fprofile-instr-generate
-fcoverage-mapping` for a coverage build).

### Run

```sh
# replay the seeds (what CI does: no mutation)
objs/xngin-fuzz/fuzz_ja4t -runs=0 <repo>/test/fuzz/module/seeds/ja4t

# fuzz: grow a corpus in a copy, the committed seeds are generated
mkdir -p /tmp/ja4t-corpus && cp <repo>/test/fuzz/module/seeds/ja4t/* /tmp/ja4t-corpus/
objs/xngin-fuzz/fuzz_ja4t -max_total_time=600 -use_value_profile=1 /tmp/ja4t-corpus

# differential: module output vs the Python oracle test/harness/ja4t.py
python3 <repo>/test/fuzz/module/ja4t_diff.py objs/xngin-fuzz/fuzz_ja4t \
    --corpus <repo>/test/fuzz/module/seeds/ja4t --random 20000
```

The other harnesses run the same way: `fuzz_<target>` over
`seeds/<target>`, and `<target>_diff.py` for the differential:

| target | oracle |
|--------|--------|
| `ja4t` | `test/harness/ja4t.py` |
| `ja4` | `test/harness/ja4.py` (JA4, JA4one) and `fp_oracle.py` (quic-tps), on well-formed ClientHellos; a malformed one only has to give no fingerprint exactly when it is too short or not a ClientHello |
| `h2fp` | `test/harness/h2fp.py` (Akamai h2 fingerprint of the generated conns) and `fp_oracle.py` (QPACK field sections, h3 settings, Huffman lengths); in-process, the harness's own HPACK/QPACK/Huffman encoder for a round trip, and a canonical-code Huffman decoder |
| `xnap` | `test/harness/xnap.py`'s reader, with the engine's rules where the agent side differs (varints modulo 2^64, STR bytes not UTF-8 checked, an entry of a reserved type rendered by its tag where `Reader.kv` leaves it out); in-process, `ngx_xnap_kv_check` against the recursive walk |

With `XNGIN_FUZZ_PRINT=1` a harness prints `<input hex>\t<result>` per
input (`NONE` when the parser declines); the differential runs the
binary that way over the given files, exits non-zero on any
disagreement and lists the first ten. It also fails when fewer than
half of the inputs have an expected result from the oracle, so a
generator or oracle change cannot leave most inputs unchecked. The
four scripts share their driver, `module/fz_diff.py`.

The committed seeds are the output of `<target>_diff.py --write-corpus
module/seeds/<target>` (`test/harness/test_fuzz_seeds.py` checks that,
and the oracles' results on them): add a seed to `seeds()` there
(h2fp: `seed_cases()`, which pairs each input with its expected
result), not a file. A crash input libFuzzer finds goes into it once
the bug is fixed.
