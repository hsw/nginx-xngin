# min_waf

A minimal monitoring WAF agent for xngin. It never blocks: every verdict
is `allow`, and each rule match is written to `--events` as one JSON line.

- **R1** (`rule` 951101): the response body contains a phrase from
  `--pm-file` (one phrase per line, `#` comments; case-insensitive,
  like ModSecurity `@pmFromFile`). Runs on async response taps
  (`xngin_response async`). The body is decoded per `Content-Encoding`
  (gzip, x-gzip, deflate, br, zstd; one coding per response, stacked
  codings count as unsupported). The tap stops at the first hit.
- **R2** (`rule` 1009100): an `application/x-www-form-urlencoded` or
  `multipart/form-data` request body has an argument named `--arg`
  (default `PHPSESSID`), like ModSecurity `ARGS_POST:<name>`.

nginx side: docs/examples.md, section 10.

## Run

```sh
min_waf --listen 127.0.0.1:9000 --pm-file phrases.txt \
        [--events PATH|-] [--max-decoded 65536] [--arg PHPSESSID] \
        [--stats-interval 60] [--threads 2] [--tap-max 65536]
```

`--listen` also takes `unix:/path`. Three sizes are independent:

| setting | where | meaning |
|---|---|---|
| `xngin_res_body_max` | nginx | wire (still compressed) bytes copied per response |
| `--max-decoded` | min_waf | decoded bytes scanned per response; e.g. `1048576` for 1 MiB |
| `--tap-max` | min_waf | the value of `xngin_res_body_max`; only used to fill the event's `truncated` field when the scan stopped early |

`--threads` sets the tokio worker threads. Every `--stats-interval`
seconds a counters line goes to stderr.

## Events

```json
{"ts":1764680000.123,"rule":951101,"msg":"...","matched":"...","host":"...","method":"GET",
 "uri":"/...","status":200,"request_id":"...","ct":"text/html","encoding":"gzip","truncated":false}
```

R2 events carry the same fields without `status` and `encoding`.

## Build

```sh
cd agents/rust
RUSTFLAGS="-C target-cpu=x86-64-v3 -C llvm-args=-x86-branches-within-32B-boundaries" \
    cargo build --release --example min_waf
```

`x86-64-v3` (AVX2, BMI2) speeds up zlib-rs and the phrase search. The
second flag aligns branches around the Intel JCC erratum microcode
update (Skylake through Cascade Lake): without it, code layout changes
cost up to ~10% on those CPUs. Drop both flags for other targets.
