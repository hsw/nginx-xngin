"""Driver shared by the module fuzz differentials (<target>_diff.py):
writes a target's seeds, or runs its fuzz binary in print mode
(XNGIN_FUZZ_PRINT=1) over corpus files and generated inputs and judges
every result against the target's Python oracle."""

import argparse
import os
import random
import subprocess
import sys
import tempfile


def run_c(binary, files):
    """fuzz binary in print mode over `files`: {input hex: result}."""
    env = dict(os.environ, XNGIN_FUZZ_PRINT="1")
    res = {}
    for i in range(0, len(files), 256):
        p = subprocess.run([binary] + files[i:i + 256], env=env,
                           capture_output=True, text=True)
        if p.returncode != 0:
            sys.stderr.write(p.stderr[-4000:])
            raise SystemExit("%s exited %d" % (binary, p.returncode))
        for line in p.stdout.splitlines():
            h, _, out = line.partition("\t")
            res[h] = out
    return res


def write_corpus(d, seeds):
    os.makedirs(d, exist_ok=True)
    for name, data in seeds.items():
        with open(os.path.join(d, name), "wb") as f:
            f.write(data)
    print("wrote %d seeds to %s" % (len(seeds), d))


def main(label, seeds, gen, judge, min_checked=0.5):
    """the command line of a <target>_diff.py.

    seeds(): {name: bytes}. gen(r): the inputs of one --random round
    (a list of bytes). judge(got), given the binary's results ({input
    hex: result}), returns (check, note): check(raw, out) -> (checked,
    ok, want) tells whether the oracle gave the input an expected
    result, whether the module's result `out` (None: none) agrees, and
    what a mismatch shows as the oracle's side; note goes into the
    summary. Fails on a mismatch, and when fewer than `min_checked` of
    the inputs were checked: a generator or oracle change that leaves
    most inputs without an expected result would pass unseen"""
    ap = argparse.ArgumentParser()
    ap.add_argument("binary", nargs="?")
    ap.add_argument("--write-corpus", metavar="DIR")
    ap.add_argument("--corpus", action="append", default=[])
    ap.add_argument("--random", type=int, default=0,
                    help="rounds of generated inputs")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()

    if a.write_corpus:
        write_corpus(a.write_corpus, seeds())
        return 0
    if not a.binary:
        ap.error("binary or --write-corpus required")

    with tempfile.TemporaryDirectory() as tmp:
        files = []
        for d in a.corpus:
            files += sorted(os.path.join(d, f) for f in os.listdir(d))
        r = random.Random(a.seed)
        for i in range(a.random):
            for j, data in enumerate(gen(r)):
                p = os.path.join(tmp, "%06d-%d" % (i, j))
                with open(p, "wb") as f:
                    f.write(data)
                files.append(p)

        inputs = {}
        for p in files:
            with open(p, "rb") as f:
                inputs[f.read().hex()] = p
        got = run_c(a.binary, files)

    check, note = judge(got)
    bad, checked = [], 0
    for h, path in inputs.items():
        out = got.get(h)
        c, ok, want = check(bytes.fromhex(h), out)
        checked += c
        if not ok:
            bad.append((path, h, out, want))

    print("%s differential: %d inputs (%d %s), %d mismatches"
          % (label, len(inputs), checked, note, len(bad)))
    for path, h, c, py in bad[:10]:
        print("  %s\n    hex    %s\n    module %s\n    oracle %s"
              % (os.path.basename(path), h[:400], c, py))
    if checked < min_checked * len(inputs):
        print("%s differential: only %d of %d inputs have an expected "
              "result (at least %d%% must)"
              % (label, checked, len(inputs), min_checked * 100))
        return 1
    return 1 if bad else 0
