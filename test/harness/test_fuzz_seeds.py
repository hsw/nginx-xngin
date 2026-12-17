"""The module fuzz harnesses' committed seeds (test/fuzz/module/seeds/)
are exactly what `<target>_diff.py --write-corpus` writes, and the
oracles the differentials compare the module's output with give the
seeds the results they should."""

import importlib.util
import json
import os

import pytest

MODULE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                      "fuzz", "module")
TARGETS = ("ja4t", "ja4", "h2fp", "xnap")


def _diff(target):
    """the target's <target>_diff.py, loaded as a module"""
    path = os.path.join(MODULE, f"{target}_diff.py")
    spec = importlib.util.spec_from_file_location(f"{target}_diff", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("target", TARGETS)
def test_seeds_match_generator(target):
    corpus = os.path.join(MODULE, "seeds", target)
    seeds = _diff(target).seeds()
    assert sorted(os.listdir(corpus)) == sorted(seeds)
    for name, data in seeds.items():
        with open(os.path.join(corpus, name), "rb") as f:
            assert f.read() == data, name


def test_ja4t_oracle():
    """the oracle reads every seed without raising, and the set keeps
    packets it declines and ones it fingerprints"""
    mod = _diff("ja4t")
    seeds = mod.seeds()
    for name, data in seeds.items():
        assert not mod.oracle(data).startswith("ERR"), name
    declined = [n for n, d in seeds.items() if mod.oracle(d) == "NONE"]
    assert "v6-50" in declined and "v6-ext-len255-cut" in declined
    assert len(declined) < len(seeds)


def test_ja4_oracle():
    """every seed goes through the oracles, and the set keeps both
    well-formed and malformed ClientHellos"""
    mod = _diff("ja4")
    seeds = mod.seeds()
    for name, data in seeds.items():
        want = mod.oracle(data)
        assert want is None or not want.startswith("ERR"), name
    formed = [n for n, d in seeds.items() if mod.well_formed(d)]
    assert "chrome-ech" in formed and "no-ext-block" in formed
    assert "cut-mid-ext" not in formed and "hs-len-short" not in formed
    assert mod.oracle(seeds["quic-tps-grease-gir"]).endswith(
        " GREASE,12583,GREASE 1")


def test_h2fp_oracle():
    """the oracles give most seeds an expected result: every QPACK
    vector, every Huffman seed, the generated h2/h3 streams and HPACK
    blocks"""
    seeds = _diff("h2fp").seed_cases()
    want = {n: e for n, (_, e) in seeds.items()}
    assert want["qpack-vec-huffman-mixed"] == "|||0:0:0:2:2:0:0:0|m,s,a,p|mixed"
    assert want["qpack-vec-truncated"] == "|||u|m,s,a,p|u"
    assert want["huff-eos"] == "ERR 11"
    assert want["h2-empty-headers-last"].endswith("|0|0| 0")
    assert want["h3-request-first"].startswith("1:65536;6:262144;GREASE")
    for prefix in ("h2-", "h3-chrome", "hpack-", "qpack-vec-", "huff-"):
        named = [n for n in seeds if n.startswith(prefix)
                 and n != "hpack-literal-cut"]
        assert named and all(want[n] is not None for n in named), prefix


def test_xnap_oracle():
    """every conformance vector is a seed (frames as their payloads),
    rendered by the reference reader"""
    mod = _diff("xnap")
    seeds = mod.seeds()
    for name, data in seeds.items():
        assert mod.oracle(data) is not None, name
    with open(os.path.join(MODULE, "..", "..", "conformance",
                           "vectors.json")) as f:
        vectors = json.load(f)["vectors"]
    assert len([n for n in seeds if n.startswith("vec-")]) == len(vectors)
    assert mod.oracle(seeds["vec-kv-action"]) \
        == "616374696f6e=s616c6c6f77 check=OK"
    assert mod.oracle(seeds["vec-verdict-kvl-depth-33"]).endswith(
        " check=ERROR")
    assert mod.oracle(seeds["kv-depth-33-after-bad"]).endswith(
        " check=ERROR")
    assert mod.oracle(seeds["kv-bad-inner-then-more"]).endswith(
        ";616374696f6e=s616c6c6f77 check=DECLINED")
    assert mod.oracle(seeds["value-int-min"]) == "i-9223372036854775808+0"
