"""JA4H oracle unit tests."""

import re

import ja4h

JA4H_RE = re.compile(r"^[0-9a-z]{2}[0-9]{2}[cn][rn][0-9]{2}[0-9a-z]{4}"
                     r"_[0-9a-f]{12}_[0-9a-f]{12}_[0-9a-f]{12}$")


def test_ja4h_basic():
    """GET 1.1 with cookie/referer/accept-language → full sections."""
    headers = [
        ("host", "x.test"),
        ("user-agent", "curl/8"),
        ("cookie", "sid=9; theme=dark"),
        ("referer", "https://a/"),
        ("accept-language", "en-US,en;q=0.9"),
    ]
    j, jr = ja4h.compute_ja4h("GET", 1001, headers)
    assert JA4H_RE.match(j)
    a = j[:12]
    assert a == "ge11cr03enus"        # method, ver, c+r, 3 names, lang
    _, names, fields, pairs = jr.split("_")
    assert names == "host,user-agent,accept-language"
    assert fields == "sid,theme"      # sorted by name
    assert pairs == "sid=9,theme=dark"
    assert j == (f"{a}_{ja4h._hash12(names)}_{ja4h._hash12(fields)}"
                 f"_{ja4h._hash12(pairs)}")


def test_ja4h_cookie_sort_by_name():
    """Sort is by cookie name, not the full pair: '-' < '=' so
    'a-b=1; a=2' orders as a,a-b — not a-b,a."""
    _, jr = ja4h.compute_ja4h(
        "GET", 1001, [("cookie", "a-b=1; a=2")])
    _, _, fields, pairs = jr.split("_")
    assert fields == "a,a-b"
    assert pairs == "a=2,a-b=1"


def test_ja4h_lang():
    """accept-language decode: ws/'-' skipped, ','/';' stop, non-alpha
    bytes -> two hex digits, right-pad 0000."""
    cases = [
        ("en-US,en;q=0.9", "enus"),
        ("fr-CA", "frca"),
        ("de", "de00"),
        ("1234ab", "3132"),          # digits hex-encode, don't collide
        ("", "0000"),
    ]
    for val, want in cases:
        j, _ = ja4h.compute_ja4h("GET", 1001,
                                 [("accept-language", val)])
        assert j[8:12] == want, f"{val!r}: {j[:12]}"


def test_ja4h_no_cookie_no_referer():
    """Presence flags 'n'; empty sections hash to zeros."""
    j, jr = ja4h.compute_ja4h(
        "POST", 1000, [("host", "x"), ("content-type", "t")])
    assert j[:12] == "po10nn020000"
    assert j.endswith("_000000000000_000000000000")
    assert jr == "po10nn020000_host,content-type__"


def test_ja4h_methods():
    """spec method table: known → 2-char code, unknown parses → 00."""
    assert ja4h.compute_ja4h("PROPFIND", 1001, [])[0][:2] == "pf"
    assert ja4h.compute_ja4h("M-SEARCH", 1001, [])[0][:2] == "ms"
    assert ja4h.compute_ja4h("FOO", 1001, [])[0][:2] == "00"
    # PURGE and PRI share "pr"
    assert ja4h.compute_ja4h("PURGE", 1001, [])[0][:2] == "pr"
    assert ja4h.compute_ja4h("PRI", 1001, [])[0][:2] == "pr"


def test_ja4h_header_count_cap():
    """header count saturates at 99."""
    headers = [(f"x-{i}", "v") for i in range(150)]
    j, _ = ja4h.compute_ja4h("GET", 1001, headers)
    assert j[6:8] == "99"


def test_ja4h_versions():
    """version digits map nginx http_version codes."""
    assert ja4h.compute_ja4h("GET", 1000, [])[0][2:4] == "10"
    assert ja4h.compute_ja4h("GET", 1001, [])[0][2:4] == "11"
    assert ja4h.compute_ja4h("GET", 2000, [])[0][2:4] == "20"
    assert ja4h.compute_ja4h("GET", 3000, [])[0][2:4] == "30"
