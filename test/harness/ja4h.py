"""JA4H request fingerprint — independent reference implementation.

Written from the JA4H spec (FoxIO technical_details/JA4H.md), used as an
oracle against the C engine's "ja4h" NOTIFY field and $xngin_ja4h
variable. Input is the request the client sent: method, nginx
http_version code (1000/1001/2000/3000) and headers in wire order —
the same view ngx_http_xngin_ja4h() has via r->headers_in.

    ja4h   = a_b_c_d
    a      = method(2) version(2) cookie(c/n) referer(r/n) count(2) lang(4)
    b      = sha12 of comma-joined header names in wire order
             (cookie/referer excluded — they flag in _a instead)
    c      = sha12 of comma-joined cookie names, sorted by name
    d      = sha12 of comma-joined cookie name=value pairs, same sort
    ja4h_r = a _ names _ cookie-names _ cookie-pairs   (unhashed)
"""

import hashlib

METHOD_CODES = {
    "ACL": "ac", "BASELINE-CONTROL": "ba", "BIND": "bi", "CHECKIN": "cn",
    "CHECKOUT": "ct", "CONNECT": "co", "COPY": "cy", "DELETE": "de",
    "GET": "ge", "HEAD": "he", "LABEL": "la", "LINK": "li", "LOCK": "lo",
    "MERGE": "me", "MKACTIVITY": "ma", "MKCALENDAR": "mc", "MKCOL": "ml",
    "MKREDIRECTREF": "mr", "MKWORKSPACE": "mw", "MOVE": "mo",
    "M-SEARCH": "ms", "NOTIFY": "no", "OPTIONS": "op", "PATCH": "pa",
    "POST": "po", "PRI": "pr", "PROPFIND": "pf", "PROPPATCH": "pp",
    "PURGE": "pr", "PUT": "pu", "REBIND": "rb", "REPORT": "rp",
    "SEARCH": "se", "SUBSCRIBE": "su", "TRACE": "tr", "UNBIND": "ub",
    "UNCHECKOUT": "uc", "UNLINK": "ui", "UNLOCK": "uo",
    "UNSUBSCRIBE": "un", "UPDATE": "up", "UPDATEREDIRECTREF": "ur",
    "VERSION-CONTROL": "ve",
}

_SKIP_WS = "- \t\n\r\f\v"


def _hash12(s):
    return hashlib.sha256(s.encode()).hexdigest()[:12] if s else "0" * 12


def _lang(val):
    """First 4 chars of the primary Accept-Language tag: letters lower,
    any other byte -> two lowercase hex digits, ' '/- skipped, ','/';'
    terminate, right-padded with '0'."""
    out = []
    for ch in val:
        if ch in ",;":
            break
        if ch in _SKIP_WS:
            continue
        if ch.isalpha() and ch.isascii():
            out.append(ch.lower())
        else:
            out.extend(f"{ord(ch) & 0xff:02x}")
        if len(out) >= 4:
            break
    return "".join(out).ljust(4, "0")


def compute_ja4h(method, http_version, headers):
    """Compute (ja4h, ja4h_r) for a request.

    headers: list of (name, value) tuples in wire order — names are
    matched case-insensitively for cookie/referer/accept-language but
    joined for hashing exactly as given (nginx stores them lowercase).
    """
    cookie_present = referer_present = False
    names = []
    lang = "0000"
    lang_set = False
    for name, value in headers:
        low = name.lower()
        if low == "cookie":
            cookie_present = True
            continue
        if low == "referer":
            referer_present = True
            continue
        if low == "accept-language" and not lang_set:
            lang = _lang(value)
            lang_set = True
        names.append(name)

    cookies = []
    for name, value in headers:
        if name.lower() != "cookie":
            continue
        for field in value.split(";"):
            field = field.lstrip()
            cookies.append(field)

    def ck_name(p):
        eq = p.find("=")
        return p[:eq] if eq >= 0 else p

    cookies.sort(key=ck_name)          # by name only, stable
    fields = ",".join(ck_name(c) for c in cookies)
    pairs = ",".join(cookies)

    a = (METHOD_CODES.get(method.upper(), "00")
         + f"{http_version // 1000}{http_version % 1000}"
         + ("c" if cookie_present else "n")
         + ("r" if referer_present else "n")
         + f"{min(len(names), 99):02d}"
         + lang)

    names_raw = ",".join(names)
    return (f"{a}_{_hash12(names_raw)}_{_hash12(fields)}_{_hash12(pairs)}",
            f"{a}_{names_raw}_{fields}_{pairs}")
