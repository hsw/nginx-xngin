"""NEW-vars-crlf: verdict `vars` values skip the CR/LF/NUL check that
hdr-set, res-hdr-set and Location already get. A value surfaces as
$xngin_<name>, so a CR/LF in it splits headers wherever the variable
is used in add_header or proxy_set_header.
"""

import json

INJECT = {"default": {"action": "allow",
                      "vars": {"rule": "x\r\nX-Injected: 1"}},
          "rules": []}


def test_vars_crlf_not_injected_into_headers(stack):
    """NEW-vars-crlf. After the fix neither the client response nor
    the upstream request carries an `X-Injected` header (the unsafe
    value is dropped or rejected)."""
    s = stack(agents_rules=[INJECT],
              loc_extra="add_header X-Rule $xngin_rule always; "
                        "proxy_set_header X-Rule $xngin_rule;").start()
    st, hdrs, body = s.request("/")
    assert st in (200, 403, 503)
    where = []
    if any(k.lower() == "x-injected" for k in hdrs):
        where.append("client response")
    if st == 200 and "x-injected" in json.loads(body)["headers"]:
        where.append("upstream request")
    assert not where, f"X-Injected header in: {', '.join(where)}"
