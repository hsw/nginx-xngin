"""The configuration of `if=` and `break` on xngin_group lines: what the
parameters accept, the error for an implicit response group whose line
has a condition, and the warning about a line that can never match.
Everything here is `nginx -t`.

An implicit response group is the first xngin_group of a level that has
response inspection on and no xngin_response_group line."""

import pytest

from resp_path_util import rules

RET = "return 200;"
ON, OFF, ASYNC = (f"xngin_response {m};" for m in ("on", "off", "async"))
ENABLE = "xngin_enable on;"
RESET = 'xngin_response_group "";'
IMPLICIT = ('"xngin_response" without "xngin_response_group" takes the '
            'group of the first "xngin_group", but "xngin_group a" has '
            '"if=": add an "xngin_response_group"')
NEVER = "never matches"


def _g(*lines):
    return " ".join(f"xngin_group {ln};" for ln in lines)


def _rg(args):
    return f"xngin_response_group {args};"


def _loc(*conf, inner=""):
    return f"location /l/ {{ {' '.join(conf)} {RET} {inner} }}\n"


def _load(stack, locs="", probe="", **kw):
    """(loaded, stderr, [warn] lines) of `nginx -t`; the groups a, b and
    c exist next to waf. *probe* goes into the harness's probe location"""
    s = stack(agents_rules=[rules()], loc_blocks=locs,
              extra_groups={"a": [0], "b": [0], "c": [0]}, **kw)
    if probe:
        with open(s.conf) as f:
            conf = f.read()
        head = "location = /__xngin_probe__ {"
        assert conf.count(head) == 1
        with open(s.conf, "w") as f:
            f.write(conf.replace(head, f"{head} {probe}"))
    rc, err = s.nginx_t()
    assert "signal" not in err and "Sanitizer" not in err, err
    return rc == 0, err, [ln for ln in err.splitlines() if "[warn]" in ln]


def _loads(stack, locs="", never=(), **kw):
    """loads, with one warning for each line of *never* (group names, in
    order) and no other"""
    ok, err, warns = _load(stack, locs, **kw)
    assert ok, err
    assert len(warns) == len(never), err
    for ln, name in zip(warns, never):
        assert f'"xngin_group {name}" {NEVER}' in ln, err


def _fails(stack, msg, locs="", **kw):
    ok, err, _ = _load(stack, locs, **kw)
    assert not ok, f"config accepted, expected {msg!r}"
    emerg = [ln for ln in err.splitlines() if "[emerg]" in ln]
    assert len(emerg) == 1 and msg in emerg[0], err


# ---- parameters ----

@pytest.mark.parametrize("params", [
    "if=$arg_x", "if=1", "if=0", '"if=$arg_x$arg_y"', "break",
    "break if=$arg_x fail=close timeout=20ms mode=blocking",
    # unlike on a response line, `fail=` next to `mode=async` is no error
    "mode=async fail=open if=$arg_x",
])
def test_parameters_accepted(stack, params):
    _loads(stack, _loc(ENABLE, _g(f"a {params}")))


@pytest.mark.parametrize("params", [
    "timeout=1s timeout=2s", "fail=open fail=close",
    "mode=async mode=blocking",
    "timeout=1s if=$arg_x fail=open timeout=2s break fail=open",
])
def test_repeated_old_parameters_still_load(stack, params):
    """timeout=, fail= and mode= may repeat, as they always could"""
    _loads(stack, _loc(ENABLE, _g(f"a {params}")))


BAD = {
    "if_empty": ("a if=", '"xngin_group" directive has an empty "if="'),
    "if_unknown_var": ("a if=$nosuchvar", 'unknown "nosuchvar" variable'),
    "if_bad_var": ('a "if=${x"',
                   'the closing bracket in "x" variable is missing'),
    "dup_if": ("a if=$arg_x if=$arg_y",
               'duplicate parameter "if=$arg_y" of "xngin_group"'),
    "dup_if_same": ("a if=1 break if=1",
                    'duplicate parameter "if=1" of "xngin_group"'),
    "dup_break": ("a break break",
                  'duplicate parameter "break" of "xngin_group"'),
    "if_bare": ("a if", "invalid step parameter"),
    "break_value": ("a break=1", "invalid step parameter"),
    "break_longer": ("a breaks", "invalid step parameter"),
}


@pytest.mark.parametrize("case", sorted(BAD))
def test_bad_parameter_rejected(stack, case):
    """also where the line is not in use: no xngin_enable"""
    args, msg = BAD[case]
    _fails(stack, msg, _loc(_g(args)))


def test_line_not_allowed_outside_a_server(stack):
    """as before: `server` and `location`, not http{} nor `if`"""
    msg = '"xngin_group" directive is not allowed here'
    _fails(stack, msg, main_extra=_g("a if=$arg_x break"))
    _fails(stack, msg, _loc(
        ENABLE, "if ($arg_q) { " + _g("a if=$arg_x") + " }"))


@pytest.mark.parametrize("lines", [("nope if=0",), ("a break", "nope")])
def test_unknown_group_of_a_line_that_never_runs(stack, lines):
    """the group must exist whatever the conditions say"""
    _fails(stack, 'unknown agent group "nope"', _loc(ENABLE, _g(*lines)))


# ---- the implicit response group ----

# {name: (the location, refused)}
FIRST = {
    "on": ((ENABLE, _g("a if=$arg_x"), ON), True),
    "async": ((ENABLE, _g("a if=$arg_x"), ASYNC), True),
    "constant": ((ENABLE, _g("a if=1"), ON), True),
    "with_break": ((ENABLE, _g("a if=$arg_x break", "b"), ON), True),
    "reset": ((ENABLE, _g("a if=$arg_x"), ON, RESET), True),
    # a hold needs xngin_enable, a tap does not
    "async_no_enable": ((_g("a if=$arg_x"), ASYNC), True),
    "async_enable_off": (("xngin_enable off;", _g("a if=$arg_x"), ASYNC),
                         True),
    # only the first line counts, and only its condition
    "second_line": ((ENABLE, _g("a", "b if=$arg_x"), ON), False),
    "only_break": ((ENABLE, _g("a break"), ON), False),
    # the group of the responses is written
    "explicit": ((ENABLE, _g("a if=$arg_x"), ON, _rg("a")), False),
    "explicit_if": ((ENABLE, _g("a if=$arg_x"), ASYNC, _rg("a if=$arg_x")),
                    False),
    "explicit_mode": ((ENABLE, _g("a if=$arg_x"), _rg("b mode=async")),
                      False),
    "explicit_several": ((ENABLE, _g("a if=$arg_x"), ASYNC, _rg("a"),
                          _rg("b if=$arg_y"), _rg("c")), False),
    "explicit_hold_and_copies": (
        (ENABLE, _g("a if=$arg_x"), _rg("b mode=blocking if=$arg_y break"),
         _rg("a mode=async"), _rg("c mode=async")), False),
    # no response inspection
    "off": ((ENABLE, _g("a if=$arg_x"), OFF), False),
    "unset": ((ENABLE, _g("a if=$arg_x")), False),
}


@pytest.mark.parametrize("case", sorted(FIRST))
def test_implicit_response_group_with_a_condition(stack, case):
    """a condition on the first xngin_group is an error where that line
    would also name the group of the responses, and only there"""
    conf, refused = FIRST[case]
    if refused:
        _fails(stack, IMPLICIT, _loc(*conf))
    else:
        _loads(stack, _loc(*conf))


def test_hold_without_enable_is_only_the_old_warning(stack):
    """under `xngin_enable off` xngin_response on holds nothing: no
    implicit group, and the warning there has always been"""
    ok, err, warns = _load(
        stack, _loc("xngin_enable off;", _g("a if=$arg_x"), ON))
    assert ok and len(warns) == 1, err
    assert '"xngin_response on" has no effect in this location' in warns[0]


# {name: (outer location, nested one, refused)}; the outer one has
# xngin_enable on where nothing else is said
NESTED = {
    "off_inside": (_g("a if=$arg_x") + _rg("b") + ON, OFF, False),
    "off_and_group_inside": (ON + _g("b"), OFF + _g("a if=$arg_x"), False),
    "response_inside": (_g("a if=$arg_x"), ON, True),
    "group_inside": (ON + _g("b"), _g("a if=$arg_x"), True),
    "group_inside_replaces": (ASYNC + _rg("c") + _g("a if=$arg_x"),
                              _g("b"), False),
    "enable_inside": ("xngin_enable off;" + ON + _g("a if=$arg_x"),
                      ENABLE, True),
    "enable_off_inside": (_g("a if=$arg_x"), "xngin_enable off;" + ON,
                          False),
    "line_inherited": (_rg("b") + _g("a if=$arg_x"), ON, False),
    "line_reset_inside": (ON + _rg("b") + _g("a if=$arg_x"), RESET, True),
    "all_inherited": (ON + _rg("b") + _g("a if=$arg_x"), "", False),
    "several_inherited": (ASYNC + _rg("a") + _rg("b") + _g("a if=$arg_x"),
                          "", False),
    "several_reset_inside": (ASYNC + _rg("a") + _rg("b")
                             + _g("a if=$arg_x"), RESET, True),
}


@pytest.mark.parametrize("case", sorted(NESTED))
def test_implicit_response_group_over_two_levels(stack, case):
    """what is in effect decides, whichever level wrote it"""
    outer, inner, refused = NESTED[case]
    if "xngin_enable" not in outer:
        outer = ENABLE + outer
    ok, err, _ = _load(stack, _loc(
        outer, inner=f"location /l/in/ {{ {inner} {RET} }}"))
    assert ok != refused, err
    assert (IMPLICIT in err) == refused, err


def test_implicit_response_group_under_http_level_on(stack):
    """xngin_response on in http{} and `off` in the server: neither the
    server nor a location with a conditional line is refused"""
    _loads(stack, _loc(ENABLE, _g("a if=$arg_x")), main_extra=ON,
           srv_extra=OFF)


@pytest.mark.parametrize("own", [_rg("b"), OFF])
@pytest.mark.parametrize("level", ["server", "http"])
@pytest.mark.parametrize("resp", [ON, ASYNC])
def test_implicit_response_group_on_the_server(stack, level, resp, own):
    """a request that matches no location gets the server's lines, so
    the server is refused though every location names its response group
    or has response inspection off. xngin_response is the server's or
    that of http{}"""
    kw = {"srv_extra": ENABLE + _g("a if=$arg_x")}
    if level == "http":
        kw["main_extra"] = resp
    else:
        kw["srv_extra"] += resp
    # every location of the server, the harness's probe one included
    _fails(stack, IMPLICIT, _loc(own), loc_extra=own, probe=own, **kw)


def test_response_group_on_the_server_is_enough(stack):
    _loads(stack, _loc(), srv_extra=(
        ENABLE + _g("a if=$arg_x") + ON + _rg("a")))


# ---- lines that never match ----

@pytest.mark.parametrize("lines,never", [
    (("a break", "b"), "b"),
    (("a break", "a if=$arg_x"), "a"),
    (("a", "b break", "c if=$arg_x break", "a"), "ca"),
    (("a if=$arg_x break", "b break mode=async", "c"), "c"),
    # with a condition, or without `break`, the check goes on
    (("a if=$arg_x break", "b"), ""),
    (("a", "a", "b"), ""),
    (("a if=1 break", "b"), ""),
    (("a", "b break"), ""),
])
@pytest.mark.parametrize("enable", [ENABLE, ""])
def test_line_after_unconditional_break_warns(stack, enable, lines, never):
    """one warning for each line after an unconditional one with
    `break`, where the lines are written; none in the nested location,
    `if` and limit_except blocks that inherit them"""
    _loads(stack, _loc(
        enable, _g(*lines), "if ($arg_q) { return 204; }",
        "limit_except GET { deny all; }",
        inner=f"location /l/in/ {{ {ENABLE} {RET} }}"), never=never)


def test_line_that_never_matches_on_the_server(stack):
    """the server level has no location name to tell it from an `if`"""
    _loads(stack, _loc(ENABLE), srv_extra=_g("a break", "b"), never="b")


def test_break_ends_only_its_own_level(stack):
    """lines of a nested level replace the outer ones: the outer
    `break` says nothing about them"""
    _loads(stack, _loc(ENABLE, _g("a break"), inner=(
        f"location /l/in/ {{ {_g('b', 'c')} {RET} }}")))
