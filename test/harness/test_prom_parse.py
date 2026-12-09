"""The strict Prometheus text parser of resp_tap_util: what it takes
and what it rejects, with and without Angie's leading template line."""

import pytest

from resp_tap_util import prom_parse

HEAD = '# Angie Prometheus template "xngin"\n'

FAMILY = ('# HELP xngin_shed_total Shed.\n'
          '# TYPE xngin_shed_total counter\n'
          'xngin_shed_total{group="waf"} 3\n'
          'xngin_shed_total{group="q\\"b\\\\s\\nn"} 0\n')


def test_accepts():
    want = {"xngin_shed_total": {
        "help": "Shed.", "type": "counter",
        "samples": {(("group", "waf"),): 3,
                    (("group", 'q"b\\s\nn'),): 0}}}
    assert prom_parse(FAMILY) == want
    assert prom_parse(HEAD + FAMILY, angie=True) == want
    assert prom_parse(HEAD, angie=True) == {}


@pytest.mark.parametrize("text, angie", [
    # Angie's head line: missing, twice, or where none belongs
    (FAMILY, True),
    (HEAD + HEAD + FAMILY, True),
    (HEAD + FAMILY, False),
    (FAMILY + HEAD, True),
    ('# Angie Prometheus template xngin\n' + FAMILY, True),
    # a label value as Angie copies it, unescaped
    (HEAD + FAMILY + 'xngin_shed_total{group="q"x"} 0\n', True),
    (HEAD + FAMILY + 'xngin_shed_total{group="a\\b"} 0\n', True),
    # HELP and TYPE: missing, out of order, twice; a counter's name
    (FAMILY.split("\n", 1)[1], False),
    ('# TYPE xngin_shed_total counter\n# HELP xngin_shed_total Shed.\n'
     'xngin_shed_total 1\n', False),
    (FAMILY + FAMILY, False),
    ('# HELP xngin_shed Shed.\n# TYPE xngin_shed counter\n'
     'xngin_shed 1\n', False),
    # a sample outside its family, twice, or not a whole number
    (FAMILY + 'xngin_held_total{group="waf"} 1\n', False),
    (FAMILY + 'xngin_shed_total{group="waf"} 4\n', False),
    (FAMILY.replace("} 3\n", "} 3.5\n"), False),
    # no final newline
    (FAMILY[:-1], False),
])
def test_rejects(text, angie):
    with pytest.raises(AssertionError):
        prom_parse(text, angie=angie)
