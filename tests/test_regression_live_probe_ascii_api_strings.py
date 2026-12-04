"""regression: a live probe sent an em dash in an IAM role description, and IAM refused it.

PROBE-SCP-01 creates a canary role with ``Description="... canary — synthetic
..."``. IAM accepts only ``[\\u0009\\u000A\\u000D\\u0020-\\u007E\\u00A1-\\u00FF]``
there, so ``create_role`` failed with a ValidationError before the probe
reached the deny it judges. Other AWS APIs are as strict or stricter about
names, descriptions and tag values, so every string literal the live probes
and the tests/live helpers hand to an AWS API under such an argument stays
printable ASCII.

The test parses the files (``ast``) and looks at keyword arguments of calls
whose name is ``Description``, ends in ``Description`` or ``Name``, or is
``Tags``/``Tag``: every string literal inside the value -- a plain string, the
literal parts of an f-string, the strings of a list, tuple or dict -- must be
ASCII. Comments, docstrings and assertion messages are not keyword arguments
of a call, so they are not read; a value built from a variable is not a
literal and is not read either (nothing here follows names).
"""

import ast
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
FILES = sorted(
    [*(REPO / "tests/live").glob("*.py"), *(REPO / "tests/live/probes").glob("*.py")]
)
ARGUMENT_SUFFIXES = ("Description", "Name")
ARGUMENT_NAMES = {"Tags", "Tag"}


def _api_argument(name):
    return name is not None and (name in ARGUMENT_NAMES or name.endswith(ARGUMENT_SUFFIXES))


def _literals(node):
    """Every string literal inside a keyword value, with its line."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.lineno, node.value
    elif isinstance(node, ast.JoinedStr):
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                yield node.lineno, part.value
    elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for element in node.elts:
            yield from _literals(element)
    elif isinstance(node, ast.Dict):
        for key in node.keys:
            if key is not None:
                yield from _literals(key)
        for value in node.values:
            yield from _literals(value)


def _offending(path):
    shown = path.relative_to(REPO) if path.is_relative_to(REPO) else path
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if not _api_argument(keyword.arg):
                continue
            for lineno, text in _literals(keyword.value):
                bad = sorted({c for c in text if ord(c) > 0x7E or (ord(c) < 0x20 and c not in "\t\n\r")})
                if bad:
                    yield "%s:%d: %s=%r carries %s" % (
                        shown, lineno, keyword.arg, text,
                        ", ".join("U+%04X" % ord(c) for c in bad),
                    )


def test_scanner_reads_the_probe_files():
    assert any(p.name == "test_probe_scp_guardrails.py" for p in FILES), "the SCP guardrail probe is not among the scanned files"


def test_api_string_arguments_of_the_live_probes_are_ascii():
    problems = [line for path in FILES for line in _offending(path)]
    assert not problems, (
        "string literals handed to an AWS API under a Description, *Name or Tags argument must be "
        "printable ASCII (IAM refuses an em dash in a role description, for example):\n" + "\n".join(problems)
    )


@pytest.mark.parametrize(
    "source,expected",
    [
        ('c.create_role(RoleName="x", Description="canary \u2014 safe")', True),
        ('c.put_metric_alarm(AlarmName="x", AlarmDescription=f"probe \u2014 {n}")', True),
        ('c.tag(Tags=[{"Key": "ManagedBy", "Value": "tlz\u2013probe"}])', True),
        ('c.create_role(RoleName="x", Description="canary - safe")', False),
        ('c.get(Bucket="b", Key="k")  # \u2014 a comment is not an argument', False),
        ('def f():\n    """docstring \u2014 not an argument"""\n    c.create_role(RoleName="x")', False),
        ('assert ok, "message \u2014 not an API argument"', False),
    ],
)
def test_scanner_decides_on_api_arguments_only(tmp_path, source, expected):
    probe = tmp_path / "test_probe_sample.py"
    probe.write_text(source + "\n", encoding="utf-8")
    assert bool(list(_offending(probe))) is expected
