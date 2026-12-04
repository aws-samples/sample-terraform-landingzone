#!/usr/bin/env python3
"""Name the keys of env/common.hcl and env/accounts.hcl that nothing reads, before the plan.

Every optional key of env/common.hcl is read as try(local.common.locals.<key>, <default>) under
stacks/ and configurations/, so a misspelt key takes the default at plan time without a word.
This check reads the two files offline -- no Terraform, no Terragrunt, no AWS call -- and prints
every top-level key of their locals block that is

  * not a key of the matching env/<name>.hcl.example,
  * not read as <name>.locals.<key> in a *.hcl file under stacks/ or configurations/
    (hidden directories such as .terragrunt-cache do not count), and
  * not referenced as local.<key> inside the file itself (a private helper value),

with the closest known key as a hint:

    env/common.hcl:412: unrecognized key enable_loging (did you mean enable_logging?)

Exit code: 0 when every key is known. With a finding, 0 by default (a warning on stderr) and 1
with CONFIG_CHECK=strict. A file that does not exist is noted on stderr and is not a finding.
Exit 2 for a CONFIG_CHECK value other than warn or strict, a missing example file, or a file
that is not UTF-8.

    make config-check                        # warn
    CONFIG_CHECK=strict make config-check    # fail on a finding
    python3 tools/config-check.py --root <checkout>
"""

from __future__ import annotations

import argparse
import difflib
import os
import re
import sys
from pathlib import Path

IDENT = r"[A-Za-z_][A-Za-z0-9_-]*"
_HEREDOC = re.compile(r"<<-?(" + IDENT + r")[ \t]*(?=\n|$)")
_KEY = re.compile(r"^\s*(" + IDENT + r")\s*=(?!=)")
_BLOCK = re.compile(r"^\s*(" + IDENT + r")\b[^={}]*\{")
_SELF = re.compile(r"\blocal\.(" + IDENT + r")")
ENV_FILES = ("common", "accounts")
CODE_DIRS = ("stacks", "configurations")


def _scan(text: str):
    """Return the text without comments and the bracket depth at the start of every line.

    Braces inside strings, interpolations and heredoc bodies do not count; the text of strings
    and heredocs is kept so that local.<key> references inside them are still visible.
    """
    out = []
    starts = [0]
    depth = 0
    stack = ["code"]  # code | string | interp | heredoc
    levels = []  # open braces per interpolation
    marker = None
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        mode = stack[-1]
        if mode == "code":
            if char == "#" or (char == "/" and nxt == "/"):
                end = text.find("\n", i)
                i = n if end < 0 else end
                continue
            if char == "/" and nxt == "*":
                end = text.find("*/", i + 2)
                end = n if end < 0 else end + 2
                for dropped in text[i:end]:
                    if dropped == "\n":
                        out.append("\n")
                        starts.append(depth)
                i = end
                continue
            if char == '"':
                stack.append("string")
            elif char == "<" and nxt == "<":
                opener = _HEREDOC.match(text, i)
                if opener:
                    marker = opener.group(1)
                    stack.append("heredoc")
                    out.append(opener.group(0))
                    i = opener.end()
                    continue
            elif char in "{[(":
                depth += 1
            elif char in "}])":
                depth -= 1
        elif mode == "string":
            if char == "\\":
                out.append(text[i : i + 2])
                i += 2
                continue
            if char in "$%" and nxt == "{":
                stack.append("interp")
                levels.append(0)
                out.append(text[i : i + 2])
                i += 2
                continue
            if char == '"':
                stack.pop()
        elif mode == "interp":
            if char == '"':
                stack.append("string")
            elif char == "{":
                levels[-1] += 1
            elif char == "}":
                if levels[-1] == 0:
                    levels.pop()
                    stack.pop()
                else:
                    levels[-1] -= 1
        elif char != "\n":  # heredoc: whole lines until the marker line
            end = text.find("\n", i)
            end = n if end < 0 else end
            line = text[i:end]
            if line.strip() == marker:
                stack.pop()
            out.append(line)
            i = end
            continue
        out.append(char)
        if char == "\n":
            starts.append(depth)
        i += 1
    return "".join(out), starts


def top_level_keys(text: str):
    """(key, line number) of every attribute written directly inside a top-level locals block."""
    code, starts = _scan(text)
    keys = []
    block = None
    for number, line in enumerate(code.split("\n"), 1):
        depth = starts[number - 1]
        if depth == 0:
            opened = _BLOCK.match(line)
            if opened:
                block = opened.group(1)
            continue
        if depth == 1 and block == "locals":
            attribute = _KEY.match(line)
            if attribute:
                keys.append((attribute.group(1), number))
    return keys


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        raise SystemExit("config-check: %s is not UTF-8: %s" % (path, error))


def _read_sites(root: Path, name: str):
    """Keys read as <name>.locals.<key> in the units; hidden directories (caches) do not count."""
    reads = re.compile(r"\b%s\.locals\.(%s)" % (re.escape(name), IDENT))
    keys = set()
    for folder in CODE_DIRS:
        for path in sorted((root / folder).rglob("*.hcl")):
            if any(part.startswith(".") for part in path.relative_to(root).parts):
                continue
            keys.update(reads.findall(_scan(_read(path))[0]))
    return keys


def check(root: Path, name: str):
    """Findings for env/<name>.hcl as printed lines; None when the file does not exist."""
    path = root / "env" / ("%s.hcl" % name)
    example = root / "env" / ("%s.hcl.example" % name)
    if not path.is_file():
        return None
    if not example.is_file():
        raise SystemExit("config-check: %s not found" % example)
    text = _read(path)
    known = {key for key, _line in top_level_keys(_read(example))}
    known.update(_read_sites(root, name))
    known.update(_SELF.findall(_scan(text)[0]))
    lines = []
    for key, number in top_level_keys(text):
        if key in known:
            continue
        hint = difflib.get_close_matches(key, sorted(known), n=1, cutoff=0.6)
        suffix = " (did you mean %s?)" % hint[0] if hint else ""
        lines.append("env/%s.hcl:%d: unrecognized key %s%s" % (name, number, key, suffix))
    return lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root holding env/, stacks/ and configurations/ (default: this checkout)",
    )
    args = parser.parse_args(argv)
    mode = os.environ.get("CONFIG_CHECK", "warn")
    if mode not in ("warn", "strict"):
        print("config-check: CONFIG_CHECK must be warn or strict, not %r" % mode, file=sys.stderr)
        return 2
    findings = 0
    for name in ENV_FILES:
        lines = check(args.root, name)
        if lines is None:
            print("config-check: env/%s.hcl not found, nothing to check" % name, file=sys.stderr)
            continue
        for line in lines:
            print(line)
        findings += len(lines)
    if findings and mode == "strict":
        print("config-check: %d unrecognized key(s)" % findings, file=sys.stderr)
        return 1
    if findings:
        print(
            "config-check: %d unrecognized key(s), warning only; "
            "CONFIG_CHECK=strict makes this an error" % findings,
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
