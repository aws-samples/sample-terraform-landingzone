"""make config-check: a key of env/common.hcl that nothing reads is named before the plan.

Every optional key of env/common.hcl is read as ``try(local.common.locals.<key>, <default>)``
under stacks/ and configurations/, so a misspelt key takes the default at plan time without a
word. tools/config-check.py reads env/common.hcl and env/accounts.hcl offline and prints every
top-level key that neither the matching ``*.example`` file, nor any unit, nor the file itself
knows, with the closest known key as a hint. It warns by default (exit 0) and fails with
``CONFIG_CHECK=strict`` (exit 1); a file with only known keys prints nothing.

The tool is EXECUTED here against a staged tree under ``tmp_path``: the planted typo must be
named with its hint, a read that lives only in a ``.terragrunt-cache`` copy must not count, and
the reader is pinned on the real env/common.hcl.example.
"""

import importlib.util
import os
import re
import subprocess  # nosec B404 -- the suite drives its tools with argv lists, never a shell
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "config-check.py"

COMMON_EXAMPLE = """\
# Every key a unit reads is listed here.
locals {
  region         = "eu-central-1"
  enable_logging = true
  default_tags = {
    Project = "tlz"
  }
  _dns_suffix_by_partition = { aws = "amazonaws.com" }
  dns_suffix               = local._dns_suffix_by_partition["aws"]
}
"""

# The constructs a real file carries: a comment that looks like a key, a map, a multi-line list,
# a string with a brace and an equals sign, an interpolation with a nested quote, a block comment,
# a heredoc whose body carries braces, and a private helper read only inside this file.
COMMON_CLEAN = """\
locals {
  # commented_key = "never a key"
  region         = "eu-central-1"
  enable_logging = true
  default_tags = {
    Project = "tlz"
    Note    = "a = { brace } in a string"
  }
  _helper   = ["a", "b"]
  _suffixes = [
    for s in local._helper : "${lookup({ a = "x" }, s, "y")}.amazonaws.com"
  ]
  /* block_comment_key = 1 */
  cloudwatch_log_group_retention = 90
  policy = <<EOF
{ "Version": "2012-10-17", "Statement": [], "Suffix": "${local._suffixes[0]}" }
EOF
}
"""

COMMON_TYPO = COMMON_CLEAN.replace("  enable_logging = true\n", "  enable_loging = true\n")

ACCOUNTS_EXAMPLE = """\
locals {
  management_account_id = ""
  audit_account_id      = ""
  workload_accounts     = {}
}
"""

UNIT = """\
locals {
  common   = read_terragrunt_config(find_in_parent_folders("env/common.hcl"))
  accounts = read_terragrunt_config(find_in_parent_folders("env/accounts.hcl"))
  retention = try(local.common.locals.cloudwatch_log_group_retention, 90)
  policy    = try(local.common.locals.policy, "")
  audit     = try(local.accounts.locals.audit_account_id, "")
}
"""

# A generated copy under .terragrunt-cache must not make the typo a known key.
CACHED_UNIT = UNIT.replace("cloudwatch_log_group_retention", "enable_loging")


def _stage(tmp_path, common, accounts=ACCOUNTS_EXAMPLE):
    env = tmp_path / "env"
    env.mkdir()
    (env / "common.hcl.example").write_text(COMMON_EXAMPLE, encoding="utf-8")
    (env / "common.hcl").write_text(common, encoding="utf-8")
    (env / "accounts.hcl.example").write_text(ACCOUNTS_EXAMPLE, encoding="utf-8")
    (env / "accounts.hcl").write_text(accounts, encoding="utf-8")
    unit = tmp_path / "stacks" / "management" / "logging"
    unit.mkdir(parents=True)
    (unit / "terragrunt.hcl").write_text(UNIT, encoding="utf-8")
    cache = unit / ".terragrunt-cache" / "abc" / "def"
    cache.mkdir(parents=True)
    (cache / "terragrunt.hcl").write_text(CACHED_UNIT, encoding="utf-8")
    (tmp_path / "configurations").mkdir()
    return tmp_path


def _run(root, mode=None):
    env = {k: v for k, v in os.environ.items() if k != "CONFIG_CHECK"}
    if mode is not None:
        env["CONFIG_CHECK"] = mode
    return subprocess.run(  # nosec B603 -- argv list of this repository's script, no shell
        [sys.executable, str(TOOL), "--root", str(root)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def test_a_misspelt_key_is_named_with_the_nearest_key_and_only_warns(tmp_path):
    done = _run(_stage(tmp_path, COMMON_TYPO))
    assert done.returncode == 0, done.stderr
    assert done.stdout == "env/common.hcl:4: unrecognized key enable_loging (did you mean enable_logging?)\n"
    assert "warning" in done.stderr


def test_strict_mode_fails_on_a_misspelt_key(tmp_path):
    done = _run(_stage(tmp_path, COMMON_TYPO), mode="strict")
    assert done.returncode == 1, done.stderr
    assert "unrecognized key enable_loging (did you mean enable_logging?)" in done.stdout


def test_a_file_with_only_known_keys_prints_nothing(tmp_path):
    root = _stage(tmp_path, COMMON_CLEAN)
    for mode in (None, "warn", "strict"):
        done = _run(root, mode=mode)
        assert done.returncode == 0, done.stderr
        assert done.stdout == ""
        assert done.stderr == ""


def test_the_accounts_file_is_checked_the_same_way(tmp_path):
    accounts = ACCOUNTS_EXAMPLE.replace("audit_account_id ", "audit_acount_id  ")
    done = _run(_stage(tmp_path, COMMON_CLEAN, accounts=accounts), mode="strict")
    assert done.returncode == 1, done.stderr
    assert done.stdout == "env/accounts.hcl:3: unrecognized key audit_acount_id (did you mean audit_account_id?)\n"


def test_an_unknown_mode_is_refused(tmp_path):
    done = _run(_stage(tmp_path, COMMON_CLEAN), mode="stric")
    assert done.returncode == 2
    assert "CONFIG_CHECK" in done.stderr


def test_the_reader_finds_every_top_level_key_of_the_real_example():
    spec = importlib.util.spec_from_file_location("config_check", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    text = (ROOT / "env" / "common.hcl.example").read_text(encoding="utf-8")
    found = {key for key, _line in module.top_level_keys(text)}
    # Independent count: the example indents a top-level key by exactly two spaces.
    expected = set(re.findall(r"^  ([A-Za-z_][A-Za-z0-9_-]*)\s*=(?!=)", text, re.M))
    assert found == expected
    assert len(found) > 300
