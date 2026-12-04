"""regression: the module inputs the stacks pass from env/common.hcl fall back to the module defaults.

Several module inputs existed only in the modules: no stack passed them, so a
value in env/common.hcl reached nothing. The stacks now read each of them as
``try(local.common.locals.<key>, <module default>)``, which is only safe for a
deployment that applied the previous release when the fallback literal IS the
module's own default -- otherwise the first plan after the upgrade changes
the deployment. This pins, for every wired key:

* the stack that owns the module reads the key through ``try()``;
* with the key absent from env/common.hcl, the input Terragrunt renders for
  the stack equals the module variable's default. Both sides are evaluated by
  Terragrunt: the stack through ``terragrunt render`` of a staged tree, the
  default by rendering the ``default = ...`` text of the module's
  variables.tf as an input of a throwaway unit, so no HCL is parsed here.

The organization stack's trusted-access list is pinned beside them: it is
unchanged while neither ``alternate_contacts`` nor ``primary_contact`` is set,
and gains ``account.<dns suffix>`` -- the AWS Account Management principal
the contacts need -- once one of them is.

The render runs in a staged copy of the tracked tree under ``tmp_path`` with a
stand-in ``aws`` first on PATH that answers ParameterNotFound, so nothing
reaches AWS and no credentials are needed. Without ``terragrunt`` on PATH the
test skips and says so.
"""

import json
import os
import re
import shutil
import subprocess  # nosec B404 -- the suite drives git/terragrunt with argv lists, never a shell
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
ENABLE_RE = re.compile(r"^(\s*enable_\w+\s*=\s*)false\b", re.MULTILINE)

# (module, input) -> stack unit that passes it from env/common.hcl
WIRED = {
    ("accounts", "filter_by_state"): "stacks/management/accounts",
    ("accounts", "alternate_contacts"): "stacks/management/accounts",
    ("accounts", "primary_contact"): "stacks/management/accounts",
    ("member-roles", "create_config_service_linked_role"): "stacks/management/member-roles",
    ("control-tower", "register_ous_with_baseline"): "stacks/management/control-tower",
    ("control-tower", "ou_baseline_version"): "stacks/management/control-tower",
    ("control-tower", "identity_center_enabled_baseline_arn"): "stacks/management/control-tower",
    ("control-tower", "centralized_logging_kms_key_arn"): "stacks/management/control-tower",
    ("logging", "control_tower_log_archive_role_arns"): "stacks/management/logging",
    ("networking", "endpoint_zone_name_map_enabled"): "stacks/management/networking",
    ("organization", "scp_revert_attach_policy_action"): "stacks/management/organization",
    ("security", "account_defaults"): "stacks/management/security",
}
ORGANIZATION = "stacks/management/organization"
TRUSTED = "aws_service_access_principals"
CONTACT = (
    'alternate_contacts = { BILLING = { name = "Billing Team", title = "Finance", '
    'email_address = "billing@example.com", phone_number = "+49 30 1234567" } }'
)

STANDIN_AWS = (
    "#!/usr/bin/env bash\n"
    "echo 'An error occurred (ParameterNotFound) when calling the GetParameter operation: stand-in'\n"
    "exit 254\n"
)

pytestmark = pytest.mark.skipif(
    shutil.which("terragrunt") is None,
    reason="terragrunt not on PATH: the stack wiring pin renders the stacks with it",
)


def _tracked_files():
    out = subprocess.run(  # nosec B603 B607 -- argv list of this repository's paths and literals, no shell
        ["git", "-C", str(REPO), "ls-files", "-z"],
        check=True, capture_output=True,
    ).stdout.decode()
    return [p for p in out.split("\0") if p]


def _default_text(module, name):
    """The ``default = ...`` expression of a module variable, as written in variables.tf."""
    text = (REPO / "modules" / module / "variables.tf").read_text(encoding="utf-8")
    start = text.index('variable "%s" {' % name)
    block = text[start:text.index("\n}", start)]
    match = re.search(r"^\s*default\s*=\s*", block, re.MULTILINE)
    assert match, "modules/%s: variable %s declares no default" % (module, name)
    rest = block[match.end():]
    if rest[0] not in "[{":
        return rest.splitlines()[0].strip()
    depth = 0
    for i, char in enumerate(rest):
        depth += char in "[{"
        depth -= char in "]}"
        if depth == 0:
            return rest[: i + 1]
    raise AssertionError("modules/%s: unbalanced default of %s" % (module, name))


def _stage(tmp_path, extra_common=""):
    root = tmp_path / "tree"
    for rel in _tracked_files():
        src = REPO / rel
        if not src.is_file():
            continue
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    example = (root / "env/common.hcl.example").read_text()
    for _, name in WIRED:
        assert not re.search(r"^\s*%s\s*=" % name, example, re.MULTILINE), (
            "env/common.hcl.example sets %s: the fallback cannot be measured from it" % name
        )
    common = ENABLE_RE.sub(r"\1true", example)
    if extra_common:
        common, n = re.subn(r"^locals \{\n", "locals {\n  %s\n" % extra_common, common, count=1, flags=re.MULTILINE)
        assert n == 1, "env/common.hcl.example has no top-level locals block to extend"
    (root / "env/common.hcl").write_text(common)
    shutil.copy2(root / "env/accounts.hcl.example", root / "env/accounts.hcl")

    subprocess.run(["git", "init", "-q", str(root)], check=True)  # nosec B603 B607 -- argv list of this repository's paths and literals, no shell

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    aws = bin_dir / "aws"
    aws.write_text(STANDIN_AWS)
    aws.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = "%s%s%s" % (bin_dir, os.pathsep, env.get("PATH", ""))
    env["TLZ_STATE_DIR"] = str(tmp_path / "state")
    env["TG_NON_INTERACTIVE"] = "true"
    env["TG_NO_COLOR"] = "true"
    for var in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        env.pop(var, None)
    return root, env


def _render(cwd, env):
    proc = subprocess.run(  # nosec B603 B607 -- argv list of this repository's paths and literals, no shell
        ["terragrunt", "render", "--json", "--log-level", "error"],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, "%s: terragrunt render failed (rc=%d):\n%s" % (
        cwd, proc.returncode, proc.stderr[-2000:],
    )
    return json.loads(proc.stdout).get("inputs") or {}


def _module_defaults(tmp_path, env):
    """(module, input) -> the module default, evaluated by Terragrunt from the variables.tf text."""
    unit = tmp_path / "defaults"
    unit.mkdir()
    lines = ["inputs = {"]
    for module, name in WIRED:
        lines.append("  %s__%s = %s" % (module.replace("-", "_"), name, _default_text(module, name)))
    lines.append("}")
    (unit / "terragrunt.hcl").write_text("\n".join(lines) + "\n")
    rendered = _render(unit, env)
    return {(m, n): rendered["%s__%s" % (m.replace("-", "_"), n)] for m, n in WIRED}


def test_regression_every_wired_key_is_read_through_try():
    problems = []
    for (module, name), unit in WIRED.items():
        text = (REPO / unit / "terragrunt.hcl").read_text(encoding="utf-8")
        assert re.search(r"modules/+%s\b" % re.escape(module), text), "%s does not name modules/%s" % (unit, module)
        if not re.search(r"try\(local\.common\.locals\.%s\s*," % re.escape(name), text):
            problems.append("%s: %s is not read as try(local.common.locals.%s, <default>)" % (unit, name, name))
    assert not problems, "\n".join(problems)


def test_regression_wired_fallbacks_equal_the_module_defaults(tmp_path):
    root, env = _stage(tmp_path)
    defaults = _module_defaults(tmp_path, env)
    rendered = {unit: _render(root / unit, env) for unit in sorted(set(WIRED.values()))}
    problems = []
    for (module, name), unit in WIRED.items():
        inputs = rendered[unit]
        if name not in inputs:
            problems.append("%s: input %s is not passed to modules/%s" % (unit, name, module))
        elif inputs[name] != defaults[(module, name)]:
            problems.append("%s: %s falls back to %r, modules/%s defaults to %r -- an existing deployment would plan a change" % (
                unit, name, inputs[name], module, defaults[(module, name)]))
        else:
            print("stack wiring pin: %s.%s == modules/%s default %r" % (unit, name, module, defaults[(module, name)]))
    assert not problems, "\n".join(problems)


def test_regression_trusted_access_gains_account_management_only_with_a_contact(tmp_path):
    root, env = _stage(tmp_path)
    without = _render(root / ORGANIZATION, env)[TRUSTED]
    assert not [p for p in without if p.startswith("account.")], (
        "%s: account.<suffix> is in %s without a contact key: %r" % (ORGANIZATION, TRUSTED, without))

    root, env = _stage(tmp_path / "with-contact", CONTACT)
    with_contact = _render(root / ORGANIZATION, env)[TRUSTED]
    assert with_contact == without + ["account.amazonaws.com"], (
        "%s: with alternate_contacts set, %s must be the unchanged list plus account.amazonaws.com: %r" % (
            ORGANIZATION, TRUSTED, with_contact))
