"""regression: the Audit deployer role could not create the GuardDuty export into the central bucket.

``CreatePublishingDestination`` to a prefix checks ``s3:ListBucket`` and
``s3:GetObject`` for the IAM role that calls it. With the finding consumers in
the Audit account that role is ``arn:<partition>:iam::<audit>:role/<account_access_role_name>``
and the bucket lives in the management account, so only the bucket policy can
grant it -- and the generated policy named service principals only. The
logging module now takes ``guardduty_export_reader_role_arns``; this pins that
``stacks/management/logging`` derives the list from the same accounts it
passes as ``finding_export_source_account_ids`` (the Audit account of
env/accounts.hcl) and the ``account_access_role_name`` of env/common.hcl, and
that both stay empty while no Audit account is known, so the policy of an
existing deployment without one is unchanged.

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
UNIT = "stacks/management/logging"
AUDIT_ID = "123456789012"  # documented placeholder, never a real id
ROLE_RE = re.compile(r'^\s*account_access_role_name\s*=\s*"([^"]+)"', re.MULTILINE)
AUDIT_RE = re.compile(r'^(\s*audit_account_id\s*=\s*)""', re.MULTILINE)

STANDIN_AWS = (
    "#!/usr/bin/env bash\n"
    "echo 'An error occurred (ParameterNotFound) when calling the GetParameter operation: stand-in'\n"
    "exit 254\n"
)

pytestmark = pytest.mark.skipif(
    shutil.which("terragrunt") is None,
    reason="terragrunt not on PATH: the export reader wiring pin renders the stack with it",
)


def _tracked_files():
    out = subprocess.run(  # nosec B603 B607 -- argv list of this repository's paths and literals, no shell
        ["git", "-C", str(REPO), "ls-files", "-z"],
        check=True, capture_output=True,
    ).stdout.decode()
    return [p for p in out.split("\0") if p]


def _stage(tmp_path, audit_id):
    root = tmp_path / "tree"
    for rel in _tracked_files():
        src = REPO / rel
        if not src.is_file():
            continue
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    example = (root / "env/common.hcl.example").read_text()
    common = re.sub(r"^(\s*enable_logging\s*=\s*)false\b", r"\1true", example, flags=re.MULTILINE)
    (root / "env/common.hcl").write_text(common)
    role = ROLE_RE.search(common)
    assert role, "env/common.hcl.example sets no account_access_role_name"

    accounts = (root / "env/accounts.hcl.example").read_text()
    if audit_id:
        accounts, n = AUDIT_RE.subn(r'\1"%s"' % audit_id, accounts, count=1)
        assert n == 1, "env/accounts.hcl.example has no empty audit_account_id to set"
    (root / "env/accounts.hcl").write_text(accounts)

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
    return root, role.group(1), env


def _render(root, env):
    proc = subprocess.run(  # nosec B603 B607 -- argv list of this repository's paths and literals, no shell
        ["terragrunt", "render", "--json", "--log-level", "error"],
        cwd=root / UNIT, env=env, capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, "%s: terragrunt render failed (rc=%d):\n%s" % (
        UNIT, proc.returncode, proc.stderr[-2000:],
    )
    return json.loads(proc.stdout).get("inputs") or {}


def test_regression_export_reader_roles_follow_the_export_source_accounts(tmp_path):
    root, role, env = _stage(tmp_path, AUDIT_ID)
    inputs = _render(root, env)
    assert inputs.get("finding_export_source_account_ids") == [AUDIT_ID], inputs.get("finding_export_source_account_ids")
    assert inputs.get("guardduty_export_reader_role_arns") == ["arn:aws:iam::%s:role/%s" % (AUDIT_ID, role)], (
        "%s: the Audit deployer role is not passed as guardduty_export_reader_role_arns: %r" % (
            UNIT, inputs.get("guardduty_export_reader_role_arns")))


def test_regression_without_an_audit_account_both_lists_stay_empty(tmp_path):
    root, _, env = _stage(tmp_path, "")
    inputs = _render(root, env)
    assert inputs.get("finding_export_source_account_ids") == [], inputs.get("finding_export_source_account_ids")
    assert inputs.get("guardduty_export_reader_role_arns") == [], (
        "%s: without an Audit account the reader list must be empty so the bucket policy stays the generated document: %r" % (
            UNIT, inputs.get("guardduty_export_reader_role_arns")))
