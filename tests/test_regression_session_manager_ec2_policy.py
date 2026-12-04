"""regression: the Session Manager instance policy denied the agent two calls it makes.

``configurations/policies/security/session-manager-ec2-policy.json`` is the
IAM policy the security module attaches to instance roles
(``aws_iam_policy.session_manager_ec2``). Two of its grants did not match
the calls the SSM Agent makes when a session is logged and encrypted:

  * ``logs:DescribeLogGroups`` sat in the log-group statement, whose
    resource is the configured log group's ARN. The action takes no
    resource type (it lists the account's log groups), so IAM evaluates
    it only against ``"*"``; scoped to a log-group ARN it is a denial.
    The fix is its own statement on ``"*"``, rendered together with the
    log-group statement, so that a deployment without CloudWatch session
    logging still grants nothing on the logs service.
  * the KMS statement granted ``kms:GenerateDataKey`` alone. The agent
    also calls ``kms:Decrypt`` to unwrap the session data key and
    ``kms:DescribeKey`` to resolve the configured key; both are added on
    the same key ARN, nothing wider.

The template is rendered the way the module renders it, by Terraform's own
``templatefile`` in ``terraform console``, so what is asserted is the
document ``jsonencode(jsondecode(templatefile(...)))`` would send. The
``*`` grant for ``logs:DescribeLogGroups`` is pinned to the CloudWatch
feature flag, and an empty configuration renders the single
``ssm:GetDocument`` statement it always did.
"""

import base64
import json
import shutil
import subprocess  # nosec B404 -- the test drives terraform console with an argv list, never a shell
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
TEMPLATE = REPO / "configurations/policies/security/session-manager-ec2-policy.json"
ACCOUNT = "111111111111"  # documented placeholder
LOG_GROUP = "/aws/ssm/sessions"
KEY_ARN = "arn:aws:kms:eu-central-1:%s:key/00000000-0000-0000-0000-000000000000" % ACCOUNT

pytestmark = pytest.mark.skipif(
    shutil.which("terraform") is None,
    reason="terraform not on PATH: the template is rendered by terraform console",
)


def _render(tmp_path, s3_bucket_name="", cloudwatch_log_group="", kms_key_id=""):
    """The statements of the policy as the module sends them to IAM."""
    expr = (
        'base64encode(jsonencode(jsondecode(templatefile(%s, {'
        'arn_prefix = "arn:aws", account_id = %s, s3_bucket_name = %s, '
        'cloudwatch_log_group = %s, kms_key_id = %s}))))'
        % tuple(json.dumps(v) for v in (str(TEMPLATE), ACCOUNT, s3_bucket_name, cloudwatch_log_group, kms_key_id))
    )
    proc = subprocess.run(  # nosec B603 B607 -- argv list of literals, no shell
        ["terraform", "console"],
        cwd=tmp_path, input=expr, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, "terraform console failed (rc=%d):\n%s" % (proc.returncode, proc.stderr[-2000:])
    document = json.loads(base64.b64decode(proc.stdout.strip().strip('"')))
    assert document["Version"] == "2012-10-17"
    return {s["Sid"]: s for s in document["Statement"]}


def _actions(statement):
    actions = statement["Action"]
    return {actions} if isinstance(actions, str) else set(actions)


def _grants(statements, action):
    """Sids of the statements that grant the action, with their resources."""
    return {sid: s["Resource"] for sid, s in statements.items() if action in _actions(s)}


def test_regression_describe_log_groups_is_granted_on_star_apart_from_the_log_group(tmp_path):
    statements = _render(tmp_path, cloudwatch_log_group=LOG_GROUP)
    grants = _grants(statements, "logs:DescribeLogGroups")
    assert list(grants.values()) == ["*"], (
        "logs:DescribeLogGroups takes no resource type; it is granted here as %r" % (grants,)
    )
    (sid,) = grants
    assert _actions(statements[sid]) == {"logs:DescribeLogGroups"}, (
        "the statement on * must carry nothing but logs:DescribeLogGroups"
    )
    log_group = statements["CloudWatchSessionLogging"]
    assert _actions(log_group) == {"logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"}
    assert log_group["Resource"] == "arn:aws:logs:*:%s:log-group:%s:*" % (ACCOUNT, LOG_GROUP)


def test_regression_kms_statement_grants_decrypt_and_describe_key_on_the_key(tmp_path):
    statements = _render(tmp_path, kms_key_id=KEY_ARN)
    kms = statements["KMSSessionEncryption"]
    assert _actions(kms) == {"kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"}
    assert kms["Resource"] == KEY_ARN
    assert _grants(statements, "kms:Decrypt") == {"KMSSessionEncryption": KEY_ARN}, "kms:Decrypt only on the key"


def test_regression_star_grants_follow_the_features(tmp_path):
    # Nothing configured: the one statement the policy always had, nothing on logs or kms.
    bare = _render(tmp_path)
    assert set(bare) == {"SSMGetDocument"}
    assert _actions(bare["SSMGetDocument"]) == {"ssm:GetDocument"}
    # The * grant for logs:DescribeLogGroups exists only with CloudWatch session logging.
    without_logs = _render(tmp_path, s3_bucket_name="tlz-session-logs", kms_key_id=KEY_ARN)
    assert _grants(without_logs, "logs:DescribeLogGroups") == {}
    assert not any(a.startswith("logs:") for s in without_logs.values() for a in _actions(s))
    # Everything on: one statement per feature plus the list grant, and * only where the action takes no resource.
    full = _render(tmp_path, s3_bucket_name="tlz-session-logs", cloudwatch_log_group=LOG_GROUP, kms_key_id=KEY_ARN)
    on_star = {a for s in full.values() if s["Resource"] == "*" for a in _actions(s)}
    assert on_star == {"ssm:GetDocument", "logs:DescribeLogGroups"}
    assert set(full) >= {"SSMGetDocument", "S3SessionLogging", "CloudWatchSessionLogging", "KMSSessionEncryption"}
    assert len(full) == 5
