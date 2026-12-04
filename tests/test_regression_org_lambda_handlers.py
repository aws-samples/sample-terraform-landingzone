"""regression: two organization-module Lambda handlers left targets bare or claimed reverts they never made.

The two defects pinned:
- policy-strategy.tf: on ``update`` the allow-list detach handler never gave
  FullAWSAccess back to a target that left the allow-list, while that
  target's allow-list attachment was destroyed in the same apply.
- scp-revert.tf: the UpdatePolicy "revert" wrote the CURRENT (tampered)
  content back and returned "Revert completed"; TLZDeploymentRole and the
  function's own role were not excluded. Later: the exemption matched a
  substring of the whole caller ARN instead of the exact role name, and a
  failed revert was answered with status 500 instead of raising.

What runs here is the code the module ships: each handler is read from its
heredoc in the .tf file and executed against a stub organizations client, so
a change to the module is what this test measures. The provider's lambda
invocation semantics (``tf.prev_input`` on update) and the CloudTrail event
shapes are taken from their documentation, not measured.
"""
import importlib.util
import json
import re
import sys
import textwrap
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
ORG = REPO / "modules/organization"


def heredoc(tf_file, local_name):
    text = (ORG / tf_file).read_text()
    match = re.search(local_name + r" = <<-PYTHON\n(.*?)\n\s*PYTHON\n", text, re.S)
    assert match, f"{local_name} heredoc not found in {tf_file}"
    return textwrap.dedent(match.group(1))


class PolicyNotAttachedException(Exception):
    pass


class DuplicatePolicyAttachmentException(Exception):
    pass


class StubOrganizations:
    exceptions = types.SimpleNamespace(
        PolicyNotAttachedException=PolicyNotAttachedException,
        DuplicatePolicyAttachmentException=DuplicatePolicyAttachmentException,
    )

    def __init__(self, contents=None):
        self.calls = []
        self.contents = contents or {}

    def detach_policy(self, PolicyId, TargetId):
        self.calls.append(("detach", PolicyId, TargetId))

    def attach_policy(self, PolicyId, TargetId):
        self.calls.append(("attach", PolicyId, TargetId))

    def describe_policy(self, PolicyId):
        return {"Policy": {"Content": self.contents[PolicyId]}}

    def update_policy(self, PolicyId, Content):
        self.calls.append(("update", PolicyId, Content))


def load(code, stub, path, monkeypatch):
    # The handler is written to index.py next to its known_good_policies.json,
    # as the function's zip packages it, and imported from there.
    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=lambda _name: stub))
    source = path / "index.py"
    source.write_text(code)
    spec = importlib.util.spec_from_file_location("index", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_allow_list_update_reattaches_the_default_policy_to_departed_targets(tmp_path, monkeypatch):
    stub = StubOrganizations()
    handler = load(heredoc("policy-strategy.tf", "policy_strategy_detach_lambda_code"), stub, tmp_path, monkeypatch)

    handler.lambda_handler(
        {
            "policy_id": "p-FullAWSAccess",
            "target_ids": ["ou-b"],
            "tf": {"action": "update", "prev_input": {"policy_id": "p-FullAWSAccess", "target_ids": ["ou-a", "ou-b"]}},
        },
        None,
    )

    assert stub.calls == [("attach", "p-FullAWSAccess", "ou-a"), ("detach", "p-FullAWSAccess", "ou-b")]


SCP = '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}'
TAMPERED = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'


def update_event(policy_id, role):
    return {
        "detail": {
            "eventName": "UpdatePolicy",
            "requestParameters": {"policyId": policy_id},
            "userIdentity": {"sessionContext": {"sessionIssuer": {"arn": f"arn:aws:iam::123456789012:role/{role}"}}},
        }
    }


@pytest.fixture
def revert(tmp_path, monkeypatch):
    (tmp_path / "known_good_policies.json").write_text(json.dumps({"p-managed": SCP}))
    stub = StubOrganizations({"p-managed": TAMPERED, "p-foreign": TAMPERED})
    return stub, load(heredoc("scp-revert.tf", "scp_auto_revert_lambda_code"), stub, tmp_path, monkeypatch)


def test_scp_revert_restores_the_deployed_content_not_the_tampered_one(revert):
    stub, handler = revert
    result = handler.lambda_handler(update_event("p-managed", "AdminRole"), None)
    assert stub.calls == [("update", "p-managed", SCP)]
    assert result["statusCode"] == 200


def test_scp_revert_reports_an_unmanaged_policy_as_not_reverted(revert):
    stub, handler = revert
    result = handler.lambda_handler(update_event("p-foreign", "AdminRole"), None)
    assert stub.calls == []
    assert result["body"].startswith("Not reverted")


@pytest.mark.parametrize("role", ["TLZDeploymentRole", "tlz-scp-auto-revert-lambda"])
def test_scp_revert_skips_the_deployment_role_and_its_own_role(revert, role):
    stub, handler = revert
    result = handler.lambda_handler(update_event("p-managed", role), None)
    assert stub.calls == []
    assert result["body"].startswith("Skipped")


def role_name(tf_file, resource):
    block = re.search(r'resource "aws_iam_role" "' + resource + r'" \{.*?\n\s*name\s*=\s*"([^"]+)"',
                      (ORG / tf_file).read_text(), re.S)
    return block.group(1)


@pytest.mark.parametrize("tf_file, resource", [
    ("policy-strategy.tf", "policy_strategy_detach_lambda"),
])
def test_scp_revert_leaves_the_sibling_detach_functions_alone(revert, tf_file, resource):
    # regression: re-attaching after this
    # function gave an allow-list target FullAWSAccess back.
    stub, handler = revert
    event = update_event("p-FullAWSAccess", role_name(tf_file, resource))
    event["detail"]["eventName"] = "DetachPolicy"
    event["detail"]["requestParameters"]["targetId"] = "ou-a"
    result = handler.lambda_handler(event, None)
    assert stub.calls == []
    assert result["body"].startswith("Skipped")


def test_quarantine_detach_default_names_the_tlz_pipeline():
    variables = (ORG / "variables.tf").read_text()
    default = re.search(r'variable "quarantine_detach_pipeline_names" \{.*?default\s*=\s*(\[.*?\])', variables, re.S)
    pipeline = re.search(r'resource "aws_codepipeline" "this" \{.*?name\s*=\s*"([^"]+)"',
                         (REPO / "modules/pipeline/codepipeline.tf").read_text(), re.S)
    assert json.loads(default.group(1)) == [pipeline.group(1)]


def test_regression_quarantine_release_detaches_nothing():
    # regression: a pipeline success detached the quarantine SCP from every
    # target, whether or not that run configured the account. The release is
    # manual: no code of the module detaches the quarantine SCP.
    module = "\n".join(p.read_text() for p in ORG.glob("*.tf"))
    assert "tlz-quarantine-auto-detach" not in module
    assert 'resource "aws_lambda_function"' not in (ORG / "quarantine.tf").read_text()


def detach_event(policy_id, caller_arn):
    return {
        "detail": {
            "eventName": "DetachPolicy",
            "requestParameters": {"policyId": policy_id, "targetId": "ou-a"},
            "userIdentity": {"sessionContext": {"sessionIssuer": {"arn": caller_arn}}},
        }
    }


OPERATOR = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/eu-central-1/AWSReservedSSO_Admin_abc123"


@pytest.mark.parametrize("policy_id", ["p-foreign", "p-quarantine"])
def test_regression_detach_of_unmanaged_or_quarantine_policy_is_not_reverted(revert, monkeypatch, policy_id):
    # regression: a DetachPolicy was undone for any policy id, so the manual
    # release of the quarantine SCP and detaches of policies the module does not
    # manage were re-attached at once.
    monkeypatch.setenv("SCP_REVERT_QUARANTINE_POLICY_IDS", json.dumps(["p-quarantine"]))
    (Path(revert[1].__file__).parent / "known_good_policies.json").write_text(
        json.dumps({"p-managed": SCP, "p-quarantine": SCP}))
    stub, handler = revert
    result = handler.lambda_handler(detach_event(policy_id, OPERATOR), None)
    assert stub.calls == []
    assert result["statusCode"] == 409


def test_regression_detach_of_managed_policy_is_reverted(revert):
    stub, handler = revert
    result = handler.lambda_handler(detach_event("p-managed", OPERATOR), None)
    assert stub.calls == [("attach", "p-managed", "ou-a")]
    assert result["statusCode"] == 200


def test_regression_exempt_principal_arn_skips_revert(revert, monkeypatch):
    # regression: on the default path every apply runs as the operator's own
    # principal, which no exemption could name, so the function undid it.
    monkeypatch.setenv("SCP_REVERT_EXEMPT_ARNS", json.dumps([OPERATOR]))
    stub, handler = revert
    result = handler.lambda_handler(detach_event("p-managed", OPERATOR), None)
    assert stub.calls == []
    assert result["body"].startswith("Skipped")


def principal_event(caller_arn):
    # An IAM user or an assumed-role session: userIdentity.arn carries the
    # caller and there is no sessionIssuer.
    return {
        "detail": {
            "eventName": "UpdatePolicy",
            "requestParameters": {"policyId": "p-managed"},
            "userIdentity": {"arn": caller_arn},
        }
    }


@pytest.mark.parametrize("caller_arn", [
    "arn:aws:iam::123456789012:user/x-Deployment",
    "arn:aws:iam::123456789012:role/evil-Deployment/Admin",
    "arn:aws:iam::123456789012:role/MyOrganizationAccountAccessRoleX",
])
def test_regression_exemption_requires_the_exact_role_name(revert, caller_arn):
    # regression: the built-in exemption was a substring match over the whole
    # caller ARN, so a user, a path or a role whose name merely contained
    # "-Deployment" or "OrganizationAccountAccessRole" was never reverted. Any
    # principal with the Organizations write permissions could pick such a name.
    stub, handler = revert
    result = handler.lambda_handler(principal_event(caller_arn), None)
    assert stub.calls == [("update", "p-managed", SCP)]
    assert result["statusCode"] == 200


@pytest.mark.parametrize("caller_arn", [
    "arn:aws:iam::123456789012:role/TLZDeploymentRole",
    "arn:aws:iam::123456789012:role/OrganizationAccountAccessRole",
    "arn:aws:sts::123456789012:assumed-role/AWSControlTowerExecution/x",
])
def test_trusted_automation_roles_are_exempt_by_exact_name(revert, caller_arn):
    stub, handler = revert
    result = handler.lambda_handler(principal_event(caller_arn), None)
    assert stub.calls == []
    assert result["body"].startswith("Skipped")


def test_regression_failed_revert_raises(revert, monkeypatch):
    # regression: every exception was caught and answered with status 500,
    # which counts as a successful asynchronous invocation: no retry, nothing
    # in the dead-letter queue, and only "change detected" for a revert that
    # never happened.
    stub, handler = revert

    def attach_policy(PolicyId, TargetId):
        raise RuntimeError("AccessDeniedException")

    monkeypatch.setattr(stub, "attach_policy", attach_policy)
    with pytest.raises(RuntimeError):
        handler.lambda_handler(detach_event("p-managed", OPERATOR), None)


def attach_event(policy_id, target_id, caller_arn=OPERATOR, error_code=None):
    # The Organizations user guide's CloudTrail example for AttachPolicy:
    # requestParameters carries policyId and targetId; a call AWS refused
    # carries errorCode as well and attached nothing.
    detail = {
        "eventName": "AttachPolicy",
        "requestParameters": {"policyId": policy_id, "targetId": target_id},
        "userIdentity": {"sessionContext": {"sessionIssuer": {"arn": caller_arn}}},
    }
    if error_code:
        detail["errorCode"] = error_code
    return {"detail": detail}


MANAGED_ATTACHMENTS = {"ou-a": ["p-managed"], "r-abc1": ["p-managed"]}


@pytest.fixture
def attach_action(revert, monkeypatch):
    def configure(action):
        monkeypatch.setenv("SCP_REVERT_ATTACH_POLICY_ACTION", action)
        if action == "detach":
            monkeypatch.setenv("SCP_REVERT_MANAGED_ATTACHMENTS", json.dumps(MANAGED_ATTACHMENTS))
        return revert

    return configure


def test_attach_policy_is_not_handled_by_default(revert):
    # Default: AttachPolicy is not in the event pattern, and a stray event
    # gets today's answer.
    stub, handler = revert
    result = handler.lambda_handler(attach_event("p-foreign", "ou-a"), None)
    assert stub.calls == []
    assert result["statusCode"] == 409
    assert "not handled" in result["body"]


def test_attach_policy_report_names_the_attachment_and_writes_nothing(attach_action):
    # report: the SNS target of the rule carries the alert; the function
    # makes no Organizations write.
    stub, handler = attach_action("report")
    result = handler.lambda_handler(attach_event("p-foreign", "ou-a"), None)
    assert stub.calls == []
    assert result["statusCode"] == 409
    assert "p-foreign was attached to ou-a" in result["body"]


def test_attach_policy_detach_undoes_the_attach_on_a_managed_target(attach_action):
    stub, handler = attach_action("detach")
    result = handler.lambda_handler(attach_event("p-foreign", "ou-a"), None)
    assert stub.calls == [("detach", "p-foreign", "ou-a")]
    assert result["statusCode"] == 200


def test_attach_policy_detach_only_reports_an_unmanaged_target(attach_action):
    stub, handler = attach_action("detach")
    result = handler.lambda_handler(attach_event("p-foreign", "ou-elsewhere"), None)
    assert stub.calls == []
    assert result["statusCode"] == 409
    assert "does not manage" in result["body"]


def test_attach_policy_detach_leaves_the_landing_zones_own_attachment(attach_action):
    # The pair this module attaches itself is never detached: a successful
    # AttachPolicy of it only put back what an apply declares.
    stub, handler = attach_action("detach")
    result = handler.lambda_handler(attach_event("p-managed", "ou-a"), None)
    assert stub.calls == []
    assert result["statusCode"] == 200


def test_attach_policy_that_aws_refused_is_not_undone(attach_action):
    # A refused call (AccessDenied, DuplicatePolicyAttachmentException) is a
    # CloudTrail event too, with errorCode; nothing was attached, so a detach
    # would remove an attachment the call never made.
    stub, handler = attach_action("detach")
    result = handler.lambda_handler(
        attach_event("p-foreign", "ou-a", error_code="AccessDenied"), None)
    assert stub.calls == []
    assert result["statusCode"] == 200


@pytest.mark.parametrize("caller_arn", [
    "arn:aws:iam::123456789012:role/TLZDeploymentRole",
    "arn:aws:iam::123456789012:role/tlz-policy-strategy-detach-lambda",
])
def test_attach_policy_by_an_exempt_caller_is_skipped(attach_action, caller_arn):
    stub, handler = attach_action("detach")
    result = handler.lambda_handler(attach_event("p-foreign", "ou-a", caller_arn), None)
    assert stub.calls == []
    assert result["body"].startswith("Skipped")
