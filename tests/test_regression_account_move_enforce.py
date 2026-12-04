"""regression: the account move function only logged; account_move_action adds report and enforce.

The function behind enable_account_move_automation receives the Organizations
CreateAccount, CreateAccountResult and MoveAccount events. With
ACCOUNT_MOVE_ACTION unset or ``log`` it writes the event to its log group and
calls no Organizations write API, as before. ``report`` publishes to the alert
topic what ``enforce`` would do and moves nothing. ``enforce`` attaches the
quarantine SCP to an account created outside the declared map and moves it
into the quarantine OU, and moves an account back to its declared OU after a
MoveAccount by a caller that is not exempt. A failed API call raises.

What runs here is the handler file the module packages
(modules/organization/lambda/account_move.py), imported against stub
Organizations and SNS clients. The CloudTrail event shapes are taken from the
Organizations user guide ("Logging AWS Organizations API calls with
CloudTrail"): the CreateAccount call carries no account ID and a masked
e-mail, the CreateAccountResult service event carries the account ID, and the
e-mail comes from DescribeAccount.
"""
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

HANDLER = Path(__file__).resolve().parents[1] / "modules/organization/lambda/account_move.py"

QUARANTINE_OU = "ou-root-quarantine"
QUARANTINE_SCP = "p-quarantine"
DECLARED = {"dev@example.com": "ou-root-workloads", "net@example.com": "ou-root-infra"}
EMAILS = {"111111111111": "dev@example.com", "111122223333": "net@example.com", "999999999999": "stranger@example.com"}
PARENTS = {"111111111111": "ou-root-sandbox", "111122223333": "ou-root-infra", "999999999999": "r-root"}
OPERATOR = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/eu-central-1/AWSReservedSSO_Admin_abc"


class DuplicatePolicyAttachmentException(Exception):
    pass


class StubOrganizations:
    exceptions = types.SimpleNamespace(DuplicatePolicyAttachmentException=DuplicatePolicyAttachmentException)

    def __init__(self, fail_move=False, already_attached=False):
        self.calls = []
        self.fail_move = fail_move
        self.already_attached = already_attached

    def describe_account(self, AccountId):
        self.calls.append(("describe", AccountId))
        return {"Account": {"Id": AccountId, "Email": EMAILS[AccountId]}}

    def list_parents(self, ChildId):
        self.calls.append(("parents", ChildId))
        return {"Parents": [{"Id": PARENTS[ChildId], "Type": "ORGANIZATIONAL_UNIT"}]}

    def attach_policy(self, PolicyId, TargetId):
        self.calls.append(("attach", PolicyId, TargetId))
        if self.already_attached:
            raise DuplicatePolicyAttachmentException("already attached")

    def move_account(self, AccountId, SourceParentId, DestinationParentId):
        self.calls.append(("move", AccountId, SourceParentId, DestinationParentId))
        if self.fail_move:
            raise RuntimeError("AccessDeniedException")


class StubSns:
    def __init__(self):
        self.published = []

    def publish(self, TopicArn, Subject, Message):
        self.published.append((TopicArn, Subject, Message))


def writes(stub):
    return [c for c in stub.calls if c[0] in ("attach", "move")]


@pytest.fixture
def handler(monkeypatch):
    """Load the handler with the given action; returns (module, organizations stub, sns stub)."""

    def load(action, orgs=None):
        orgs = orgs or StubOrganizations()
        sns = StubSns()
        clients = {"organizations": orgs, "sns": sns}
        monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=lambda name: clients[name]))
        env = {
            "ACCOUNT_MOVE_DECLARED_OUS": json.dumps(DECLARED),
            "ACCOUNT_MOVE_QUARANTINE_OU_ID": QUARANTINE_OU,
            "ACCOUNT_MOVE_QUARANTINE_SCP_ID": QUARANTINE_SCP,
            "ACCOUNT_MOVE_EXEMPT_ARNS": json.dumps([OPERATOR]),
            "ACCOUNT_MOVE_ALERT_TOPIC_ARN": "arn:aws:sns:us-east-1:123456789012:tlz-scp-revert-detection",
        }
        if action is not None:
            env["ACCOUNT_MOVE_ACTION"] = action
        for key in list(env) + ["ACCOUNT_MOVE_ACTION"]:
            monkeypatch.delenv(key, raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        spec = importlib.util.spec_from_file_location("account_move", HANDLER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module, orgs, sns

    return load


def created(account_id, state="SUCCEEDED"):
    status = {"id": "car-1", "state": state, "accountName": "x"}
    if state == "SUCCEEDED":
        status["accountId"] = account_id
    return {
        "detail-type": "AWS Service Event via CloudTrail",
        "detail": {
            "eventName": "CreateAccountResult",
            "eventType": "AwsServiceEvent",
            "userIdentity": {"accountId": "123456789012", "invokedBy": "organizations.amazonaws.com"},
            "requestParameters": None,
            "serviceEventDetails": {"createAccountStatus": status},
        },
    }


def create_call(role="my-admin-role"):
    return {
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventName": "CreateAccount",
            "userIdentity": {"sessionContext": {"sessionIssuer": {"arn": f"arn:aws:iam::123456789012:role/{role}"}}},
            "requestParameters": {"email": "****", "accountName": "****"},
            "responseElements": {"createAccountStatus": {"id": "car-1", "state": "IN_PROGRESS"}},
        },
    }


def moved(account_id, source, destination, caller="arn:aws:iam::123456789012:role/my-admin-role", error=None):
    detail = {
        "eventName": "MoveAccount",
        "userIdentity": {"sessionContext": {"sessionIssuer": {"arn": caller}}},
        "requestParameters": {"accountId": account_id, "sourceParentId": source, "destinationParentId": destination},
    }
    if error:
        detail["errorCode"] = error
    return {"detail-type": "AWS API Call via CloudTrail", "detail": detail}


# --- enforce: account creation -------------------------------------------------


def test_enforce_declared_account_created_is_logged_only(handler):
    module, orgs, sns = handler("enforce")
    module.handler(created("111111111111"), None)
    assert writes(orgs) == [] and sns.published == []


def test_enforce_undeclared_account_created_is_quarantined(handler):
    module, orgs, sns = handler("enforce")
    module.handler(created("999999999999"), None)
    assert writes(orgs) == [
        ("attach", QUARANTINE_SCP, "999999999999"),
        ("move", "999999999999", "r-root", QUARANTINE_OU),
    ]
    assert sns.published == []


def test_enforce_quarantine_scp_already_attached_still_moves(handler):
    # A retry after a failed move finds the SCP attached; the move must still happen.
    module, orgs, _ = handler("enforce", StubOrganizations(already_attached=True))
    module.handler(created("999999999999"), None)
    assert [c for c in orgs.calls if c[0] == "move"] == [("move", "999999999999", "r-root", QUARANTINE_OU)]


def test_enforce_failed_account_creation_is_logged_only(handler):
    module, orgs, _ = handler("enforce")
    module.handler(created("999999999999", state="FAILED"), None)
    assert orgs.calls == []


def test_enforce_create_account_call_itself_calls_nothing(handler):
    # The CreateAccount call carries no account ID; the result event does.
    module, orgs, _ = handler("enforce")
    module.handler(create_call(), None)
    assert orgs.calls == []


# --- enforce: account moves ------------------------------------------------------


def test_enforce_move_to_the_declared_ou_is_logged_only(handler):
    module, orgs, _ = handler("enforce")
    module.handler(moved("111111111111", "ou-root-sandbox", "ou-root-workloads"), None)
    assert writes(orgs) == []


def test_enforce_move_elsewhere_by_a_non_exempt_caller_is_undone(handler):
    module, orgs, _ = handler("enforce")
    module.handler(moved("111111111111", "ou-root-workloads", "ou-root-sandbox"), None)
    assert writes(orgs) == [("move", "111111111111", "ou-root-sandbox", "ou-root-workloads")]


@pytest.mark.parametrize(
    "caller",
    [
        "arn:aws:iam::123456789012:role/TLZDeploymentRole",
        "arn:aws:iam::123456789012:role/OrganizationAccountAccessRole",
        "arn:aws:sts::123456789012:assumed-role/AWSControlTowerExecution/session",
        "arn:aws:iam::123456789012:role/tlz-account-move-lambda",
        OPERATOR,
    ],
)
def test_enforce_move_by_an_exempt_caller_is_logged_only(handler, caller):
    module, orgs, _ = handler("enforce")
    module.handler(moved("111111111111", "ou-root-workloads", "ou-root-sandbox", caller=caller), None)
    assert orgs.calls == []


@pytest.mark.parametrize("caller", ["arn:aws:iam::123456789012:user/x-TLZDeploymentRole", "arn:aws:iam::123456789012:role/MyOrganizationAccountAccessRoleX"])
def test_enforce_exemption_requires_the_exact_role_name(handler, caller):
    module, orgs, _ = handler("enforce")
    module.handler(moved("111111111111", "ou-root-workloads", "ou-root-sandbox", caller=caller), None)
    assert writes(orgs) == [("move", "111111111111", "ou-root-sandbox", "ou-root-workloads")]


def test_enforce_move_into_the_quarantine_ou_is_left_alone(handler):
    # Quarantine is the restrictive direction; the release is a declaration change.
    module, orgs, _ = handler("enforce")
    module.handler(moved("111111111111", "ou-root-workloads", QUARANTINE_OU), None)
    assert writes(orgs) == []


def test_enforce_undeclared_account_moved_is_not_moved(handler):
    module, orgs, _ = handler("enforce")
    module.handler(moved("999999999999", "ou-root-sandbox", "ou-root-workloads"), None)
    assert writes(orgs) == []


def test_enforce_refused_move_is_left_alone(handler):
    # CloudTrail records a refused call too; it moved nothing.
    module, orgs, _ = handler("enforce")
    module.handler(moved("111111111111", "ou-root-workloads", "ou-root-sandbox", error="AccessDenied"), None)
    assert orgs.calls == []


def test_enforce_account_already_back_in_its_ou_is_not_moved_twice(handler):
    # The account's current parent, not the event's destination, is the source of the move back.
    module, orgs, _ = handler("enforce")
    module.handler(moved("111122223333", "ou-root-infra", "ou-root-sandbox"), None)
    assert writes(orgs) == []


def test_enforce_failed_move_raises(handler):
    module, orgs, _ = handler("enforce", StubOrganizations(fail_move=True))
    with pytest.raises(RuntimeError):
        module.handler(moved("111111111111", "ou-root-workloads", "ou-root-sandbox"), None)


# --- report and log --------------------------------------------------------------


def test_report_publishes_what_enforce_would_do_and_moves_nothing(handler):
    module, orgs, sns = handler("report")
    module.handler(created("999999999999"), None)
    module.handler(moved("111111111111", "ou-root-workloads", "ou-root-sandbox"), None)
    assert writes(orgs) == []
    assert [s for _, s, _ in sns.published] == ["Account created outside the declaration", "Account moved away from its declared OU"]
    assert "999999999999" in sns.published[0][2] and QUARANTINE_OU in sns.published[0][2]
    assert "111111111111" in sns.published[1][2] and "ou-root-workloads" in sns.published[1][2]


def test_report_declared_events_publish_nothing(handler):
    module, orgs, sns = handler("report")
    module.handler(created("111111111111"), None)
    module.handler(moved("111111111111", "ou-root-sandbox", "ou-root-workloads"), None)
    module.handler(moved("111111111111", "ou-root-workloads", "ou-root-sandbox", caller=OPERATOR), None)
    assert writes(orgs) == [] and sns.published == []


@pytest.mark.parametrize("action", [None, "log"])
def test_log_mode_never_calls_organizations(handler, action):
    module, orgs, sns = handler(action)
    for event in (created("999999999999"), moved("111111111111", "ou-root-workloads", "ou-root-sandbox"), create_call()):
        response = module.handler(event, None)
        assert response["statusCode"] == 200
    assert orgs.calls == [] and sns.published == []
