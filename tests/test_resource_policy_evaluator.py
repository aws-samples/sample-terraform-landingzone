"""The shipped resource-policy evaluator judges each supported type from its configuration item alone.

modules/security/lambda/resource_policy_evaluator.py backs the resource policy
enforcement Config rules when ``resource_policy_enforcement_evaluator`` is
``shipped``. It reads the resource policy from the configuration item the
rule delivers, compares it with the ``policyTemplate`` rule parameter and
reports one evaluation per invocation. Nothing here reaches AWS: boto3 is
replaced by a stub that records the PutEvaluations call.

Per supported type the cases are: compliant, duplicate Sid, appended statement
with a wildcard principal and no condition, principal outside the
organization, baseline statement missing, malformed item raises. Unknown
types and Secrets Manager secrets (whose configuration item carries no
resource policy) are NOT_APPLICABLE. The configuration item shapes follow
what AWS Config delivers for each type: the S3 bucket policy under
supplementaryConfiguration.BucketPolicy.policyText, the KMS key policy under
supplementaryConfiguration.Policy, the role trust policy URL-encoded under
configuration.assumeRolePolicyDocument, the SNS and SQS policies under
configuration.Policy, the ECR policy under configuration.RepositoryPolicyText.

An item above the size limit arrives as an oversized notification (a summary
in place of the item); the function then reads the item from the Config API,
which the stub answers as well. A negated aws:PrincipalOrgID condition does
not restrict a statement, and a CanonicalUser principal names no account.
"""

import importlib.util
import json
import sys
import types
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

import pytest

REPO = Path(__file__).resolve().parents[1]
HANDLER = REPO / "modules/security/lambda/resource_policy_evaluator.py"

ACCOUNT = "111111111111"
OTHER_ACCOUNT = "999999999999"
ORG = "o-xxxxxxxxxx"  # the documented placeholder organization id
# Another organization: the handler only compares the value with ORG, and the
# id scanners of this repository accept one organization-shaped placeholder,
# so this value is deliberately not shaped like an organization id.
OTHER_ORG = "o-another-organization"
# An S3 canonical user id is a 64-character hex string; this one is a pattern.
CANONICAL_USER = "0123456789abcdef" * 4
CAPTURE_TIME = "2026-11-30T10:00:00.000Z"

TYPES = [
    "AWS::S3::Bucket",
    "AWS::KMS::Key",
    "AWS::IAM::Role",
    "AWS::ECR::Repository",
    "AWS::SNS::Topic",
    "AWS::SQS::Queue",
]


class StubConfig:
    def __init__(self, failed=None):
        self.calls = []
        self.failed = failed or []
        # What get_resource_config_history answers: the one item, nothing, or an error.
        self.history_item = None
        self.history_error = None
        self.history_calls = []

    def put_evaluations(self, Evaluations, ResultToken):
        self.calls.append({"Evaluations": Evaluations, "ResultToken": ResultToken})
        return {"FailedEvaluations": self.failed}

    def get_resource_config_history(self, **kwargs):
        self.history_calls.append(kwargs)
        if self.history_error is not None:
            raise self.history_error
        return {"configurationItems": [] if self.history_item is None else [self.history_item]}


@pytest.fixture
def evaluator(monkeypatch):
    stub = StubConfig()
    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=lambda _name: stub))
    spec = importlib.util.spec_from_file_location("resource_policy_evaluator", HANDLER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.STUB = stub
    return module


def baseline_statement():
    return {
        "Sid": "DenyOutsideOrganization",
        "Effect": "Deny",
        "Principal": "*",
        "Action": "*",
        "Resource": "*",
        "Condition": {"StringNotEquals": {"aws:PrincipalOrgID": ORG}},
    }


def owner_statement(sid="AllowOwnAccount"):
    return {
        "Sid": sid,
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::%s:root" % ACCOUNT},
        "Action": "*",
        "Resource": "*",
    }


def template():
    return json.dumps({"Version": "2012-10-17", "Statement": [baseline_statement()]})


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def configuration_item(resource_type, document, status="OK"):
    """A configuration item of the type with the policy where AWS Config puts it (None = no policy)."""
    text = None if document is None else json.dumps(document)
    item = {
        "resourceType": resource_type,
        "resourceId": "resource-1",
        "resourceName": "resource-1",
        "ARN": "arn:aws:%s:eu-central-1:%s:resource-1" % (resource_type.split("::")[1].lower(), ACCOUNT),
        "awsAccountId": ACCOUNT,
        "awsRegion": "eu-central-1",
        "configurationItemStatus": status,
        "configurationItemCaptureTime": CAPTURE_TIME,
        "configuration": {},
        "supplementaryConfiguration": {},
    }
    if resource_type == "AWS::S3::Bucket":
        item["supplementaryConfiguration"]["BucketPolicy"] = {"policyText": text}
    elif resource_type == "AWS::KMS::Key":
        item["configuration"]["keyId"] = "resource-1"
        item["supplementaryConfiguration"]["Policy"] = text
    elif resource_type == "AWS::IAM::Role":
        item["configuration"].update({"path": "/", "roleName": "resource-1"})
        if text is not None:
            item["configuration"]["assumeRolePolicyDocument"] = quote(text, safe="")
    elif resource_type == "AWS::ECR::Repository":
        item["configuration"]["RepositoryName"] = "resource-1"
        if document is not None:
            item["configuration"]["RepositoryPolicyText"] = document
    elif resource_type in ("AWS::SNS::Topic", "AWS::SQS::Queue"):
        if text is not None:
            item["configuration"]["Policy"] = text
    else:
        item["configuration"]["Name"] = "resource-1"
    return item


def event(item, parameters=None, left_scope=False):
    rule_parameters = {"policyTemplate": template()}
    rule_parameters.update(parameters or {})
    return {
        "invokingEvent": json.dumps(
            {"configurationItem": item, "messageType": "ConfigurationItemChangeNotification"}
        ),
        "ruleParameters": json.dumps(rule_parameters),
        "resultToken": "token-1",
        "eventLeftScope": left_scope,
        "accountId": ACCOUNT,
    }


SUMMARY_KEYS = (
    "resourceType",
    "resourceId",
    "resourceName",
    "ARN",
    "awsAccountId",
    "awsRegion",
    "configurationItemStatus",
    "configurationItemCaptureTime",
)


def oversized_event(item):
    """The notification for an item above the size limit: a summary, no configuration item."""
    oversized = event(item)
    oversized["invokingEvent"] = json.dumps(
        {
            "configurationItemSummary": {key: item[key] for key in SUMMARY_KEYS},
            "messageType": "OversizedConfigurationItemChangeNotification",
        }
    )
    return oversized


def api_item(item):
    """The item as the Config API returns it: accountId and arn, JSON text, a timestamp."""
    returned = dict(item)
    returned["accountId"] = returned.pop("awsAccountId")
    returned["arn"] = returned.pop("ARN")
    returned["configuration"] = json.dumps(item["configuration"])
    returned["supplementaryConfiguration"] = {
        key: value if isinstance(value, str) else json.dumps(value)
        for key, value in item["supplementaryConfiguration"].items()
    }
    returned["configurationItemCaptureTime"] = datetime(2026, 11, 30, 10, 0, tzinfo=UTC)
    return returned


def run_oversized(evaluator, item):
    evaluator.STUB.history_item = api_item(item)
    evaluator.lambda_handler(oversized_event(item), None)
    assert evaluator.STUB.history_calls == [
        {"resourceType": item["resourceType"], "resourceId": item["resourceId"], "laterTime": CAPTURE_TIME, "limit": 1}
    ]
    calls = evaluator.STUB.calls
    assert len(calls) == 1 and len(calls[0]["Evaluations"]) == 1
    evaluation = calls[0]["Evaluations"][0]
    assert evaluation["ComplianceResourceId"] == item["resourceId"]
    # The notification's capture time, a string, orders the evaluation: the
    # function's return value has to stay JSON, and the API hands back a timestamp.
    assert evaluation["OrderingTimestamp"] == CAPTURE_TIME
    return evaluation


def run(evaluator, item, **kwargs):
    evaluator.lambda_handler(event(item, **kwargs), None)
    calls = evaluator.STUB.calls
    assert len(calls) == 1 and calls[0]["ResultToken"] == "token-1"
    evaluations = calls[0]["Evaluations"]
    assert len(evaluations) == 1
    evaluation = evaluations[0]
    assert evaluation["ComplianceResourceType"] == item["resourceType"]
    assert evaluation["ComplianceResourceId"] == item["resourceId"]
    assert evaluation["OrderingTimestamp"] == item["configurationItemCaptureTime"]
    assert len(evaluation["Annotation"]) <= 256
    return evaluation


@pytest.mark.parametrize("resource_type", TYPES)
def test_baseline_plus_own_account_is_compliant(evaluator, resource_type):
    item = configuration_item(resource_type, policy(baseline_statement(), owner_statement()))
    assert run(evaluator, item)["ComplianceType"] == "COMPLIANT"


@pytest.mark.parametrize("resource_type", TYPES)
def test_duplicate_sid_is_non_compliant(evaluator, resource_type):
    item = configuration_item(
        resource_type, policy(baseline_statement(), owner_statement("Twice"), owner_statement("Twice"))
    )
    evaluation = run(evaluator, item)
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert "duplicate Sid" in evaluation["Annotation"] and "Twice" in evaluation["Annotation"]


@pytest.mark.parametrize("resource_type", TYPES)
def test_appended_wildcard_principal_without_condition_is_non_compliant(evaluator, resource_type):
    appended = {"Sid": "OpenToAll", "Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}
    evaluation = run(evaluator, configuration_item(resource_type, policy(baseline_statement(), appended)))
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert "OpenToAll" in evaluation["Annotation"] and "every principal" in evaluation["Annotation"]


@pytest.mark.parametrize("resource_type", TYPES)
def test_appended_principal_of_another_account_is_non_compliant(evaluator, resource_type):
    appended = {
        "Sid": "Partner",
        "Effect": "Allow",
        "Principal": {"AWS": ["arn:aws:iam::%s:root" % ACCOUNT, "arn:aws:iam::%s:role/x" % OTHER_ACCOUNT]},
        "Action": "*",
        "Resource": "*",
    }
    evaluation = run(evaluator, configuration_item(resource_type, policy(baseline_statement(), appended)))
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert "Partner" in evaluation["Annotation"] and OTHER_ACCOUNT in evaluation["Annotation"]


@pytest.mark.parametrize("resource_type", TYPES)
def test_appended_statement_restricted_to_another_organization_is_non_compliant(evaluator, resource_type):
    appended = {
        "Sid": "OtherOrg",
        "Effect": "Allow",
        "Principal": "*",
        "Action": "*",
        "Resource": "*",
        "Condition": {"StringEquals": {"AWS:PrincipalOrgId": OTHER_ORG}},
    }
    evaluation = run(evaluator, configuration_item(resource_type, policy(baseline_statement(), appended)))
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert OTHER_ORG in evaluation["Annotation"]


@pytest.mark.parametrize("resource_type", TYPES)
def test_baseline_statement_missing_is_non_compliant(evaluator, resource_type):
    evaluation = run(evaluator, configuration_item(resource_type, policy(owner_statement())))
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert "DenyOutsideOrganization" in evaluation["Annotation"]


@pytest.mark.parametrize("resource_type", ["AWS::S3::Bucket", "AWS::ECR::Repository", "AWS::SQS::Queue"])
def test_resource_without_a_policy_misses_the_baseline(evaluator, resource_type):
    evaluation = run(evaluator, configuration_item(resource_type, None))
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert "no resource policy" in evaluation["Annotation"]


@pytest.mark.parametrize("resource_type", TYPES)
def test_malformed_item_raises_and_reports_nothing(evaluator, resource_type):
    item = configuration_item(resource_type, policy(baseline_statement()))
    # The policy field is replaced by text that is not a policy document.
    if resource_type == "AWS::S3::Bucket":
        item["supplementaryConfiguration"]["BucketPolicy"]["policyText"] = "not json"
    elif resource_type == "AWS::KMS::Key":
        item["supplementaryConfiguration"]["Policy"] = "not json"
    elif resource_type == "AWS::IAM::Role":
        item["configuration"]["assumeRolePolicyDocument"] = quote("not json")
    elif resource_type == "AWS::ECR::Repository":
        item["configuration"]["RepositoryPolicyText"] = 42
    else:
        item["configuration"]["Policy"] = "not json"
    with pytest.raises(Exception):
        evaluator.lambda_handler(event(item), None)
    assert evaluator.STUB.calls == []


def test_item_without_its_configuration_block_raises(evaluator):
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement()))
    del item["supplementaryConfiguration"]
    with pytest.raises(KeyError):
        evaluator.lambda_handler(event(item), None)
    assert evaluator.STUB.calls == []


def test_unknown_type_is_not_applicable(evaluator):
    item = configuration_item("AWS::Lambda::Function", None)
    evaluation = run(evaluator, item)
    assert evaluation["ComplianceType"] == "NOT_APPLICABLE"


def test_secrets_manager_secret_is_not_applicable(evaluator):
    # The configuration item of a secret carries no resource policy, and the
    # function makes no call to fetch one.
    evaluation = run(evaluator, configuration_item("AWS::SecretsManager::Secret", None))
    assert evaluation["ComplianceType"] == "NOT_APPLICABLE"
    assert "resource policy" in evaluation["Annotation"]


def test_service_linked_role_is_not_applicable(evaluator):
    item = configuration_item("AWS::IAM::Role", policy(owner_statement()))
    item["configuration"]["path"] = "/aws-service-role/config.amazonaws.com/"
    assert run(evaluator, item)["ComplianceType"] == "NOT_APPLICABLE"


def test_deleted_or_out_of_scope_resource_is_not_applicable(evaluator):
    item = configuration_item("AWS::S3::Bucket", None, status="ResourceDeleted")
    assert run(evaluator, item)["ComplianceType"] == "NOT_APPLICABLE"
    evaluator.STUB.calls.clear()
    item = configuration_item("AWS::S3::Bucket", policy(owner_statement()))
    assert run(evaluator, item, left_scope=True)["ComplianceType"] == "NOT_APPLICABLE"


def test_wildcard_with_a_condition_and_own_organization_grant_are_accepted(evaluator):
    vpc_only = {
        "Sid": "FromOurVpc",
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:SourceVpc": "vpc-0123456789abcdef0"}},
    }
    org_wide = {
        "Sid": "OrganizationRead",
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::%s:root" % OTHER_ACCOUNT},
        "Action": "s3:GetObject",
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:PrincipalOrgID": ORG}},
    }
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement(), vpc_only, org_wide))
    assert run(evaluator, item)["ComplianceType"] == "COMPLIANT"


def test_service_principal_and_deny_statements_are_not_judged(evaluator):
    service = {
        "Sid": "CloudTrailWrite",
        "Effect": "Allow",
        "Principal": {"Service": "cloudtrail.amazonaws.com"},
        "Action": "s3:PutObject",
        "Resource": "*",
    }
    deny = {"Sid": "DenyInsecure", "Effect": "Deny", "Principal": "*", "Action": "*", "Resource": "*"}
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement(), service, deny))
    assert run(evaluator, item)["ComplianceType"] == "COMPLIANT"


def test_organization_id_parameter_overrides_the_template(evaluator):
    appended = {
        "Sid": "OtherOrg",
        "Effect": "Allow",
        "Principal": "*",
        "Action": "*",
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:PrincipalOrgID": OTHER_ORG}},
    }
    item = configuration_item("AWS::SQS::Queue", policy(baseline_statement(), appended))
    evaluation = run(evaluator, item, parameters={"organizationId": OTHER_ORG})
    assert evaluation["ComplianceType"] == "COMPLIANT"


def test_template_without_sids_or_organization_raises(evaluator):
    item = configuration_item("AWS::S3::Bucket", policy(owner_statement()))
    no_sid = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": "*", "Action": "*", "Resource": "*"}]})
    with pytest.raises(ValueError):
        evaluator.lambda_handler(event(item, parameters={"policyTemplate": no_sid}), None)
    unknown_org = json.dumps({"Version": "2012-10-17", "Statement": [owner_statement("Base")]})
    tampered = configuration_item(
        "AWS::S3::Bucket",
        policy(owner_statement("Base"), {"Sid": "X", "Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*", "Condition": {"StringEquals": {"aws:PrincipalOrgID": OTHER_ORG}}}),
    )
    with pytest.raises(ValueError):
        evaluator.lambda_handler(event(tampered, parameters={"policyTemplate": unknown_org}), None)
    assert evaluator.STUB.calls == []


def test_missing_template_and_other_message_types_raise(evaluator):
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement()))
    bare = event(item)
    bare["ruleParameters"] = "{}"
    with pytest.raises(ValueError):
        evaluator.lambda_handler(bare, None)
    scheduled = event(item)
    scheduled["invokingEvent"] = json.dumps({"messageType": "ScheduledNotification"})
    with pytest.raises(ValueError):
        evaluator.lambda_handler(scheduled, None)
    assert evaluator.STUB.calls == []


# --- oversized notifications ---------------------------------------------------


@pytest.mark.parametrize("resource_type", TYPES)
def test_oversized_notification_is_evaluated_from_the_api_item(evaluator, resource_type):
    appended = {
        "Sid": "Partner",
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::" + OTHER_ACCOUNT + ":role/x"},
        "Action": "*",
        "Resource": "*",
    }
    item = configuration_item(resource_type, policy(baseline_statement(), appended))
    evaluation = run_oversized(evaluator, item)
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert "Partner" in evaluation["Annotation"] and OTHER_ACCOUNT in evaluation["Annotation"]


def test_oversized_notification_of_a_compliant_bucket_is_compliant(evaluator):
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement(), owner_statement()))
    assert run_oversized(evaluator, item)["ComplianceType"] == "COMPLIANT"


def test_oversized_notification_whose_lookup_fails_raises_and_reports_nothing(evaluator):
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement(), owner_statement()))
    evaluator.STUB.history_error = RuntimeError("AccessDeniedException")
    with pytest.raises(RuntimeError):
        evaluator.lambda_handler(oversized_event(item), None)
    evaluator.STUB.history_error = None
    # The API answered, but with no item.
    with pytest.raises(ValueError):
        evaluator.lambda_handler(oversized_event(item), None)
    assert len(evaluator.STUB.history_calls) == 2
    assert evaluator.STUB.calls == []


def test_normal_notification_never_calls_the_api(evaluator):
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement(), owner_statement()))
    assert run(evaluator, item)["ComplianceType"] == "COMPLIANT"
    assert evaluator.STUB.history_calls == []


# --- condition operators -------------------------------------------------------


def organization_condition(operator, organization):
    return {operator: {"aws:PrincipalOrgID": organization}}


def open_statement(condition):
    return {"Sid": "Open", "Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*", "Condition": condition}


def partner_statement(condition):
    return {
        "Sid": "Partner",
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::" + OTHER_ACCOUNT + ":role/x"},
        "Action": "*",
        "Resource": "*",
        "Condition": condition,
    }


@pytest.mark.parametrize("organization", [ORG, OTHER_ORG])
@pytest.mark.parametrize(
    "operator", ["StringNotEquals", "StringNotEqualsIfExists", "StringNotLike", "ForAnyValue:StringNotEquals"]
)
def test_negated_organization_condition_does_not_restrict(evaluator, operator, organization):
    # A negated operator admits every principal the value does not name, so the
    # statement is judged as if it carried no aws:PrincipalOrgID condition.
    condition = organization_condition(operator, organization)
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement(), open_statement(condition)))
    evaluation = run(evaluator, item)
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert "Open allows every principal without a condition" in evaluation["Annotation"]
    assert "another organization" not in evaluation["Annotation"]
    evaluator.STUB.calls.clear()
    item = configuration_item("AWS::SQS::Queue", policy(baseline_statement(), partner_statement(condition)))
    evaluation = run(evaluator, item)
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert "Partner grants a principal of another account" in evaluation["Annotation"]
    assert OTHER_ACCOUNT in evaluation["Annotation"]


@pytest.mark.parametrize(
    "operator",
    [
        "StringEquals",
        "StringLike",
        "ForAnyValue:StringEquals",
        "ForAnyValue:StringLike",
        "StringEqualsIfExists",
        "StringLikeIfExists",
        "ForAnyValue:StringEqualsIfExists",
    ],
)
def test_positive_organization_condition_restricts(evaluator, operator):
    condition = organization_condition(operator, ORG)
    item = configuration_item(
        "AWS::S3::Bucket", policy(baseline_statement(), open_statement(condition), partner_statement(condition))
    )
    assert run(evaluator, item)["ComplianceType"] == "COMPLIANT"
    evaluator.STUB.calls.clear()
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement(), open_statement(organization_condition(operator, OTHER_ORG))))
    evaluation = run(evaluator, item)
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert "another organization" in evaluation["Annotation"]


def test_negated_organization_condition_beside_another_condition_counts_as_a_condition(evaluator):
    condition = organization_condition("StringNotEquals", ORG)
    condition["StringEquals"] = {"aws:SourceVpc": "vpc-0123456789abcdef0"}
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement(), open_statement(condition)))
    assert run(evaluator, item)["ComplianceType"] == "COMPLIANT"


# --- canonical users -----------------------------------------------------------


def test_canonical_user_principal_is_not_another_account(evaluator):
    canonical = {
        "Sid": "CanonicalRead",
        "Effect": "Allow",
        "Principal": {"CanonicalUser": CANONICAL_USER},
        "Action": "s3:GetObject",
        "Resource": "*",
    }
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement(), canonical))
    assert run(evaluator, item)["ComplianceType"] == "COMPLIANT"


def test_canonical_user_beside_an_outside_account_reports_only_the_account(evaluator):
    mixed = {
        "Sid": "Mixed",
        "Effect": "Allow",
        "Principal": {"CanonicalUser": CANONICAL_USER, "AWS": "arn:aws:iam::" + OTHER_ACCOUNT + ":root"},
        "Action": "s3:GetObject",
        "Resource": "*",
    }
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement(), mixed))
    evaluation = run(evaluator, item)
    assert evaluation["ComplianceType"] == "NON_COMPLIANT"
    assert OTHER_ACCOUNT in evaluation["Annotation"]
    assert CANONICAL_USER not in evaluation["Annotation"]


def test_failed_evaluation_raises(monkeypatch):
    stub = StubConfig(failed=[{"ComplianceResourceId": "resource-1"}])
    monkeypatch.setitem(sys.modules, "boto3", types.SimpleNamespace(client=lambda _name: stub))
    spec = importlib.util.spec_from_file_location("resource_policy_evaluator", HANDLER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    item = configuration_item("AWS::S3::Bucket", policy(baseline_statement()))
    with pytest.raises(RuntimeError):
        module.lambda_handler(event(item), None)
    assert len(stub.calls) == 1
