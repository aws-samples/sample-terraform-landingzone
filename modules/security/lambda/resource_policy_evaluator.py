"""Evaluate resource policies for the resource policy enforcement Config rules.

AWS Config invokes this function for every configuration change of a
resource in a rule's scope (ConfigurationItemChangeNotification). The
function reads the resource policy from the configuration item itself,
compares it with the baseline template the rule carries as the
``policyTemplate`` parameter and reports one evaluation for the resource.
An item above the size limit arrives as an
OversizedConfigurationItemChangeNotification, which carries a summary in
place of the item; the function then reads the item from the Config API
(``config:GetResourceConfigHistory`` at the summary's capture time) and
evaluates it the same way. It detects only: it makes no call besides these
two, so a finding never changes a policy. Remediation stays with the Config
remediation configuration of the rule.

A resource is NON_COMPLIANT when at least one of these holds:

- a baseline statement is missing: every statement of the template is
  identified by its Sid, and each Sid has to be present in the policy;
- a Sid appears more than once in the policy;
- an appended Allow statement (a Sid the template does not declare) names
  every principal (a wildcard Principal, a wildcard AWS principal or a
  NotPrincipal) without any condition;
- an appended Allow statement reaches outside the organization: a principal
  of another account that the statement does not restrict to the
  organization with an ``aws:PrincipalOrgID`` condition, or an
  ``aws:PrincipalOrgID`` condition naming another organization.

Only a positive operator (StringEquals, StringLike, their ForAnyValue and
IfExists forms) restricts a statement to the organization. A negated
operator (StringNotEquals, ...) admits every principal the value does not
name, so the statement is judged as if it carried no ``aws:PrincipalOrgID``
condition. A CanonicalUser principal names no account and is not judged;
AWS and Federated principals are.

The organization id is the ``organizationId`` rule parameter when present,
otherwise the ``aws:PrincipalOrgID`` value(s) of the template itself.

Where AWS Config puts the policy differs per type: the S3 bucket policy is
``supplementaryConfiguration.BucketPolicy.policyText``, the KMS key policy
``supplementaryConfiguration.Policy``, the role trust policy the URL-encoded
``configuration.assumeRolePolicyDocument``, the SNS topic and SQS queue
policies ``configuration.Policy``, the ECR repository policy
``configuration.RepositoryPolicyText``. The configuration item of a Secrets
Manager secret carries no resource policy, so secrets are NOT_APPLICABLE
here, as is every type this function does not read. A deleted resource, a
resource out of scope and a service-linked role (its trust policy is owned
by the service) are NOT_APPLICABLE as well.

Anything unexpected raises: an item without the policy field the type is
known to carry, a policy that is not JSON, a template without Sids or
without an organization id, a message type other than a configuration
change, an oversized item the Config API does not return, a rejected
evaluation. The function never reports COMPLIANT for a resource it could
not read.
"""

import json
import logging
import re
from urllib.parse import unquote

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

config = boto3.client("config")

COMPLIANT = "COMPLIANT"
NON_COMPLIANT = "NON_COMPLIANT"
NOT_APPLICABLE = "NOT_APPLICABLE"

ANNOTATION_LIMIT = 256
ORGANIZATION_CONDITION_KEY = "aws:principalorgid"
# The operators that limit a principal to the values they name, lower-case,
# without the optional IfExists suffix. Every other operator (a negated one
# admits what the value does not name, ForAllValues passes for an absent key)
# leaves the statement open.
RESTRICTING_OPERATORS = {"stringequals", "stringlike", "foranyvalue:stringequals", "foranyvalue:stringlike"}
# Principal kinds that name no account: judged neither inside nor outside.
UNRESOLVABLE_PRINCIPAL_KINDS = ("Service", "CanonicalUser")
ACCOUNT_ID = re.compile(r"^[0-9]{12}$")


class NotApplicable(Exception):
    """The resource is not judged; the message is the annotation."""


# --- policy readers: one per supported type -----------------------------------


def _as_document(text, origin):
    """Parse a policy carried as a JSON string; a dict is already parsed."""
    if isinstance(text, dict):
        return text
    if not isinstance(text, str):
        raise ValueError("%s is neither a JSON string nor an object" % origin)
    document = json.loads(text)
    if not isinstance(document, dict):
        raise ValueError("%s is not a policy document" % origin)
    return document


def _configuration(item):
    configuration = item["configuration"]
    if isinstance(configuration, str):
        configuration = json.loads(configuration)
    return configuration


def _s3_bucket_policy(item):
    bucket_policy = item["supplementaryConfiguration"].get("BucketPolicy")
    if isinstance(bucket_policy, str):
        bucket_policy = json.loads(bucket_policy)
    if not bucket_policy or bucket_policy.get("policyText") is None:
        return None
    return _as_document(bucket_policy["policyText"], "BucketPolicy.policyText")


def _kms_key_policy(item):
    # Every key has a policy; an item without one is a shape this function
    # does not know, not a key without a policy.
    return _as_document(item["supplementaryConfiguration"]["Policy"], "supplementaryConfiguration.Policy")


def _iam_role_trust_policy(item):
    configuration = _configuration(item)
    if configuration.get("path", "/").startswith("/aws-service-role/"):
        raise NotApplicable("service-linked role: its trust policy is owned by the service")
    return _as_document(unquote(configuration["assumeRolePolicyDocument"]), "assumeRolePolicyDocument")


def _ecr_repository_policy(item):
    text = _configuration(item).get("RepositoryPolicyText")
    if text is None:
        return None
    return _as_document(text, "RepositoryPolicyText")


def _configuration_policy(item):
    text = _configuration(item).get("Policy")
    if text is None:
        return None
    return _as_document(text, "configuration.Policy")


POLICY_READERS = {
    "AWS::S3::Bucket": _s3_bucket_policy,
    "AWS::KMS::Key": _kms_key_policy,
    "AWS::IAM::Role": _iam_role_trust_policy,
    "AWS::ECR::Repository": _ecr_repository_policy,
    "AWS::SNS::Topic": _configuration_policy,
    "AWS::SQS::Queue": _configuration_policy,
}

NOT_READABLE = {
    "AWS::SecretsManager::Secret": "the configuration item of a secret carries no resource policy",
}


# --- policy document helpers --------------------------------------------------


def _as_list(value):
    return value if isinstance(value, list) else [value]


def _statements(document):
    statements = _as_list(document.get("Statement", []))
    for statement in statements:
        if not isinstance(statement, dict):
            raise ValueError("a policy statement is not an object")
    return statements


def _principals(statement):
    """(kind, value) pairs of the statement's Principal."""
    principal = statement.get("Principal")
    if principal is None:
        return []
    if principal == "*":
        return [("AWS", "*")]
    if not isinstance(principal, dict):
        raise ValueError("Principal is neither \"*\" nor an object")
    return [(kind, value) for kind, values in principal.items() for value in _as_list(values)]


def _condition_values(condition, key):
    """Every value of the condition key (case-insensitive), across all operators."""
    values = []
    for operands in (condition or {}).values():
        for name, value in operands.items():
            if name.lower() == key:
                values.extend(str(v) for v in _as_list(value))
    return values


def _restricts(operator):
    """Whether the condition operator limits the principal to the values it names."""
    return operator.lower().removesuffix("ifexists") in RESTRICTING_OPERATORS


def _restricting_condition(statement, key):
    """The statement's Condition without the entries that do not restrict the key.

    A negated operator on the key leaves the statement open to every principal
    the value does not name, so the statement is judged as if the entry were
    absent. The other keys keep every operator.
    """
    condition = {}
    for operator, operands in (statement.get("Condition") or {}).items():
        kept = {name: value for name, value in operands.items() if name.lower() != key or _restricts(operator)}
        if kept:
            condition[operator] = kept
    return condition


def _principal_account(value):
    """The account id a principal belongs to, or None when it names no account."""
    if ACCOUNT_ID.match(value):
        return value
    if value.startswith("arn:"):
        parts = value.split(":", 5)
        if len(parts) == 6 and ACCOUNT_ID.match(parts[4]):
            return parts[4]
    return None


def _is_wildcard(statement):
    return "NotPrincipal" in statement or any(
        kind == "AWS" and value == "*" for kind, value in _principals(statement)
    )


def _baseline(template):
    """Sid -> statement of the template; every statement has to carry a Sid."""
    baseline = {}
    for statement in _statements(template):
        sid = statement.get("Sid")
        if not sid:
            raise ValueError("every statement of policyTemplate needs a Sid")
        baseline[sid] = statement
    return baseline


def _organization_ids(parameters, template):
    explicit = parameters.get("organizationId")
    if explicit:
        return {explicit}
    found = set()
    for statement in _statements(template):
        found.update(_condition_values(statement.get("Condition"), ORGANIZATION_CONDITION_KEY))
    return found


# --- the evaluation -----------------------------------------------------------


def _findings(policy, baseline, organization_ids, account_id):
    statements = _statements(policy)
    findings = []

    sids = [s["Sid"] for s in statements if s.get("Sid")]
    duplicates = sorted({sid for sid in sids if sids.count(sid) > 1})
    if duplicates:
        findings.append("duplicate Sid: %s" % ", ".join(duplicates))

    missing = sorted(sid for sid in baseline if sid not in sids)
    if missing:
        findings.append("baseline statement missing: %s" % ", ".join(missing))

    for statement in statements:
        sid = statement.get("Sid")
        if sid in baseline or statement.get("Effect") != "Allow":
            continue
        label = sid or "(no Sid)"
        condition = _restricting_condition(statement, ORGANIZATION_CONDITION_KEY)

        if _is_wildcard(statement) and not condition:
            findings.append("%s allows every principal without a condition" % label)
            continue

        restricted_to = _condition_values(condition, ORGANIZATION_CONDITION_KEY)
        if restricted_to:
            if not organization_ids:
                raise ValueError(
                    "the organization id is unknown: give the template an aws:PrincipalOrgID "
                    "condition or set the organizationId rule parameter"
                )
            foreign = sorted(set(restricted_to) - organization_ids)
            if foreign:
                findings.append("%s is restricted to another organization: %s" % (label, ", ".join(foreign)))
            continue

        outside = []
        for kind, value in _principals(statement):
            if kind in UNRESOLVABLE_PRINCIPAL_KINDS or value == "*":
                continue
            if kind == "Federated" and value.endswith(".amazonaws.com"):
                continue
            if _principal_account(value) != account_id:
                outside.append(value)
        if outside:
            findings.append(
                "%s grants a principal of another account without an aws:PrincipalOrgID condition: %s"
                % (label, ", ".join(outside))
            )

    return findings


def evaluate(item, parameters, event_left_scope):
    """(compliance type, annotation) for the configuration item."""
    if event_left_scope or item["configurationItemStatus"] not in ("OK", "ResourceDiscovered"):
        return NOT_APPLICABLE, "resource deleted or out of the rule's scope"

    resource_type = item["resourceType"]
    if resource_type in NOT_READABLE:
        return NOT_APPLICABLE, NOT_READABLE[resource_type]
    reader = POLICY_READERS.get(resource_type)
    if reader is None:
        return NOT_APPLICABLE, "resource type not evaluated by this function"

    if "policyTemplate" not in parameters:
        raise ValueError("the rule carries no policyTemplate parameter")
    template = _as_document(parameters["policyTemplate"], "policyTemplate")
    baseline = _baseline(template)
    organization_ids = _organization_ids(parameters, template)

    try:
        policy = reader(item)
    except NotApplicable as reason:
        return NOT_APPLICABLE, str(reason)

    if policy is None:
        if baseline:
            return NON_COMPLIANT, "no resource policy: baseline statement missing: %s" % ", ".join(sorted(baseline))
        return COMPLIANT, "no resource policy and no baseline required"

    findings = _findings(policy, baseline, organization_ids, item["awsAccountId"])
    if findings:
        return NON_COMPLIANT, "; ".join(findings)
    return COMPLIANT, "baseline present, no appended statement reaches outside the organization"


def _annotation(text):
    return text if len(text) <= ANNOTATION_LIMIT else text[: ANNOTATION_LIMIT - 3] + "..."


def _oversized_item(summary):
    """The configuration item behind an oversized notification, from the Config API.

    The API's newest item at the summary's capture time is the one the
    notification announced. The API names the account ``accountId`` and returns
    the capture time as a timestamp; the evaluation keeps the notification's
    string so that the handler's result stays JSON.
    """
    response = config.get_resource_config_history(
        resourceType=summary["resourceType"],
        resourceId=summary["resourceId"],
        laterTime=summary["configurationItemCaptureTime"],
        limit=1,
    )
    items = response.get("configurationItems") or []
    if not items:
        logger.error("no configuration item for %s %s", summary["resourceType"], summary["resourceId"])
        raise ValueError("AWS Config returned no configuration item for the oversized notification")
    item = items[0]
    if "awsAccountId" not in item:
        item["awsAccountId"] = item["accountId"]
    item["configurationItemCaptureTime"] = summary["configurationItemCaptureTime"]
    return item


def lambda_handler(event, context):
    invoking_event = json.loads(event["invokingEvent"])
    message_type = invoking_event.get("messageType")
    if message_type == "ConfigurationItemChangeNotification":
        item = invoking_event["configurationItem"]
    elif message_type == "OversizedConfigurationItemChangeNotification":
        item = _oversized_item(invoking_event["configurationItemSummary"])
    else:
        raise ValueError("unsupported message type %r: this rule evaluates configuration changes" % message_type)

    parameters = json.loads(event.get("ruleParameters") or "{}")
    compliance, annotation = evaluate(item, parameters, bool(event.get("eventLeftScope", False)))
    logger.info("%s %s: %s (%s)", item["resourceType"], item["resourceId"], compliance, annotation)

    evaluation = {
        "ComplianceResourceType": item["resourceType"],
        "ComplianceResourceId": item["resourceId"],
        "ComplianceType": compliance,
        "Annotation": _annotation(annotation),
        "OrderingTimestamp": item["configurationItemCaptureTime"],
    }
    response = config.put_evaluations(Evaluations=[evaluation], ResultToken=event["resultToken"])
    failed = response.get("FailedEvaluations") or []
    if failed:
        raise RuntimeError("AWS Config rejected the evaluation: %s" % json.dumps(failed, default=str))
    return evaluation
