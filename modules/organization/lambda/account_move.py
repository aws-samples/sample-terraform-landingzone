"""Account Move Lambda — processes Organizations account events.

ACCOUNT_MOVE_ACTION (the module input account_move_action) decides what the
function does beyond logging the event:

- log (the default, also when the variable is unset): nothing. The CreateAccount
  and MoveAccount events are written to the function's log group, as before.
- report: the finding is published to the alert topic (ACCOUNT_MOVE_ALERT_TOPIC_ARN)
  with what enforce would do; nothing is moved or attached.
- enforce: an account created outside the declared map
  (ACCOUNT_MOVE_DECLARED_OUS, e-mail to declared OU ID) gets the quarantine SCP
  attached and is moved into the quarantine OU; an account moved anywhere but
  its declared OU or the quarantine OU by a caller that is not exempt is moved
  back to its declared OU.

Account creation is asynchronous: the CreateAccount call carries no account ID,
so the function acts on the CreateAccountResult service event, which does. The
e-mail of an account comes from DescribeAccount; CloudTrail masks it in the
CreateAccount event.
"""
import json
import logging
import os
import re

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Role names whose MoveAccount calls are intended and never undone, matched
# exactly as the role name of a role ARN or of an assumed-role ARN, never as a
# substring of the caller ARN (the same rule as the SCP auto-revert function).
# Other roles the operator trusts, the one Terraform runs as included, go into
# scp_revert_exempt_principal_arns (ACCOUNT_MOVE_EXEMPT_ARNS).
EXEMPT_ROLE_NAMES = [
    "OrganizationAccountAccessRole",
    "AWSControlTowerExecution",
    # The landing zone's Terraform role.
    "TLZDeploymentRole",
    # This function's own role: its MoveAccount calls are CloudTrail events too.
    "tlz-account-move-lambda",
]

organizations = boto3.client("organizations")
sns = boto3.client("sns")


def _env_json(name, default):
    return json.loads(os.environ.get(name, default))


def _role_name(arn):
    """The role name of a role ARN (after its path) or of an assumed-role ARN;
    empty for any other principal."""
    match = re.search(r":role/(?:.*/)?([^/]+)$", arn) or re.search(r":assumed-role/([^/]+)/", arn)
    return match.group(1) if match else ""


def _caller_arn(detail):
    identity = detail.get("userIdentity", {})
    issuer_arn = identity.get("sessionContext", {}).get("sessionIssuer", {}).get("arn", "")
    return issuer_arn or identity.get("arn", "")


def _is_exempt(caller_arn):
    if not caller_arn:
        return False
    return caller_arn in _env_json("ACCOUNT_MOVE_EXEMPT_ARNS", "[]") or _role_name(caller_arn) in EXEMPT_ROLE_NAMES


def _declared_ou(account_id):
    """The account's e-mail and its declared OU ID; the ID is empty when the
    account is not declared or its OU could not be resolved at apply."""
    email = organizations.describe_account(AccountId=account_id)["Account"]["Email"]
    declared = {k.lower(): v for k, v in _env_json("ACCOUNT_MOVE_DECLARED_OUS", "{}").items()}
    return email, declared.get(email.lower(), "")


def _current_parent(account_id):
    return organizations.list_parents(ChildId=account_id)["Parents"][0]["Id"]


def _move(account_id, destination):
    """Move the account from wherever it is now to destination; nothing when it
    is already there (a retry, or a second move in between)."""
    source = _current_parent(account_id)
    if source == destination:
        logger.info("Account %s is already in %s.", account_id, destination)
        return
    organizations.move_account(AccountId=account_id, SourceParentId=source, DestinationParentId=destination)
    logger.info("Moved account %s from %s to %s", account_id, source, destination)


def _finding(action, subject, message, enforce=None):
    """report publishes every finding; enforce runs the moves of a finding
    that has any and logs one without as NOT MOVED."""
    logger.warning("%s: %s", subject if enforce else "NOT MOVED", message)
    if action == "report":
        sns.publish(TopicArn=os.environ["ACCOUNT_MOVE_ALERT_TOPIC_ARN"], Subject=subject, Message=message)
    elif enforce:
        enforce()


def _account_created(detail, action):
    status = detail.get("serviceEventDetails", {}).get("createAccountStatus", {})
    account_id = status.get("accountId", "")
    if status.get("state") != "SUCCEEDED" or not account_id:
        logger.info("Account creation %s ended in state %s; nothing to check.", status.get("id"), status.get("state"))
        return
    email, declared_ou = _declared_ou(account_id)
    if declared_ou:
        logger.info("Account %s (%s) is declared in OU %s.", account_id, email, declared_ou)
        return
    quarantine_ou = os.environ["ACCOUNT_MOVE_QUARANTINE_OU_ID"]
    quarantine_scp = os.environ["ACCOUNT_MOVE_QUARANTINE_SCP_ID"]

    def quarantine():
        try:
            organizations.attach_policy(PolicyId=quarantine_scp, TargetId=account_id)
            logger.info("Attached the quarantine SCP %s to account %s", quarantine_scp, account_id)
        except organizations.exceptions.DuplicatePolicyAttachmentException:
            logger.info("Account %s already carries the quarantine SCP %s.", account_id, quarantine_scp)
        _move(account_id, quarantine_ou)

    _finding(
        action,
        "Account created outside the declaration",
        "Account %s (%s) was created but is not declared in the configuration. "
        "enforce attaches the quarantine SCP %s to it and moves it into the quarantine OU %s."
        % (account_id, email, quarantine_scp, quarantine_ou),
        quarantine,
    )


def _account_moved(detail, action):
    params = detail.get("requestParameters") or {}
    account_id = params.get("accountId", "")
    destination = params.get("destinationParentId", "")
    caller_arn = _caller_arn(detail)
    # CloudTrail records a refused call too (AccessDenied, a parent not found),
    # with errorCode. It moved nothing.
    if detail.get("errorCode"):
        logger.info("MoveAccount of %s failed at AWS (%s); nothing moved.", account_id, detail["errorCode"])
        return
    if _is_exempt(caller_arn):
        logger.info("Caller %s is exempt; the move of %s is intended.", caller_arn, account_id)
        return
    if not account_id or not destination:
        logger.warning("NOT MOVED: MoveAccount event without accountId or destinationParentId.")
        return
    email, declared_ou = _declared_ou(account_id)
    if destination == declared_ou:
        logger.info("Account %s (%s) was moved to its declared OU %s.", account_id, email, destination)
        return
    if destination == os.environ["ACCOUNT_MOVE_QUARANTINE_OU_ID"]:
        # The restrictive direction. The release of a quarantined account is a
        # declaration change, never an automatic move out of the OU.
        logger.info("Account %s (%s) was moved into the quarantine OU by %s; left there.", account_id, email, caller_arn)
        return
    where = "from %s to %s by %s" % (params.get("sourceParentId", ""), destination, caller_arn)
    if not declared_ou:
        _finding(
            action,
            "Account moved without a declared OU",
            "Account %s (%s) was moved %s. It is not declared in the configuration, "
            "so there is no OU to move it back to." % (account_id, email, where),
        )
        return
    _finding(
        action,
        "Account moved away from its declared OU",
        "Account %s (%s) was moved %s. enforce moves it back to its declared OU %s." % (account_id, email, where, declared_ou),
        lambda: _move(account_id, declared_ou),
    )


def handler(event, context):
    """Handle CreateAccount, CreateAccountResult and MoveAccount events from EventBridge."""
    logger.info("Received event: %s", json.dumps(event))

    detail = event.get("detail", {})
    event_name = detail.get("eventName", "")
    action = os.environ.get("ACCOUNT_MOVE_ACTION", "log")

    if event_name == "CreateAccount":
        request_params = detail.get("requestParameters") or {}
        account_name = request_params.get("accountName", "unknown")
        logger.info("New account created: %s", account_name)

    elif event_name == "MoveAccount":
        request_params = detail.get("requestParameters") or {}
        account_id = request_params.get("accountId", "unknown")
        source_parent = request_params.get("sourceParentId", "unknown")
        dest_parent = request_params.get("destinationParentId", "unknown")
        logger.info(
            "Account %s moved from %s to %s",
            account_id, source_parent, dest_parent,
        )

    # The rule delivers CreateAccountResult only with report or enforce.
    if action != "log" and event_name in ("CreateAccountResult", "MoveAccount"):
        try:
            if event_name == "CreateAccountResult":
                _account_created(detail, action)
            else:
                _account_moved(detail, action)
        except Exception:
            # Raise: the function is invoked asynchronously, so a returned
            # status counts as success. Only a raised error makes Lambda retry.
            logger.exception("Error handling %s", event_name)
            raise

    return {"statusCode": 200, "body": json.dumps({"event": event_name})}
