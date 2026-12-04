"""regression: the account-move function held organizations:MoveAccount on every account and never called it.

The function behind enable_account_move_automation only logged the
CreateAccount and MoveAccount events it received, while its role could move
any account of the organization into any OU and the texts promised that it
moves accounts. The grant left with the texts. account_move_action brought the
move back as an opt-in: the role holds organizations:MoveAccount and
AttachPolicy only when the action is enforce, report adds the publish grant on
the alert topic and nothing else, and log renders the read-only document of the
earlier releases unchanged. The texts promise no move at the default.
"""

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
POLICY = REPO / "configurations/policies/organization/account-move-orgs-policy.json"
VARIABLES = REPO / "modules/organization/variables.tf"
README = REPO / "modules/organization/README.md"

# The document every release before account_move_action rendered, and what
# log renders today.
READ_ONLY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["organizations:DescribeAccount", "organizations:ListParents"], "Resource": "*"},
    ],
}
DIRECTIVE = re.compile(r'%\{\s*if\s+(\w+)\s*==\s*"([^"]*)"\s*\}(.*?)%\{\s*endif\s*\}', re.S)


def render(action):
    """The policy as Terraform's templatefile renders it for one action value:
    the template carries only equality directives and plain interpolations."""
    text = DIRECTIVE.sub(lambda m: m.group(3) if {"account_move_action": action}[m.group(1)] == m.group(2) else "", POLICY.read_text())
    values = {"alert_topic_arn": "arn:aws:sns:us-east-1:123456789012:topic", "alert_topic_key_arn": "arn:aws:kms:us-east-1:123456789012:key/k"}
    return json.loads(re.sub(r"\$\{(\w+)\}", lambda m: values[m.group(1)], text))


def _actions(policy):
    actions = set()
    for stmt in policy["Statement"]:
        action = stmt["Action"]
        actions |= {action} if isinstance(action, str) else set(action)
    return actions


def test_regression_log_renders_the_read_only_document_of_the_earlier_releases():
    assert render("log") == READ_ONLY


def test_regression_a_log_policy_holding_move_account_is_caught():
    # The guard of this file: a template that grants MoveAccount outside the
    # enforce directive renders it at log too, and the pin above fails.
    leaked = POLICY.read_text().replace('"organizations:ListParents"', '"organizations:ListParents",\n        "organizations:MoveAccount"', 1)
    rendered = DIRECTIVE.sub(lambda m: "", leaked)
    assert "organizations:MoveAccount" in _actions(json.loads(rendered))
    assert json.loads(rendered) != READ_ONLY


@pytest.mark.parametrize("action", ["log", "report"])
def test_only_enforce_grants_a_write_on_organizations(action):
    granted = _actions(render(action))
    assert not {a for a in granted if a.startswith("organizations:") and not re.match(r"organizations:(Describe|List)", a)}, sorted(granted)


def test_report_grants_the_publish_on_the_alert_topic_and_nothing_else():
    assert _actions(render("report")) == {"organizations:DescribeAccount", "organizations:ListParents", "sns:Publish", "kms:GenerateDataKey*", "kms:Decrypt"}


def test_enforce_grants_exactly_the_two_writes_it_calls():
    assert _actions(render("enforce")) == {"organizations:DescribeAccount", "organizations:ListParents", "organizations:MoveAccount", "organizations:AttachPolicy"}


def test_regression_texts_promise_a_move_only_with_enforce():
    description = re.search(r'variable "enable_account_move_automation" \{\s*description\s*=\s*"([^"]*)"', VARIABLES.read_text()).group(1)
    assert "move accounts between" not in description
    assert "moves no account" in description
    row = next(line for line in README.read_text().splitlines() if line.startswith("| `enable_account_move_automation` |"))
    assert "moves no account" in row and "`account_move_action`" in row
