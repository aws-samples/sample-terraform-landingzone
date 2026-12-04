"""regression: the log-group onboarding automation left the landing zone's own Lambda groups unexcluded.

``log_group_onboarding.excluded_log_group_patterns`` defaulted to ``[]``, so
the automation applied retention, key and — with a destination — a
subscription filter to the execution log groups of the landing zone's own
functions as well: its own group, the SNS forwarder's, and the archive
pipeline's record-processor group ``/aws/lambda/tlz-cw-log-processor``. A
filter on the processor's group feeds the processor's runtime lines back into
the pipeline the processor serves, a loop that never ends.

What runs here is the code the module ships: ``_excluded()`` is imported from
``modules/monitoring/lambda/log_group_onboarding.py`` and fed the default of
the variable as ``modules/monitoring/variables.tf`` declares it, the way
``LOG_EXCLUDED_PATTERNS`` carries it into the function.
"""
import importlib.util
import json
import re
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
MONITORING = REPO / "modules/monitoring"
LOGGING = REPO / "modules/logging"

OWN_GROUPS = [
    "/aws/lambda/tlz-log-group-onboarding",
    "/aws/lambda/tlz-sns-forwarder",
    "/aws/lambda/tlz-cw-log-processor",
]


def default_excluded_patterns():
    """The literal default of excluded_log_group_patterns, as variables.tf declares it."""
    text = (MONITORING / "variables.tf").read_text()
    match = re.search(
        r"excluded_log_group_patterns\s*=\s*optional\(list\(string\),\s*(\[.*?\])\)", text, re.S
    )
    assert match, "excluded_log_group_patterns default not found in modules/monitoring/variables.tf"
    return json.loads(re.sub(r",\s*\]", "]", match.group(1)))


@pytest.fixture
def handler(monkeypatch):
    monkeypatch.setitem(
        sys.modules, "boto3", types.SimpleNamespace(client=lambda _name: None)
    )
    source = MONITORING / "lambda/log_group_onboarding.py"
    spec = importlib.util.spec_from_file_location("log_group_onboarding", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("group", OWN_GROUPS)
def test_regression_default_patterns_exclude_the_landing_zones_own_groups(handler, group):
    assert handler._excluded(group, default_excluded_patterns()), (
        f"{group} must be excluded by the default excluded_log_group_patterns"
    )


def test_default_patterns_leave_other_groups_to_the_automation(handler):
    for group in ["/aws/lambda/customer-function", "/ecs/web", "/aws/lambda/tlz-cw-log-processor-2"]:
        assert not handler._excluded(group, default_excluded_patterns()), group


def test_default_patterns_name_the_declared_function_names():
    """The literals follow the functions the modules declare, so a renamed function fails here."""
    monitoring = (MONITORING / "main.tf").read_text()
    for name in ("tlz-log-group-onboarding", "tlz-sns-forwarder"):
        assert re.search(rf'function_name\s*=\s*"{name}"', monitoring), name
    logging = (LOGGING / "variables.tf").read_text()
    assert re.search(
        r'variable "firehose_processor_function_name"[^}]*?default\s*=\s*"tlz-cw-log-processor"', logging, re.S
    )
    assert all(group.startswith("/aws/lambda/") for group in default_excluded_patterns())


def test_default_reaches_the_function_environment():
    """main.tf carries the variable, default included, into LOG_EXCLUDED_PATTERNS."""
    main = (MONITORING / "main.tf").read_text()
    assert re.search(
        r"LOG_EXCLUDED_PATTERNS\s*=\s*jsonencode\(var\.log_group_onboarding\.excluded_log_group_patterns\)",
        main,
    )
