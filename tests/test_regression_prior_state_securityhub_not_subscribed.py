"""regression: the prior-state preflight on an account where Security Hub is off.

tools/live/assert_prior_state.sh reads two Security Hub slots before a
restricted apply of modules/security-org-config: the hub itself
(check_securityhub_account, DescribeHub) and the organisation configuration
(check_securityhub_org_configuration, DescribeOrganizationConfiguration). In
an account whose hub is not enabled, BOTH reads answer the same
InvalidAccessException "not subscribed": the first check already files that
as OK (the run enables the hub and the teardown's DisableSecurityHub restores
'disabled'), and no organisation configuration exists for an account without
a hub, so the second read repeats the fact the first one read. Measured on a
clean account: the second check filed it UNREADABLE, exit 2, and the run
could not start on exactly the topology the test header calls the expected
one.

Pinned here: the organisation configuration is OK when DescribeHub said "not
subscribed" AND DescribeOrganizationConfiguration fails with "not
subscribed"; any other failure of the second read stays UNREADABLE (exit 2),
and "not subscribed" from the second read WITHOUT the first read saying so
stays UNREADABLE too — a failed read is not evidence of what the slot holds.

The tool is EXECUTED against the stand-in ``aws`` of
tests/test_werkzeug_failclosed.py (``Sandbox``), extended here so that TWO
operations can fail with their own text: nothing reaches AWS, no
credentials, no ``live`` marker, inside ``make test``.
"""

import pytest

from test_werkzeug_failclosed import STANDIN, Sandbox, verdict_lines

TOOL = "assert_prior_state.sh"
MODULE = "security-org-config"
HUB_ID = "aws_securityhub_account"
ORG_ID = "aws_securityhub_organization_configuration"
HUB_OP = "securityhub describe-hub"
ORG_OP = "securityhub describe-organization-configuration"
NOT_SUBSCRIBED_HUB = (
    "An error occurred (InvalidAccessException) when calling the DescribeHub operation: "
    "Account 123456789012 is not subscribed to AWS Security Hub CSPM"
)
NOT_SUBSCRIBED_ORG = (
    "An error occurred (InvalidAccessException) when calling the DescribeOrganizationConfiguration "
    "operation: Account 123456789012 is not subscribed to AWS Security Hub CSPM"
)
DENIED_ORG = (
    "An error occurred (AccessDeniedException) when calling the DescribeOrganizationConfiguration "
    "operation: User is not authorized to perform: securityhub:DescribeOrganizationConfiguration"
)

# The stand-in of test_werkzeug_failclosed.py fails ONE operation
# (STANDIN_FAIL_OP/STANDIN_FAIL_TEXT). The branch under test needs two reads
# failing with their own text, so a second pair is added in front of the
# default answer; everything else stays the shared stand-in.
SECOND_FAILURE = (
    'if [ -n "${STANDIN_FAIL_OP2:-}" ] && [ "$1 $2" = "$STANDIN_FAIL_OP2" ]; then '
    "printf '%s\\n' \"${STANDIN_FAIL_TEXT2:-}\" >&2; exit 1; fi\n"
)


def lines_for(proc, word: str, check_id: str):
    """The verdict lines with ``word`` for one check id."""
    return [line for line in verdict_lines(proc, word) if f" {check_id} [" in line]


@pytest.fixture
def security_org_config(tmp_path):
    sandbox = Sandbox(tmp_path, {MODULE: "restricted"})
    extended = STANDIN.replace("echo None\n", SECOND_FAILURE + "echo None\n")
    assert extended != STANDIN, "the shared stand-in lost its default answer line; extend it differently"
    (sandbox.bin / "aws").write_text(extended)
    return sandbox


def test_hub_off_and_org_configuration_not_subscribed_is_ok_exit_0(security_org_config):
    """D04: with Security Hub off, both 'not subscribed' answers are one fact; the preflight passes."""
    proc = security_org_config.run(
        TOOL,
        MODULE,
        fail_op=HUB_OP,
        fail_text=NOT_SUBSCRIBED_HUB,
        fail_op2=ORG_OP,
        fail_text2=NOT_SUBSCRIBED_ORG,
        hit_op="detective list-graphs",
        hit_rows="0",
    )
    calls = security_org_config.calls()
    assert any(call.startswith(HUB_OP + " ") for call in calls)
    assert any(call.startswith(ORG_OP + " ") for call in calls), "the organisation slot must still be READ, not skipped"
    assert len(lines_for(proc, "OK", HUB_ID)) == 1, proc.stdout + proc.stderr
    ok = lines_for(proc, "OK", ORG_ID)
    assert len(ok) == 1, proc.stdout + proc.stderr
    assert "no organisation configuration" in ok[0] and "DisableSecurityHub" in ok[0]
    assert lines_for(proc, "UNREADABLE", ORG_ID) == []
    assert verdict_lines(proc, "UNREADABLE") == []
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "prior-state preflight OK" in proc.stdout


def test_hub_off_but_org_configuration_fails_otherwise_is_unreadable_exit_2(security_org_config):
    """D04: a DescribeOrganizationConfiguration that fails for any other reason stays UNREADABLE (fail-closed)."""
    proc = security_org_config.run(
        TOOL,
        MODULE,
        fail_op=HUB_OP,
        fail_text=NOT_SUBSCRIBED_HUB,
        fail_op2=ORG_OP,
        fail_text2=DENIED_ORG,
        hit_op="detective list-graphs",
        hit_rows="0",
    )
    assert len(lines_for(proc, "OK", HUB_ID)) == 1, proc.stdout + proc.stderr
    unreadable = lines_for(proc, "UNREADABLE", ORG_ID)
    assert len(unreadable) == 1, proc.stdout + proc.stderr
    assert "AccessDeniedException" in unreadable[0]
    assert lines_for(proc, "OK", ORG_ID) == []
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "prior-state preflight OK" not in proc.stdout


def test_org_configuration_not_subscribed_without_the_hub_read_saying_so_is_unreadable(security_org_config):
    """D04: 'not subscribed' from the second read alone is not evidence; without the hub read agreeing it stays UNREADABLE."""
    # The default stand-in answers DescribeHub with a value: the hub reads as
    # enabled (REFUSED), so the hub read did NOT say "not subscribed".
    proc = security_org_config.run(
        TOOL,
        MODULE,
        fail_op=ORG_OP,
        fail_text=NOT_SUBSCRIBED_ORG,
        hit_op="detective list-graphs",
        hit_rows="0",
    )
    assert len(lines_for(proc, "REFUSED", HUB_ID)) == 1, proc.stdout + proc.stderr
    assert lines_for(proc, "OK", ORG_ID) == []
    assert len(lines_for(proc, "UNREADABLE", ORG_ID)) == 1, proc.stdout + proc.stderr
    # UNREADABLE wins over REFUSED at the exit.
    assert proc.returncode == 2, proc.stdout + proc.stderr
