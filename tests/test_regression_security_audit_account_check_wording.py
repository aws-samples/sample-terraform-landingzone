"""regression: the empty-Audit-account warning of modules/security misled on the Audit unit.

``check "audit_account_configured"`` of modules/security warns whenever
``audit_account_id`` is empty. ``stacks/audit/security-config`` sets it empty
ON PURPOSE -- the delegated-administrator registrations are accepted only from
the management account, which ``stacks/management/security`` makes -- so every
plan of that unit printed "Set the account ID in env/accounts.hcl", a repair
nobody should carry out there. The check stays (it still catches the
management unit without an Audit account); its text now names both cases.
This test reads the check block and pins the text.
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FILENAME = "modules/security/main.tf"
CHECK = "audit_account_configured"
AUDIT_UNIT = "stacks/audit/security-config"
MANAGEMENT_UNIT = "stacks/management/security"


def _check_block(text):
    start = text.index(f'check "{CHECK}" {{')
    depth = 0
    for i in range(text.index("{", start), len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[start : i + 1]
    raise AssertionError(f"unterminated check block {CHECK}")


def test_empty_audit_account_warning_names_the_unit_where_it_is_expected():
    block = _check_block((REPO / FILENAME).read_text(encoding="utf-8"))
    match = re.search(r'error_message\s*=\s*"((?:[^"\\]|\\.)*)"', block)
    assert match, f"{FILENAME}: check {CHECK} has no error_message string"
    message = match.group(1)
    assert AUDIT_UNIT in message, (
        f"{FILENAME}: the {CHECK} warning does not name {AUDIT_UNIT}, the unit that sets "
        "audit_account_id empty on purpose; the text misleads on every plan of that unit"
    )
    assert "expected" in message, (
        f"{FILENAME}: the {CHECK} warning does not say the empty value is expected in {AUDIT_UNIT}"
    )
    assert MANAGEMENT_UNIT in message, (
        f"{FILENAME}: the {CHECK} warning does not name {MANAGEMENT_UNIT}, the unit where an empty "
        "audit_account_id is a real misconfiguration"
    )
    assert "env/accounts.hcl" in message, (
        f"{FILENAME}: the {CHECK} warning no longer tells the management unit's operator where the id is set"
    )
