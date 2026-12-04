"""regression: the module inputs added after the first wiring fall back to the module defaults in the stacks.

tests/test_regression_stack_wiring_defaults.py pins the first set of module
inputs the stacks pass from env/common.hcl. The modules gained more inputs
since, and the same rule holds for them: a stack reads each one as
``try(local.common.locals.<key>, <module default>)``, and the fallback literal
must BE the module's own default, or the first plan after the upgrade changes
a deployment that applied the previous release. This pins, for every key
wired here, the ``try()`` read and the equality of the rendered fallback with
the module default, with the helpers of the first file (both sides evaluated
by Terragrunt; nothing reaches AWS).

The organization stack's ``declared_account_ous`` has no key of its own: it is
derived from the ``accounts`` list of env/common.hcl (e-mail address to the
leaf name of ``organizational_unit_name``, the two rules the accounts module
and configurations/ou-membership.hcl apply), and it is ``{}``, the module
default, while the list is absent. The module reads the map only with
``account_move_action`` ``report`` or ``enforce``, so at the default ``log``
the derived map changes no plan. The pin compares the rendered map with the
``accounts`` input the accounts stack renders from the same file.

The two Audit-account units exclude themselves while the Audit account id is
unknown, so the staged env/accounts.hcl names the documented placeholder id
before they are rendered.

The bootstrap stack's ``deletion_protection_enabled`` (deletion protection of
the DynamoDB lock table) is wired like the others, so its fallback is compared
with the module default; one more pin sets the key to ``true`` in
env/common.hcl and reads it back from the module input -- so a configured
protection is not lost on the way.
"""

import re

from test_regression_stack_wiring_defaults import REPO, _default_text, _render, _stage
from test_regression_stack_wiring_defaults import pytestmark as needs_terragrunt

# pytest reads the module attribute named `pytestmark`; an import under another
# name applies nothing, so the skip mark is bound here under its own name.
pytestmark = needs_terragrunt

# (module, input) -> stack unit that passes it from env/common.hcl
WIRED = {
    ("organization", "account_move_action"): "stacks/management/organization",
    ("security", "resource_policy_enforcement_evaluator"): "stacks/management/security",
    ("security", "resource_policy_evaluator_log_retention_days"): "stacks/management/security",
    ("security", "account_defaults"): "stacks/audit/security-config",
    ("security-org-config", "selective_coverage_enabled"): "stacks/audit/security-org-config",
    ("security-org-config", "adopt_existing_guardduty_detector"): "stacks/audit/security-org-config",
    ("security-org-config", "adopt_existing_security_hub"): "stacks/audit/security-org-config",
    ("bootstrap", "deletion_protection_enabled"): "stacks/management/bootstrap",
}
ORGANIZATION = "stacks/management/organization"
ACCOUNTS = "stacks/management/accounts"
DECLARED = "declared_account_ous"
AUDIT_PLACEHOLDER_ID = "444455556666"
BOOTSTRAP = "stacks/management/bootstrap"
LOCK_PROTECTION = "deletion_protection_enabled"


def _stage_with_audit_account(tmp_path):
    root, env = _stage(tmp_path)
    example = (root / "env/common.hcl.example").read_text()
    for _, name in WIRED:
        assert not re.search(r"^\s*%s\s*=" % name, example, re.MULTILINE), (
            "env/common.hcl.example sets %s: the fallback cannot be measured from it" % name
        )
    accounts = root / "env/accounts.hcl"
    text = accounts.read_text()
    old = 'audit_account_id       = ""'
    assert text.count(old) == 1, "env/accounts.hcl.example: expected exactly one empty audit_account_id"
    accounts.write_text(text.replace(old, 'audit_account_id       = "%s"' % AUDIT_PLACEHOLDER_ID))
    return root, env


def _module_defaults(tmp_path, env):
    """(module, input) -> the module default, evaluated by Terragrunt from the variables.tf text."""
    unit = tmp_path / "defaults"
    unit.mkdir()
    lines = ["inputs = {"]
    for module, name in WIRED:
        lines.append("  %s__%s = %s" % (module.replace("-", "_"), name, _default_text(module, name)))
    lines.append("}")
    (unit / "terragrunt.hcl").write_text("\n".join(lines) + "\n")
    rendered = _render(unit, env)
    return {(m, n): rendered["%s__%s" % (m.replace("-", "_"), n)] for m, n in WIRED}


def test_regression_every_wired_key_is_read_through_try():
    problems = []
    for (module, name), unit in WIRED.items():
        text = (REPO / unit / "terragrunt.hcl").read_text(encoding="utf-8")
        assert re.search(r"modules/+%s\b" % re.escape(module), text), "%s does not name modules/%s" % (unit, module)
        if not re.search(r"try\(local\.common\.locals\.%s\s*," % re.escape(name), text):
            problems.append("%s: %s is not read as try(local.common.locals.%s, <default>)" % (unit, name, name))
    text = (REPO / ORGANIZATION / "terragrunt.hcl").read_text(encoding="utf-8")
    if not re.search(r"try\(local\.common\.locals\.accounts\s*,\s*\[\]\)", text):
        problems.append("%s: %s is not derived from try(local.common.locals.accounts, []) -- the module default {} "
                        "must stand while the list is absent" % (ORGANIZATION, DECLARED))
    assert not problems, "\n".join(problems)


def test_regression_wired_fallbacks_equal_the_module_defaults(tmp_path):
    root, env = _stage_with_audit_account(tmp_path)
    defaults = _module_defaults(tmp_path, env)
    rendered = {unit: _render(root / unit, env) for unit in sorted(set(WIRED.values()))}
    problems = []
    for (module, name), unit in WIRED.items():
        inputs = rendered[unit]
        if name not in inputs:
            problems.append("%s: input %s is not passed to modules/%s" % (unit, name, module))
        elif inputs[name] != defaults[(module, name)]:
            problems.append("%s: %s falls back to %r, modules/%s defaults to %r -- an existing deployment would plan a change" % (
                unit, name, inputs[name], module, defaults[(module, name)]))
        else:
            print("stack wiring pin: %s.%s == modules/%s default %r" % (unit, name, module, defaults[(module, name)]))
    assert not problems, "\n".join(problems)


def test_regression_declared_account_ous_follow_the_accounts_list(tmp_path):
    root, env = _stage(tmp_path)
    accounts = _render(root / ACCOUNTS, env)["accounts"]
    expected = {
        account["email"]: account["organizational_unit_name"].split("/")[-1]
        for account in accounts
        if account.get("organizational_unit_name") is not None
    }
    assert expected, "%s renders no account with an organizational_unit_name: the derivation cannot be measured" % ACCOUNTS
    inputs = _render(root / ORGANIZATION, env)
    assert DECLARED in inputs, "%s: input %s is not passed to modules/organization" % (ORGANIZATION, DECLARED)
    assert inputs[DECLARED] == expected, (
        "%s: %s must map each declared account's e-mail to the leaf name of its organizational_unit_name "
        "(the accounts list of env/common.hcl): got %r, expected %r" % (ORGANIZATION, DECLARED, inputs[DECLARED], expected))


def test_regression_bootstrap_lock_table_protection_set_in_common_hcl_reaches_the_module(tmp_path):
    # The try() read and the fallback (the module default, false) are pinned by
    # the two WIRED tests above; this one proves the configured value gets through.
    root, env = _stage(tmp_path, "%s = true" % LOCK_PROTECTION)
    with_key = _render(root / BOOTSTRAP, env)
    assert with_key.get(LOCK_PROTECTION) is True, (
        "%s: %s = true in env/common.hcl must reach the module input, got %r" % (
            BOOTSTRAP, LOCK_PROTECTION, with_key.get(LOCK_PROTECTION)))
