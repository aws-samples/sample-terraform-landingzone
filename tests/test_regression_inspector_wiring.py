"""regression: the Inspector keys reach both stacks with the module defaults as fallbacks.

``enable_inspector`` exists in two modules and is read by two stacks:
stacks/management/security passes it to modules/security (the designation of
the Audit account) and stacks/audit/security-org-config passes it, with
``inspector_scan_types``, to modules/security-org-config (the scan types). Each
stack reads its key as ``try(local.common.locals.<key>, <fallback>)``, and the
fallback literal must BE the module's own default, or a deployment that applied
the previous release plans a change on its first plan after the upgrade.

Pinned on the text, not by a Terragrunt render: env/common.hcl.example ships
``enable_inspector = false`` the way it ships ``enable_detective``, and the
render staging of tests/test_regression_stack_wiring_defaults.py refuses a key
the example sets. The default expressions are read with that file's helper.
"""

import re

from test_regression_stack_wiring_defaults import REPO, _default_text

# (module, input, stack unit)
WIRED = [
    ("security", "enable_inspector", "stacks/management/security"),
    ("security-org-config", "enable_inspector", "stacks/audit/security-org-config"),
    ("security-org-config", "inspector_scan_types", "stacks/audit/security-org-config"),
]


def _fallback(unit, name):
    text = (REPO / unit / "terragrunt.hcl").read_text(encoding="utf-8")
    match = re.search(
        r"^\s*%s\s*=\s*try\(local\.common\.locals\.%s\s*,\s*(.+?)\)\s*$" % (re.escape(name), re.escape(name)),
        text, re.MULTILINE,
    )
    assert match, "%s: %s is not read as try(local.common.locals.%s, <default>)" % (unit, name, name)
    return match.group(1).strip()


def test_regression_inspector_fallbacks_equal_the_module_defaults():
    problems = []
    for module, name, unit in WIRED:
        fallback, default = _fallback(unit, name), _default_text(module, name)
        if fallback != default:
            problems.append("%s: %s falls back to %s, modules/%s defaults to %s" % (unit, name, fallback, module, default))
    assert not problems, "\n".join(problems)


def test_regression_inspector_is_off_by_default_and_offered():
    for module in ("security", "security-org-config"):
        assert _default_text(module, "enable_inspector") == "false", module
    example = (REPO / "env/common.hcl.example").read_text(encoding="utf-8")
    assert re.search(r"^\s*enable_inspector\s*=\s*false\s*$", example, re.MULTILINE), (
        "env/common.hcl.example must offer enable_inspector, off"
    )
