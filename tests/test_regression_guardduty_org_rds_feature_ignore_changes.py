"""regression: the organization-level RDS_LOGIN_EVENTS feature was replaced on every plan.

With RDS login events auto-enabled for the organization, AWS reports a
sub-configuration ``RDS_DATA_RISK`` (``auto_enable = NONE``) on the
``RDS_LOGIN_EVENTS`` organization configuration feature of the administrator's
detector. The provider pinned by the lock file (6.62.0) accepts only
``EKS_ADDON_MANAGEMENT``, ``ECS_FARGATE_AGENT_MANAGEMENT`` and
``EC2_AGENT_MANAGEMENT`` as ``additional_configuration`` names of
``aws_guardduty_organization_configuration_feature``, so the block cannot be
declared -- and for this resource type a missing block forces a REPLACEMENT,
not an update: every plan destroyed and re-created the organization-level
auto-enable of RDS login events, measured on a live deployment two minutes
after an apply.

The generic per-feature resource of modules/security-org-config therefore
carries ``lifecycle { ignore_changes = [additional_configuration] }``, as the
detector feature ``rds_protection`` already does
(tests/test_regression_guardduty_rds_feature_ignore_changes.py). None of the
features that resource manages declares an additional configuration, so the
rule hides nothing the module sets. A ``terraform test`` with a mock provider
cannot see this: ``override_resource`` leaves a non-computed block alone, so no
run can seed the drift. The test reads the resource block instead. Remove the
rule, and this test, together with a provider pin that knows ``RDS_DATA_RISK``
(6.72.0 and later).
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FILENAME = "modules/security-org-config/main.tf"
RESOURCE_TYPE = "aws_guardduty_organization_configuration_feature"
NAME = "this"
FEATURE = "RDS_LOGIN_EVENTS"


def _block(text, rtype, name):
    start = text.index(f'resource "{rtype}" "{name}" {{')
    depth = 0
    for i in range(text.index("{", start), len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[start : i + 1]
    raise AssertionError(f"unterminated block {rtype}.{name}")


def test_org_feature_resource_ignores_its_additional_configuration():
    text = (REPO / FILENAME).read_text(encoding="utf-8")
    block = _block(text, RESOURCE_TYPE, NAME)
    assert re.search(r"^\s*%s\s*=\s*var\.guardduty_features\.rds_protection\s*$" % FEATURE, text, re.MULTILINE), (
        f"{FILENAME}: {FEATURE} is no longer a key of the feature map {RESOURCE_TYPE}.{NAME} iterates"
    )
    match = re.search(r"^\s*ignore_changes\s*=\s*\[([^\]]*)\]", block, re.MULTILINE)
    assert match, (
        f"{FILENAME}: {RESOURCE_TYPE}.{NAME} has no lifecycle ignore_changes; "
        f"AWS reports RDS_DATA_RISK on {FEATURE} and the pinned provider cannot declare it, "
        "so every plan replaces the organization-level feature"
    )
    ignored = {t.strip() for t in match.group(1).split(",") if t.strip()}
    assert "additional_configuration" in ignored, (
        f"{FILENAME}: {RESOURCE_TYPE}.{NAME} must ignore changes to "
        f"additional_configuration, ignores {sorted(ignored)}"
    )
