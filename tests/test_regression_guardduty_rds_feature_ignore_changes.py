"""regression: the RDS_LOGIN_EVENTS detector feature showed a change on every plan.

With the feature on, AWS reports a sub-configuration ``RDS_DATA_RISK`` as
``ENABLED`` on the ``RDS_LOGIN_EVENTS`` feature of a GuardDuty detector. The
provider pinned by the lock files (6.62.0) accepts only ``EKS_ADDON_MANAGEMENT``,
``ECS_FARGATE_AGENT_MANAGEMENT`` and ``EC2_AGENT_MANAGEMENT`` as
``additional_configuration`` names, so the block cannot be declared, and a
resource without it plans the removal of the sub-configuration on every run
while the apply changes nothing (AWS keeps it enabled). Measured on the
management account's detector; the Audit account's detector is the same
resource type with the same feature name under the same provider.

Both modules that manage a detector therefore carry
``lifecycle { ignore_changes = [additional_configuration] }`` on that one
feature resource. A ``terraform test`` with a mock provider cannot see this:
``override_resource`` leaves a non-computed block alone, so no run can seed
the drift. The test reads the two resource blocks instead and requires the
lifecycle rule on each; it names the file and the module when one lacks it.
Remove the rule, and this test, together with a provider pin that knows
``RDS_DATA_RISK`` (6.72.0 and later).
"""

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
FEATURE = "RDS_LOGIN_EVENTS"
# (module file, resource name) of the aws_guardduty_detector_feature for RDS login events.
RESOURCES = [
    ("modules/security/guardduty.tf", "rds_protection"),
    ("modules/security-org-config/main.tf", "rds_protection"),
]


def _block(text, rtype, name):
    start = text.index(f'resource "{rtype}" "{name}" {{')
    depth = 0
    for i in range(text.index("{", start), len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[start : i + 1]
    raise AssertionError(f"unterminated block {rtype}.{name}")


@pytest.mark.parametrize("filename,name", RESOURCES)
def test_rds_login_events_feature_ignores_its_additional_configuration(filename, name):
    block = _block((REPO / filename).read_text(encoding="utf-8"), "aws_guardduty_detector_feature", name)
    assert re.search(r'^\s*name\s*=\s*"%s"\s*$' % FEATURE, block, re.MULTILINE), (
        f"{filename}: aws_guardduty_detector_feature.{name} is not the {FEATURE} feature"
    )
    match = re.search(r"^\s*ignore_changes\s*=\s*\[([^\]]*)\]", block, re.MULTILINE)
    assert match, (
        f"{filename}: aws_guardduty_detector_feature.{name} has no lifecycle ignore_changes; "
        f"AWS reports RDS_DATA_RISK on {FEATURE} and the pinned provider cannot declare it, "
        "so every plan shows the sub-configuration being removed"
    )
    ignored = {t.strip() for t in match.group(1).split(",") if t.strip()}
    assert "additional_configuration" in ignored, (
        f"{filename}: aws_guardduty_detector_feature.{name} must ignore changes to "
        f"additional_configuration, ignores {sorted(ignored)}"
    )
