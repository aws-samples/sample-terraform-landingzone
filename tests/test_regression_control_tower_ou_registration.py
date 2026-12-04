"""regression: the control-tower module claimed the provider has no resource
that registers an OU with Control Tower, while the pinned provider carries
aws_controltower_baseline, the resource that enables the AWSControlTowerBaseline
on an OU and so registers it.

The claim may appear nowhere in the module, the module must hold the resource
behind register_ous_with_baseline, and the check block that reports unregistered
OUs must point at that toggle instead of at a manual step only.
"""

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
MODULE = REPO / "modules/control-tower"
STALE_CLAIMS = (
    "aws_controltower_organizational_unit_registration",
    "does not support OU registration",
    "offers no native OU registration",
    "advisory check block",
)


@pytest.mark.parametrize("name", ["main.tf", "variables.tf", "README.md"])
def test_regression_module_no_longer_claims_the_provider_cannot_register_ous(name):
    text = (MODULE / name).read_text(encoding="utf-8")
    for claim in STALE_CLAIMS:
        assert claim not in text, f"modules/control-tower/{name} still says {claim!r}"


def test_regression_module_registers_ous_with_the_baseline_resource():
    main = (MODULE / "main.tf").read_text(encoding="utf-8")
    assert 'resource "aws_controltower_baseline" "ou"' in main
    assert "17BSJV3IGJ2QSGA2" in main, "the AWSControlTowerBaseline identifier must be built in main.tf"
    variables = (MODULE / "variables.tf").read_text(encoding="utf-8")
    toggle = re.search(r'variable "register_ous_with_baseline" \{.*?default\s*=\s*(\w+)', variables, re.S)
    assert toggle is not None, "variables.tf must declare register_ous_with_baseline"
    assert toggle.group(1) == "false", "register_ous_with_baseline must default to false"


def test_regression_check_block_points_at_the_toggle():
    main = (MODULE / "main.tf").read_text(encoding="utf-8")
    # The check block alone: from its header to its closing brace at column 0,
    # so that a mention of the toggle in a later block does not satisfy the test.
    start = main.index('check "ct_ou_auto_enrollment_guidance"')
    end = main.index("\n}", start) + len("\n}")
    check = main[start:end]
    assert "register_ous_with_baseline" in check, "the check message must name the toggle"
    readme = (MODULE / "README.md").read_text(encoding="utf-8")
    assert "import {" in readme and "enabledbaseline/" in readme, (
        "the README must show the import block for an OU registered by hand"
    )
