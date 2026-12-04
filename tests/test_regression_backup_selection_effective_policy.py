"""regression: PROBE-BKP-01 reads the leaves of the EFFECTIVE backup policy.

`DescribeEffectivePolicy` answers with the operators already resolved: every
leaf of the effective document is a plain string or list, while the DECLARED
document wraps each leaf as `{"@@assign": value}`. `_selection_tags`
(tests/live/probes/test_probe_backup_selection.py) read the effective leaves
as declared ones and died with `AttributeError: 'str' object has no attribute
'get'` on the first real member account, before the probe reached its volume
step. Both shapes must give the same selection list.

Offline: a policy document only, no credential, no AWS call, no `live` marker.
"""

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tests" / "live" / "probes"))
pytest.importorskip("botocore")

import test_probe_backup_selection as bkp  # noqa: E402

TAG_KEY = "BackupPlan"
TAG_VALUE = "continuous"
ROLE_ARN = "arn:aws:iam::000000000000:role/Backup-Role"


def _effective_policy():
    """The shape AWS returns for the member: plain leaves, no operators."""
    return {
        "plans": {
            "continuous": {
                "selections": {
                    "tags": {
                        "continuousbackup": {
                            "iam_role_arn": ROLE_ARN,
                            "tag_key": TAG_KEY,
                            "tag_value": [TAG_VALUE],
                        }
                    }
                }
            }
        }
    }


def _declared_policy():
    """The same policy as the organization declares it."""
    return {
        "plans": {
            "continuous": {
                "selections": {
                    "tags": {
                        "continuousbackup": {
                            "iam_role_arn": {"@@assign": ROLE_ARN},
                            "tag_key": {"@@assign": TAG_KEY},
                            "tag_value": {"@@assign": [TAG_VALUE]},
                        }
                    }
                }
            }
        }
    }


EXPECTED = [("continuous", TAG_KEY, [TAG_VALUE])]


def test_regression_effective_policy_with_plain_leaves_is_read():
    assert bkp._selection_tags(_effective_policy()) == EXPECTED


def test_declared_policy_with_assign_operators_is_still_read():
    assert bkp._selection_tags(_declared_policy()) == EXPECTED


def test_both_shapes_give_the_same_selection():
    assert bkp._selection_tags(_effective_policy()) == bkp._selection_tags(_declared_policy())


def test_a_single_string_tag_value_becomes_a_one_element_list():
    """The probe takes `tag_values[0]`; a scalar value must not be indexed as a string."""
    policy = _effective_policy()
    policy["plans"]["continuous"]["selections"]["tags"]["continuousbackup"]["tag_value"] = TAG_VALUE
    assert bkp._selection_tags(policy) == EXPECTED


def test_a_selection_without_a_tag_key_is_skipped():
    policy = _effective_policy()
    del policy["plans"]["continuous"]["selections"]["tags"]["continuousbackup"]["tag_key"]
    assert bkp._selection_tags(policy) == []
