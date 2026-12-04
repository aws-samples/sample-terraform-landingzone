"""regression: the probes' `org_accounts` map keeps the ACTIVE account of a name.

A closed account keeps its name for 90 days, so an organization that
re-creates an account under the same name lists two records of that name,
one SUSPENDED and one ACTIVE. The fixture `org_accounts`
(tests/live/probes/conftest.py) is keyed by account name; keyed by the
listing order alone it drops one of the pair, and when the ACTIVE one is
dropped `member_session_factory` finds the discovery parameter's id in no
record and ends the run with a SAFETY ABORT although the account IS a member.

Driven offline through the in-memory organization of
tests/live/probes/_probe_fake.py; no credential, no AWS call, no `live`
marker. Account ids are minted at run time (no twelve-digit literal here).
"""

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PROBES = REPO / "tests" / "live" / "probes"
sys.path.insert(0, str(PROBES))
pytest.importorskip("botocore")

import _probe_fake as fk  # noqa: E402

NAME = "Workload-Dev"


def _probe_conftest():
    """The probes' conftest as a plain module (never `import conftest`: two
    conftest.py levels sit on sys.path, see _probe_lib.py's header)."""
    spec = importlib.util.spec_from_file_location("tlz_probe_conftest", PROBES / "conftest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fixture_function(fixture):
    """The plain function behind a `@pytest.fixture` (pytest refuses a direct call)."""
    return getattr(fixture, "__wrapped__", fixture)


def _org_with_same_name_twice(first_status, second_status):
    org = fk.FakeOrganizations(fk.fake_account_id(1))
    first = org.add_account(fk.fake_account_id(2), NAME, fk.FAKE_ROOT_ID, status=first_status)
    second = org.add_account(fk.fake_account_id(3), NAME, fk.FAKE_ROOT_ID, status=second_status)
    org.add_account(fk.fake_account_id(4), "Audit", fk.FAKE_ROOT_ID)
    return org, first, second


@pytest.mark.parametrize(
    "first_status, second_status, active_index",
    [("SUSPENDED", "ACTIVE", 1), ("ACTIVE", "SUSPENDED", 0)],
    ids=["suspended-listed-first", "active-listed-first"],
)
def test_regression_active_account_wins_over_a_suspended_one_of_the_same_name(
    first_status, second_status, active_index
):
    org, first, second = _org_with_same_name_twice(first_status, second_status)
    active_id = (first, second)[active_index]
    org_accounts = _fixture_function(_probe_conftest().org_accounts)

    accounts = org_accounts(fk.fake_mgmt(org))

    assert accounts[NAME]["Id"] == active_id, (
        f"{NAME} maps to the {accounts[NAME]['Status']} record; the ACTIVE account "
        f"{active_id} is the one the discovery parameter names"
    )
    # Exactly the set member_session_factory checks the discovery id against.
    assert active_id in {a["Id"] for a in accounts.values()}
    # The shape every caller relies on: name -> record, the other names untouched.
    assert set(accounts) == {"Management", NAME, "Audit"}
    assert accounts["Audit"]["Id"] == fk.fake_account_id(4)


def test_a_name_with_no_active_account_keeps_its_record():
    """Callers judge the state themselves (`account_state(org_accounts[name])`)."""
    org = fk.FakeOrganizations(fk.fake_account_id(1))
    suspended = org.add_account(fk.fake_account_id(2), NAME, fk.FAKE_ROOT_ID, status="SUSPENDED")
    org_accounts = _fixture_function(_probe_conftest().org_accounts)

    accounts = org_accounts(fk.fake_mgmt(org))

    assert accounts[NAME]["Id"] == suspended
    assert accounts[NAME]["Status"] == "SUSPENDED"


def test_the_fake_org_accounts_keeps_the_fixture_shape():
    """The offline double of the fixture answers like the fixture."""
    org, _first, second = _org_with_same_name_twice("SUSPENDED", "ACTIVE")
    org_accounts = _fixture_function(_probe_conftest().org_accounts)

    assert fk.fake_org_accounts(org) == org_accounts(fk.fake_mgmt(org))
    assert fk.fake_org_accounts(org)[NAME]["Id"] == second
