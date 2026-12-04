"""regression: the GuardDuty member probe failed inside AWS's documented enrolment window.

PROBE-DA-01's member check expects every active account as a GuardDuty member
of the Audit administrator. GuardDuty enrols them through
``auto_enable_organization_members = ALL``, and the API reference of
UpdateOrganizationConfiguration says "It may take up to 24 hours to update the
configuration for all the member accounts." Measured 27 minutes after an
apply: the configuration read ALL, ListMembers answered [], and the probe
failed on a state AWS documents as normal.

The judgement is now a pure function over the API answers,
``guardduty_mitglieder_urteil`` in tests/live/probes/test_probe_delegated_admin.py:
complete and Enabled passes; missing or not Enabled fails -- unless the
setting is ALL and the administrator detector (GetDetector, CreatedAt; the
organization configuration carries no timestamp) is younger than 24 hours,
then it SKIPS and names what to read later. A setting other than ALL, a
detector older than the window and an unreadable CreatedAt never skip. Account
ids appear in no message beyond their last four digits. No AWS call here.
"""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tests" / "live" / "probes"))
pytest.importorskip("botocore")

import test_probe_delegated_admin as da  # noqa: E402
from _probe_fake import fake_account_id  # noqa: E402

NOW = datetime(2026, 12, 4, 17, 3, tzinfo=timezone.utc)
# Account ids assembled at run time, as the probe fakes do: no literal id in the tree.
MEMBERS = {fake_account_id(2), fake_account_id(3), fake_account_id(4)}
ALL = {"AutoEnableOrganizationMembers": "ALL"}
DETECTOR_ID = "98d1206a2504d7799ce9d2db16d08c2e"


def _detector(age):
    created = NOW - age
    return {"DetectorId": DETECTOR_ID, "CreatedAt": created.strftime("%Y-%m-%dT%H:%M:%S.000Z")}


def _enabled(ids):
    return {i: "Enabled" for i in ids}


def test_complete_and_enabled_passes_whatever_the_setting():
    for config in (ALL, {"AutoEnableOrganizationMembers": "NONE"}, {"Error": "BadRequestException"}):
        urteil, text = da.guardduty_mitglieder_urteil(config, _detector(timedelta(days=9)), MEMBERS, _enabled(MEMBERS), NOW)
        assert (urteil, text) == ("pass", ""), (config, urteil, text)


def test_missing_members_inside_the_window_skip_and_name_what_to_read():
    urteil, text = da.guardduty_mitglieder_urteil(ALL, _detector(timedelta(minutes=27)), MEMBERS, {}, NOW)
    assert urteil == "skip", text
    assert "24 hours" in text and "ALL" in text, text
    assert "0.5 hours ago" in text, text
    assert f"aws guardduty list-members --detector-id {DETECTOR_ID} --only-associated false" in text, text
    assert "RelationshipStatus Enabled" in text and "rerun" in text, text


def test_member_not_yet_enabled_inside_the_window_skips_too():
    members = dict(_enabled(MEMBERS), **{fake_account_id(4): "Created"})
    urteil, text = da.guardduty_mitglieder_urteil(ALL, _detector(timedelta(hours=23)), MEMBERS, members, NOW)
    assert urteil == "skip", text
    assert "…0004: Created" in text, text


def test_missing_members_after_the_window_fail_and_name_the_window():
    urteil, text = da.guardduty_mitglieder_urteil(ALL, _detector(timedelta(hours=24, minutes=1)), MEMBERS, {}, NOW)
    assert urteil == "fail", text
    assert "has passed" in text and "24-hour" in text, text
    assert "export" in text and "alerting" in text, text


def test_setting_other_than_all_never_skips():
    for setting in ("NONE", "NEW"):
        config = {"AutoEnableOrganizationMembers": setting}
        urteil, text = da.guardduty_mitglieder_urteil(config, _detector(timedelta(minutes=5)), MEMBERS, {}, NOW)
        assert urteil == "fail", (setting, text)
        assert f"AutoEnableOrganizationMembers = {setting}, not ALL" in text, text


def test_unreadable_organization_configuration_fails_with_its_code():
    config = {"Error": "BadRequestException"}
    urteil, text = da.guardduty_mitglieder_urteil(config, _detector(timedelta(minutes=5)), MEMBERS, {}, NOW)
    assert urteil == "fail", text
    assert "unreadable (BadRequestException)" in text, text


def test_unreadable_created_at_never_skips():
    for created in (None, "", "yesterday"):
        detector = {"DetectorId": DETECTOR_ID, "CreatedAt": created}
        urteil, text = da.guardduty_mitglieder_urteil(ALL, detector, MEMBERS, {}, NOW)
        assert urteil == "fail", (created, text)
        assert "CreatedAt" in text and "cannot be measured" in text, text


def test_messages_carry_no_full_account_id():
    for detector in (_detector(timedelta(minutes=5)), _detector(timedelta(days=2))):
        for config in (ALL, {"AutoEnableOrganizationMembers": "NONE"}):
            _, text = da.guardduty_mitglieder_urteil(config, detector, MEMBERS, {fake_account_id(2): "Removed"}, NOW)
            for account in MEMBERS:
                assert account not in text, text
            assert "…0002: Removed" in text and "…0003" in text, text


def test_created_at_parses_the_api_shape():
    assert da._zeitpunkt("2026-12-04T16:41:07.123Z") == datetime(2026, 12, 4, 16, 41, 7, 123000, tzinfo=timezone.utc)
    assert da._zeitpunkt("2026-12-04T16:41:07+00:00") == datetime(2026, 12, 4, 16, 41, 7, tzinfo=timezone.utc)
    assert da._zeitpunkt(None) is None
    assert da._zeitpunkt("not a time") is None
    assert da.GUARDDUTY_ENROLMENT_WINDOW == timedelta(hours=24)
