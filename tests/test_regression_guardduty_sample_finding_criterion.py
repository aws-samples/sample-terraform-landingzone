"""regression: PROBE-GD-01's sample findings are listed with criteria GuardDuty accepts.

`service.additionalInfo.sample` is GuardDuty's marker on a sample finding,
but it is NOT an attribute `ListFindings` accepts in `FindingCriteria`: the
shipped API model names `service.additionalInfo.threatListName`,
`service.archived`, `type`, ... and the service answers a criterion outside
that list with BadRequestException ("the parameter findingCriteria has an
invalid value"). Two places sent it — the probe's own cleanup
(tests/live/probes/test_probe_guardduty_export.py cleanup_sample_findings)
and the teardown reader (tools/live/assert_probe_teardown.py read_guardduty)
— so the archive step failed and the reader ended FAIL-CLOSED (UNREADABLE).

Both now list by `type` and read the sample marker from each finding record
(`Service.AdditionalInfo`), so a REAL finding of the same type is neither
archived nor reported as the probe's. The accepted attributes are read from
the botocore model on this host, not spelt here; the probe's client is a fake
object, the reader runs against a stand-in `aws` on PATH (the shape
tests/test_d03_dx_proposal_nameless.py uses). No credential, no AWS call, no
`live` marker; no twelve-digit literal lives here (tools/exposure-guard.sh).
"""

import importlib
import importlib.util
import json
import os
import re
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[1]
PROBES = REPO / "tests" / "live" / "probes"
sys.path.insert(0, str(PROBES))
pytest.importorskip("botocore")

import botocore.session  # noqa: E402

import _probe_fake as fk  # noqa: E402

gd = importlib.import_module("test_probe_guardduty_export")

DETECTOR = "0123456789abcdef0123456789abcdef"
REGION = "eu-central-1"
OTHER_TYPE = "Recon:IAMUser/MaliciousIPCaller"
REJECTION = (
    "The request was rejected because the parameter findingCriteria has an "
    "invalid value. Additional error details: Type: InvalidInputException"
)


def _list_findings_criteria():
    """The attributes the shipped GuardDuty model documents for `FindingCriteria`."""
    model = botocore.session.get_session().get_service_model("guardduty")
    doc = model.operation_model("ListFindings").input_shape.members["FindingCriteria"].documentation
    names = set(re.findall(r"<li>\s*<p>([A-Za-z0-9.]+)</p>", doc))
    assert {"type", "service.archived"} <= names, f"the model's criterion list was not read: {sorted(names)}"
    return names


VALID = _list_findings_criteria()


def _api_finding(fid, finding_type, sample, archived):
    """One finding as GetFindings returns it (the model's capitalised keys)."""
    service = {"Archived": archived, "DetectorId": DETECTOR}
    if sample:
        service["AdditionalInfo"] = {"Value": json.dumps({"sample": True}), "Type": "default"}
    return {
        "Id": fid,
        "Type": finding_type,
        "AccountId": fk.fake_account_id(2),
        "Region": REGION,
        "Service": service,
    }


FINDINGS = [
    _api_finding("sample-open", gd.SAMPLE_FINDING_TYPE, sample=True, archived=False),
    _api_finding("sample-archived", gd.SAMPLE_FINDING_TYPE, sample=True, archived=True),
    _api_finding("real-same-type", gd.SAMPLE_FINDING_TYPE, sample=False, archived=False),
    _api_finding("sample-other-type", OTHER_TYPE, sample=True, archived=False),
]


def _matches(finding, criterion):
    for attribute, condition in criterion.items():
        wanted = condition["Eq"]
        if attribute == "type":
            actual = finding["Type"]
        elif attribute == "service.archived":
            actual = str(finding["Service"]["Archived"]).lower()
        else:
            raise NotImplementedError(f"the stand-in does not evaluate {attribute}")
        if actual not in wanted:
            return False
    return True


# --- the probe's own cleanup: a fake boto3 GuardDuty client ---------------------

class FakeGuardDuty:
    def __init__(self, findings):
        self.findings = findings
        self.criteria = []
        self.archived = []

    def get_paginator(self, operation):
        return fk.FakePaginator(getattr(self, operation))

    def list_findings(self, DetectorId, FindingCriteria, **_):
        criterion = FindingCriteria["Criterion"]
        self.criteria.append(criterion)
        if set(criterion) - VALID:
            raise fk.client_error("BadRequestException", REJECTION, "ListFindings")
        return {"FindingIds": [f["Id"] for f in self.findings if _matches(f, criterion)]}

    def get_findings(self, DetectorId, FindingIds, **_):
        assert len(FindingIds) <= 50, "GetFindings takes at most 50 ids"
        return {"Findings": [f for f in self.findings if f["Id"] in FindingIds]}

    def archive_findings(self, DetectorId, FindingIds):
        self.archived.extend(FindingIds)
        return {}


def test_regression_probe_cleanup_archives_only_the_sample_findings_of_its_type():
    client = FakeGuardDuty(FINDINGS)

    errors = gd.cleanup_sample_findings(client, DETECTOR, s3=None, bucket="unused", own_keys=())

    assert errors == [], errors
    assert client.criteria, "no ListFindings call was made"
    for criterion in client.criteria:
        assert set(criterion) <= VALID, f"criterion {sorted(criterion)} is not accepted by ListFindings"
    assert client.archived == ["sample-open"], client.archived


def test_a_sample_finding_is_told_from_a_real_one_by_the_record_not_the_criterion():
    assert gd.is_sample_finding(FINDINGS[0], gd.SAMPLE_FINDING_TYPE)
    assert gd.is_sample_finding(FINDINGS[1], gd.SAMPLE_FINDING_TYPE)
    assert not gd.is_sample_finding(FINDINGS[2], gd.SAMPLE_FINDING_TYPE)
    assert not gd.is_sample_finding(FINDINGS[3], gd.SAMPLE_FINDING_TYPE)
    assert not gd.is_sample_finding({"Id": "bare"}, gd.SAMPLE_FINDING_TYPE)


# --- the teardown reader: a stand-in `aws` on PATH ------------------------------

STANDIN = textwrap.dedent(
    """\
    #!{python}
    import json, os, sys
    argv = sys.argv[1:]
    with open(os.environ["STANDIN_LOG"], "a") as log:
        log.write(" ".join(argv) + "\\n")
    world = json.load(open(os.environ["STANDIN_WORLD"]))
    def flag(name):
        return argv[argv.index(name) + 1]
    def fail(operation, code, message):
        sys.stderr.write(f"An error occurred ({{code}}) when calling the {{operation}} operation: {{message}}\\n")
        sys.exit(254)
    op = " ".join(argv[:2])
    if op == "guardduty list-detectors":
        print(json.dumps({{"DetectorIds": [world["detector"]]}}))
    elif op == "guardduty list-publishing-destinations":
        print(json.dumps({{"Destinations": []}}))
    elif op == "guardduty list-findings":
        criterion = json.loads(flag("--finding-criteria"))["Criterion"]
        if set(criterion) - set(world["valid"]):
            fail("ListFindings", "BadRequestException", world["rejection"])
        ids = []
        for finding in world["findings"]:
            ok = True
            for attribute, condition in criterion.items():
                if attribute == "type":
                    actual = finding["Type"]
                elif attribute == "service.archived":
                    actual = str(finding["Service"]["Archived"]).lower()
                else:
                    fail("ListFindings", "StandInLimit", f"the stand-in does not evaluate {{attribute}}")
                ok = ok and actual in condition["Eq"]
            if ok:
                ids.append(finding["Id"])
        print(json.dumps({{"FindingIds": ids}}))
    elif op == "guardduty get-findings":
        start = argv.index("--finding-ids") + 1
        ids = []
        for value in argv[start:]:
            if value.startswith("--"):
                break
            ids.append(value)
        if len(ids) > 50:
            fail("GetFindings", "BadRequestException", "FindingIds holds more than 50 members")
        print(json.dumps({{"Findings": [f for f in world["findings"] if f["Id"] in ids]}}))
    else:
        print("{{}}")
    """
)


def _load_teardown_reader():
    spec = importlib.util.spec_from_file_location(
        "assert_probe_teardown", REPO / "tools" / "live" / "assert_probe_teardown.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def standin(tmp_path, monkeypatch):
    """A stand-in `aws` first on PATH; its calls land in `log`."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "aws"
    script.write_text(STANDIN.format(python=sys.executable))
    script.chmod(0o755)
    log = tmp_path / "aws-calls.log"
    log.write_text("")
    world = tmp_path / "world.json"
    world.write_text(json.dumps({
        "detector": DETECTOR, "valid": sorted(VALID), "rejection": REJECTION, "findings": FINDINGS,
    }))
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("STANDIN_LOG", str(log))
    monkeypatch.setenv("STANDIN_WORLD", str(world))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    return SimpleNamespace(log=log)


def test_regression_teardown_reader_lists_sample_findings_with_an_accepted_criterion(standin, monkeypatch, capsys):
    reader = _load_teardown_reader()
    monkeypatch.setattr(gd, "_consumers_in_audit", lambda: True)
    facts = reader.probe_facts()
    ctx = SimpleNamespace(region=REGION, gd=None, gd_error=None, gd_absent=None)

    reader.read_guardduty(facts, ctx, gd.AUDIT_NAME, None)

    out, err = capsys.readouterr()
    lines = [line for line in (out + err).splitlines() if "guardduty_sample_finding" in line]
    assert reader.COUNTS["UNREADABLE"] == 0, lines
    sent = [line for line in standin.log.read_text().splitlines() if line.startswith("guardduty list-findings")]
    assert sent, standin.log.read_text()
    for line in sent:
        criterion = json.loads(line.split("--finding-criteria ", 1)[1].rsplit(" --region", 1)[0])["Criterion"]
        assert set(criterion) <= VALID, f"criterion {sorted(criterion)} is not accepted by ListFindings"
        assert criterion["type"]["Eq"] == [gd.SAMPLE_FINDING_TYPE]
    leftover = [line for line in lines if ": LEFTOVER" in line]
    residue = [line for line in lines if ": RESIDUE" in line]
    assert len(leftover) == 1 and "sample-open" in leftover[0], lines
    assert len(residue) == 1 and "sample-archived" in residue[0], lines
    for line in leftover + residue:
        assert "real-same-type" not in line.split(" other object(s) ")[0], line
        assert "sample-other-type" not in line, line
    assert reader.COUNTS["LEFTOVER"] == 1 and reader.COUNTS["RESIDUE"] == 1, dict(reader.COUNTS)
