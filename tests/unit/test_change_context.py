"""Synthetic administrative change records only. No production approvals."""
import hashlib
import json

import pytest
from botocore.exceptions import ClientError
from siemsoar import aws

from evaluation.intel import changes
from evaluation.intel.investigation import review_reference
from tests.unit.test_correlation import BUCKET, _events, _ingest
from tools import soarctl


def test_approval_window_and_replayed_identity(store, monkeypatch, tmp_path, capsys):
    client = aws.client("s3")
    client.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    host = _events()[1]
    host.update(account=store.table.table_arn.split(":")[4], region=store.table.meta.client.meta.region_name)
    host["detail"]["data"].update(audit={"auid": "1001"}, dstuser="fixture")
    case, = _ingest(store, host)
    fields = {"change_id": "CHG-1", "instance_id": case["resource_id"], "rule_id": case["rule_id"],
              "actor_field": "data.audit.auid", "actor": "1001", "subject_field": "data.dstuser", "subject": "fixture",
              "start": "2026-10-06T10:00:00Z", "end": "2026-10-06T10:05:00Z"}
    monkeypatch.setattr(changes, "iso", lambda: fields["start"])
    with pytest.raises(ValueError):
        changes.register(store.table, fields, "test")
    monkeypatch.setattr(changes, "iso", lambda: "2026-10-06T09:55:00Z")
    path = tmp_path / "change.json"
    path.write_text(json.dumps(fields))
    assert soarctl.main(["register-change", str(path)]) == 0
    with pytest.raises(ClientError, match="ConditionalCheckFailed"):
        changes.register(store.table, fields, "test")
    report = tmp_path / "dossier.json"
    assert soarctl.main(["investigate", case["case_id"], "--verify-bucket", BUCKET, "--out", str(report)]) == 0
    context = json.loads(report.read_bytes())["change_context"]
    assert context["authorization"] == "unknown"
    assert context["deliveries"][0]["state"] == "match"
    review_reference(report, case, changes=context)
    assessment = tmp_path / "assessment.json"
    assessment.write_text(json.dumps({"activity": "unauthorized", "necessity": "required", "evidence_ref": "TEST",
                                      "investigation_sha256": hashlib.sha256(report.read_bytes()).hexdigest()}))
    assert soarctl.main(["decide", case["case_id"], "--gate", "approval", "--decision", "approve",
                         "--approver", "UTEST", "--reason", "fixture", "--investigation", str(report),
                         "--verify-bucket", BUCKET, "--assessment", str(assessment)]) == 1
    assert "--resolve-change" in capsys.readouterr().err
    assert changes.change_context(store.table, case, None, None)["deliveries"][0]["state"] == "unavailable"
    changes.register(store.table, dict(fields, change_id="CHG-2", actor="1002"), "test")
    ambiguous = changes.change_context(store.table, case, client, BUCKET)
    row = ambiguous["deliveries"][0]
    assert row["state"] == "ambiguous"
    assert [c["state"] for c in row["candidates"]] == ["match", "mismatch"]
    with pytest.raises(ValueError, match="change context"):
        review_reference(report, case, changes=ambiguous)
    case["origin"]["evidence"]["sha256"] = "0" * 64
    assert changes.change_context(store.table, case, client, BUCKET)["deliveries"][0]["state"] == "unavailable"


def test_missing_actor_is_never_the_target_account():
    row = dict(actor_field="data.audit.auid", actor="alice", subject_field="data.dstuser", subject="alice",
               change_id="test", recorded_at="", recorded_by="test", start="", end="", rule_id="100110")
    for value in [None, "unset", "4294967295", "-1"]:
        payload = {"data": {"dstuser": "alice", "audit": {"auid": value}}}
        assert changes._match(row, payload)["state"] == "partial"


def test_resolution_requires_all_matches_and_distinct_evidence():
    same = {"state": "match", "candidates": [{"state": "match", "change_id": "CHG-1"}]}
    mixed = {"state": "ambiguous", "candidates": [{"state": "match", "change_id": "CHG-2"},
                                                   {"state": "partial", "change_id": "CHG-3"}]}
    context = {"review": changes._review([same, same, mixed])}
    assert context["review"]["recommendation"] == "resolve_conflict"
    for resolved in ([], ["CHG-1"], ["CHG-1", "CHG-2", "CHG-2"], ["CHG-1", "CHG-3"]):
        with pytest.raises(ValueError, match="resolve-change"):
            changes.resolve_changes(context, resolved, "TEST")
    with pytest.raises(ValueError, match="independent"):
        changes.resolve_changes(context, ["CHG-1", "CHG-2"], "chg-2")
    resolution = changes.resolve_changes(context, ["CHG-2", "CHG-1"], "TEST")
    assert resolution["resolved_change_ids"] == ["CHG-1", "CHG-2"]
    assert changes.resolve_changes({}, [], "TEST") == {}
    assert changes._review([{"state": "partial", "candidates": []}])["recommendation"] == "unassessed"
