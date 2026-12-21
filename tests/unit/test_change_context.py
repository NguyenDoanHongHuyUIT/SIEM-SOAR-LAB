"""Synthetic administrative change records only. No production approvals."""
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
