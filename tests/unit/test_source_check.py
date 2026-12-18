import hashlib
import json
from io import BytesIO
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from evaluation import activity
from evaluation.dashboard import render_dashboard
from evaluation.evaluate import compute_metrics
from evaluation.evidence.source_check import reader
from evaluation.monitoring import operations

CASE = {"case_id": "C", "status": "NEW", "source": "wazuh", "source_id": "id", "raw_ref": "raw/x",
        "rule_id": "100110", "title": "Stored <title>", "audit": [
            {"ts": "2026-01-01T00:00:01Z", "action": "vendor:日本語 <test>"}]}
RAW = json.dumps({"id": "id", "rule": {"id": 100110, "description": "Original <EN> & 日本語"},
                  "full_log": "private-log"}).encode()


def test_single_projection_across_feed_row_and_dialog():
    client = Mock()
    client.get_object.return_value = {"Body": BytesIO(RAW), "VersionId": "v1"}
    case = {**CASE, "origin": {"evidence": {"version_id": "v1", "sha256": hashlib.sha256(RAW).hexdigest()}}}
    check = reader(client, "test")
    check([case])
    check([case])
    client.get_object.assert_called_once_with(Bucket="test", Key="raw/x", VersionId="v1")
    assert case["source_check"]["state"] == "title_mismatch" and case["source_check"]["digest_verified"]
    page = render_dashboard(compute_metrics([case], []))
    assert page.count("Original &lt;EN&gt; &amp; 日本語") >= 3
    assert page.count("vendor:日本語 &lt;test&gt;") == 2
    assert "Stored &lt;title&gt;" in page and "private-log" not in page and "Tạo tài khoản người dùng" not in page


@pytest.mark.parametrize("change,state", [
    ({"source_id": "other"}, "reference_mismatch"), ({"rule_id": "other"}, "reference_mismatch"),
    ({"origin": {"evidence": {"sha256": "bad"}}}, "digest_mismatch"),
    ({"raw_ref": "private/x"}, None),
])
def test_no_title_from_unrelated_evidence(change, state):
    client = Mock()
    client.get_object.return_value = {"Body": BytesIO(RAW)}
    case = {**CASE, **change}
    reader(client, "test")([case])
    assert case.get("source_check", {}).get("state") == state
    assert activity.title(case) == CASE["title"]


def test_latest_finding_cannot_replace_title_from_an_earlier_occurrence():
    case = {**CASE, "source": "guardduty", "extra": {"last_seen": "earlier"}}
    client = Mock()
    data = {"id": "id", "type": "100110", "title": "Other", "service": {"eventLastSeen": "later"}}
    client.get_object.return_value = {"Body": BytesIO(json.dumps(data).encode())}
    reader(client, "test")([case])
    assert case["source_check"]["time_mismatch"]
    assert activity.title(case) == CASE["title"]


def test_denied_probe_and_evidence_do_not_disclose_or_fabricate(monkeypatch):
    client = Mock()
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "private"}}, "read")
    client.get_object.side_effect = client.list_detectors.side_effect = error
    case = {**CASE, "title": None}
    reader(client, "test")([case])
    assert activity.title(case) == "rule_id · 100110"
    monkeypatch.setattr(operations, "PROBES", {"guardduty": operations.PROBES["guardduty"]})
    assert operations.collect({"guardduty": client}, "test")["services"]["guardduty"] == ("na", "Thiếu quyền đọc")


@pytest.mark.parametrize("returned", [None, "null", "v2"])
def test_wrong_version_excluded_even_with_matching_digest(returned):
    from evaluation.evidence.correlation import evidence_reader

    client = Mock()
    ref = {"key": "raw/x", "version_id": "v1", "sha256": hashlib.sha256(RAW).hexdigest()}
    origin = {"evidence": ref, "source": CASE["source"]}
    case = {**CASE, "origin": origin}
    streams = [BytesIO(RAW), BytesIO(RAW)]
    client.get_object.side_effect = [{"Body": stream, "VersionId": returned} for stream in streams]
    reader(client, "test")([case])
    assert case["source_check"] == {"state": "version_mismatch"}
    assert evidence_reader(client, "test")(origin, None) == "version_mismatch"
    assert all(stream.closed for stream in streams)
