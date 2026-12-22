"""Advisory context must be bounded, causal and unable to change the selected response."""
import json
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from io import BytesIO
from unittest.mock import Mock

import pytest
from handlers import enrich
from siemsoar import aws
from siemsoar.analysis import asset_snapshot as snapshot
from siemsoar.util import iso

from evaluation import ROOT
from evaluation.monitoring.posture import projection, publish
from evaluation.monitoring.posture_probe import inventory_interval
from tests.unit.test_correlation import BUCKET
from tests.unit.test_triage import _client, _subject


def report_at(now):
    report = json.loads((ROOT / "lab/posture.json").read_bytes())
    report["interval_seconds"] = 3600
    report["sensor"]["syscollector_finished"] = (now - timedelta(minutes=3)).strftime("%Y/%m/%d %H:%M:%S")
    report["collected_at"] = (now - timedelta(minutes=2)).isoformat()
    report["sca"]["manager_end"] = (now - timedelta(minutes=4)).isoformat()
    return report


def test_interval_from_agent_config():
    config = '<wodle name="syscollector"><interval>1h</interval></wodle>'
    assert inventory_interval(config) == 3600
    assert inventory_interval(config * 2) is None
    assert inventory_interval("<!--" + config + "-->") is None
    assert inventory_interval(config.replace("1h", "bad")) is None


def test_untrusted_and_expired_observations():
    now, subject = datetime.now(UTC), "a" * 64
    row = projection(report_at(now), subject)
    client = Mock()

    def read(payload, event=now, checked=now, version="v1", uploaded=None):
        client.get_object.return_value = {"Body": BytesIO(json.dumps(payload).encode()), "VersionId": version,
                                          "LastModified": uploaded or now - timedelta(seconds=45)}
        return snapshot.read(client, BUCKET, subject, event.isoformat(), checked)

    assert read(row)["state"] == "prior_observation"
    for record, state in [(read(row, event=now - timedelta(hours=1)), "after_event"),
                          (read(row, checked=now + timedelta(hours=1)), "expired"),
                          (read(row, event=now + timedelta(seconds=1)), "future_event"),
                          (read(row, uploaded=now + timedelta(seconds=1)), "after_event"),
                          (read(row, version="null"), "unversioned"),
                          (read({"payload": "x" * 5000}), "oversized")]:
        assert record["state"] == state and "counts" not in record
    with pytest.raises(ValueError):
        read({**row, "subject": "b" * 64})
    with pytest.raises(ValueError):
        read({**row, "counts": {**row["counts"], "packages": True}})
    with pytest.raises(ValueError):
        projection({**report_at(now), "xml_sha256_matches": False}, subject)


def test_real_handler_snapshot_is_advisory(store, versioned_evidence, monkeypatch):
    _client(monkeypatch, {"Events": []})
    case, _, _, _ = _subject(store)
    subject = case["origin"]["entity"]["entity_hash"]
    client = aws.client("s3")
    now = datetime.now(UTC)
    cid = case["case_id"]
    event = {"case_id": cid}
    store.update_case(cid, event_time=iso(now), created_at=iso(now))
    before = enrich.handler(event)
    first = store.get_case(cid)["decision_trace"]
    assert first["asset_snapshot"]["state"] == "unavailable"
    receipt = publish(client, BUCKET, report_at(now), subject)
    later = iso(datetime.now(UTC))
    store.update_case(cid, event_time=later, created_at=later, response_plan=case["response_plan"])
    after = enrich.handler(event)
    decision = store.get_case(cid)["decision_trace"]
    observation = decision["asset_snapshot"]
    assert before == after and first["effective"] == decision["effective"]
    assert observation["state"] == "prior_observation"
    assert observation["sha256"] == receipt["sha256"] and observation["version_id"] == receipt["version_id"]
    assert "cases" not in observation and "checks" not in observation
    audit = [a for a in store.list_audit(cid) if a["action"] == "enriched"]
    assert any(a["detail"]["trace"]["asset_snapshot"] == observation for a in audit)
    saved = store.get_case(cid)
    assert snapshot.replay(client, BUCKET, saved) == "match"
    saved["decision_trace"]["asset_snapshot"]["counts"]["packages"] += 1
    assert snapshot.replay(client, BUCKET, saved) == "mismatch"
    changed = deepcopy(report_at(now))
    changed["vulnerabilities"] = {"state": "not_requested", "documents": None}
    assert projection(changed, subject)["counts"]["vulnerability_documents"] is None
    assert snapshot.capture(case, "sample", BUCKET, None)["state"] == "excluded"
