"""Local workflow with synthetic input, scripted decisions and moto storage."""
import json
from datetime import UTC, datetime, timedelta

from siemsoar import aws
from siemsoar.util import iso

from evaluation.evidence import auto_context
from tests import asl_runner
from tests.unit.test_correlation import BUCKET, _events
from tests.unit.test_triage import _client
from tests.unit.test_workflow import CFG, gates, start
from tools import soarctl


def test_prior_case_through_workflow_and_brief(store, sfn, versioned_evidence, monkeypatch, tmp_path):
    monkeypatch.setenv("RESPONSE_MODE", "assist_only")
    _client(monkeypatch, {"Events": []})
    _, host, network = _events()
    now = datetime.now(UTC) - timedelta(seconds=5)
    network["detail"]["agent"]["name"] = host["detail"]["agent"]["name"]
    for event, delay in ((network, 60), (host, 0)):
        event.update(account=store.table.table_arn.split(":")[4], region=aws.region())
        event["detail"]["timestamp"] = iso(now - timedelta(seconds=delay))
    other = start(store, network)
    assert asl_runner.run(other, CFG, gates("dismiss"))[0] == "Succeed"
    focus = start(store, host)
    assert asl_runner.run(focus, CFG, gates("acknowledge"))[0] == "Succeed"
    args = ["investigate", focus, "--brief", "--auto-context", "--verify-bucket", BUCKET, "--max-gap-seconds", "60",
            "--out"]
    path = tmp_path / "first.json"
    code = soarctl.main([*args, str(path)])
    result = json.loads(path.read_bytes())
    assert code == 0, result["context_search"]
    assert result["context_search"]["included"] == 1, result["context_search"]
    assert result["analyst"]["links"][0]["basis"] == ["same_resource", "same_peer"]
    assert result["analyst"]["authorization"] == "unknown"
    assert result["evidence_summary"]["observations"][0]["relative_microseconds"] == -60000000
    assert {c["status"] for c in result["cases"]} == {"ACKNOWLEDGED", "DISMISSED"}
    assert all(c["proposal"] == "none" for c in result["cases"])
    assert "model_selection" not in result
    origin = store.get_case(other)["origin"]
    origin["evidence"]["sha256"] = "0" * 64
    store.update_case(other, origin=origin)
    path = tmp_path / "mismatch.json"
    assert soarctl.main([*args, str(path)]) == 0
    result = json.loads(path.read_bytes())
    assert result["context_search"]["excluded"] == {"source_or_audit_mismatch": 1}
    assert result["analyst"]["links"] == []
    assert store.get_case(focus)["response_plan"]["type"] == "none"
    monkeypatch.setattr(auto_context.triage, "_history", lambda *args: {"state": "partial", "rows": [], "exclusions": {}})
    path = tmp_path / "partial.json"
    assert soarctl.main([*args, str(path), "--bedrock"]) == 2
    result = json.loads(path.read_bytes())
    assert result["context_search"]["state"] == "partial" and result["model_selection"]["state"] == "not_sent"


def test_never_mix_later_deliveries_into_prior_context():
    brief = {"state": "verified", "anchor": 1,
             "timeline": [{"event_time": f"2026-01-01T00:00:0{i}Z"} for i in range(3)],
             "links": [{"from": 1, "to": i} for i in (0, 2)]}
    auto_context.separate_later(brief)
    assert brief["links"] == [{"from": 1, "to": 0}]
    assert brief["later_links"] == [{"from": 1, "to": 2}]
