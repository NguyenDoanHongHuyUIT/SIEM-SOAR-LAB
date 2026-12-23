import json
from unittest.mock import Mock

import pytest
from handlers import enrich

from evaluation.brief_comparison import scenario
from evaluation.evidence import analyst
from evaluation.intel import bedrock_brief
from tests.unit.test_correlation import BUCKET, _events, _ingest
from tools import soarctl


def test_replayed_brief_and_independent_drift(store, versioned_evidence, monkeypatch, tmp_path):
    monkeypatch.setenv("RESPONSE_MODE", "assist_only")
    host, network = _ingest(store, *_events()[1:])
    for case in (host, network):
        enrich.handler({"case_id": case["case_id"], "config": {"dry_run": False}})
    path = tmp_path / "brief.json"
    args = ["investigate", host["case_id"], "--include-case", network["case_id"], "--reason", "test",
            "--verify-bucket", BUCKET, "--max-gap-seconds", "3600", "--brief", "--out"]
    code = soarctl.main([*args, str(path)])
    dossier = json.loads(path.read_bytes())
    brief = dossier["analyst"]
    summary = dossier["evidence_summary"]["observations"]
    assert summary[0]["citation"] == "/analyst/links/0"
    assert summary[0]["events"][0]["rule_id"] == host["rule_id"]
    assert bedrock_brief.project(brief)[0]["basis"] == ["same_resource", "same_peer"]
    assert code == 0, brief
    assert brief["state"] == "verified" and len(brief["timeline"]) == 2
    assert brief["links"][0]["basis"] == ["same_resource", "same_peer"]
    assert brief["authorization"] == "unknown" and brief["necessity"] == "unassessed"
    store.update_case(host["case_id"], decision_trace={"version": 2, "effective": "none"})
    path = tmp_path / "drift.json"
    assert soarctl.main([*args, str(path)]) == 2
    assert json.loads(path.read_bytes())["analyst"]["links"] == []


def test_api_is_extractive_and_limited_to_projected_fields():
    client = Mock()
    brief = scenario("r")
    brief["timeline"][0]["rule_id"] = "private"
    assert bedrock_brief.select(dict(brief, state="unverified"), client)["state"] == "not_sent"
    client.converse.assert_not_called()
    client.converse.return_value = {"stopReason": "end_turn", "output": {"message": {"content": [{"text": "[1]"}]}}}
    result = bedrock_brief.select(brief, client)
    assert result["citations"] == ["/analyst/links/0"]
    assert "private" not in json.dumps(client.converse.call_args.kwargs)
    client.converse.return_value["stopReason"] = "max_tokens"
    assert bedrock_brief.select(brief, client)["state"] == "invalid_response"


@pytest.mark.parametrize("flag", ["sample", "dry_run", "run_id"])
def test_flagged_cases_cannot_support_links(flag):
    assert analyst.check_case({"sample": False, "dry_run": False, flag: True}, BUCKET) == "excluded_mode"


def test_predeclared_trials():
    from evaluation.analyst_trials import run

    report = run()
    assert not report["failed_associations"] and not report["failed_validations"]
    assert report["field_accuracy"] is None and report["model_accuracy"] is None
