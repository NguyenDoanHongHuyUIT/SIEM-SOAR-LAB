import hashlib
import json
from unittest.mock import Mock

import pytest

from evaluation import ROOT
from evaluation.brief_comparison import run, scenario
from evaluation.evidence.brief_summary import summarize
from evaluation.intel.bedrock_brief import PROMPT, project, select
from evaluation.monitoring.field_probe import count_rows


@pytest.mark.parametrize("condition", ["unverified", "empty", "overflow", "source", "forged", "invalid_index", "duplicate"])
def test_no_api_call_on_unreliable_links(condition):
    brief = scenario("r" * 25 if condition == "overflow" else "rP")
    if condition == "unverified":
        brief["state"] = "unverified"
    elif condition == "empty":
        brief["links"] = []
    elif condition == "source":
        brief["timeline"][1]["source"] = "other"
    elif condition == "forged":
        brief["links"][0]["basis"].append("same_peer")
    elif condition == "invalid_index":
        brief["links"][0]["to"] = -1
    elif condition == "duplicate":
        brief["links"].append(brief["links"][0])
    client = Mock()
    assert select(brief, client)["state"] == "not_sent"
    client.converse.assert_not_called()


def test_recorded_input_digests_and_scoring_without_invocation():
    saved = json.loads((ROOT / "lab/brief-comparison.json").read_bytes())
    responses = iter(saved["trials"])

    def replay(brief):
        response = next(responses)["response"]
        text = PROMPT + "\n" + json.dumps(project(brief), separators=(",", ":"))
        assert hashlib.sha256(text.encode()).hexdigest() == response["input_sha256"]
        return response

    assert run(replay) == saved


def test_summary_does_not_fallback_to_model_or_invent_references():
    brief = scenario("rP")
    assert summarize(brief, {"state": "abstained"})["observations"] == []
    assert summarize(brief, {"state": "selected", "citations": ["/analyst/links/3"]})["state"] == "invalid_citation"
    for i, row in enumerate(brief["timeline"]):
        row.update(citation=f"/group/timeline/{i}", identity=f"/identity_context/observations/{i}", rule_id=str(i))
    assert summarize(brief)["observations"][0]["citation"] == "/analyst/links/1"
    item = summarize(brief, {"state": "selected", "citations": ["/analyst/links/0"]})["observations"][0]
    assert item["relative_microseconds"] == 1000000 and item["events"][1]["rule_id"] == "1"


def test_only_exact_flow_and_command_count():
    row = {"timestamp": "1970-01-01T00:00:01.000000+0000", "event_type": "tls", "src_port": 49387, "dest_port": 443,
           "src_ip": "192.0.2.10", "flow_id": 123, "tls": {"sni": "aws.amazon.com"}}
    events = [row, row, dict(row, flow_id=124, src_ip="192.0.2.11"), dict(row, flow_id=125, tls={"sni": "other"}),
              dict(row, flow_id=126, src_port=49388), dict(row, flow_id=127, timestamp="1970-01-01T00:00:02Z")]
    result = count_rows(map(json.dumps, events), 0, 2, address="192.0.2.10")
    assert result == {"tls": 5, "matching_tls": 1, "control_tls": 1}
    alert = {"timestamp": row["timestamp"], "agent": {"name": "sensor"}, "predecoder": {"program_name": "sudo"},
             "rule": {"groups": ["sudo"]}, "full_log": "COMMAND=/usr/bin/curl --local-port 49387 https://aws.amazon.com/"}
    result = count_rows(map(json.dumps, [alert, dict(alert, agent={"name": "other"})]), 0, 2, sensor="sensor")
    assert result == {"sensor_alerts": 1, "matching_sudo": 1, "in_forwarding_group": 0}
