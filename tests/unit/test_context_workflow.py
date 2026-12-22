"""Offline workflow comparison. Fixtures are never field evidence."""
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from siemsoar.analysis import triage
from siemsoar.response.notifier import approval_email
from siemsoar.util import iso

from evaluation import ROOT
from evaluation.validation import notification_context
from tests import asl_runner
from tests.unit.test_correlation import _events
from tests.unit.test_triage import _client
from tests.unit.test_workflow import CFG, Lab, gates, start

PIN = "08e12417ad7e94bdcf90ecb47c023a49ab0c9868a2376d30af8bebfcd76697d3"


def test_context_workflow(store, versioned_evidence, sfn, monkeypatch):
    raw = (ROOT / "lab/context-trial.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    protocol = json.loads(raw)
    lab = Lab()
    client = _client(monkeypatch, {"Events": []})
    finding, host, network = _events()
    now = datetime.now(UTC)
    for offset, event in [(3, network), (2, host)]:
        event["detail"]["agent"]["name"] = lab.iid
        event["detail"]["timestamp"] = iso(now - timedelta(minutes=offset))
    finding["detail"]["resource"]["instanceDetails"]["instanceId"] = lab.iid
    finding["detail"]["service"]["eventLastSeen"] = iso(now - timedelta(minutes=1))
    observed = []
    cases = []
    for event, expected in zip([network, host, finding], protocol["expected"], strict=True):
        cid = start(store, event)
        expire = event is finding
        outcome, state, path = asl_runner.run(cid, CFG, gates("timeout" if expire else "acknowledge"))
        case = store.get_case(cid)
        cases.append({**case, "audit": store.list_audit(cid)})
        assert outcome == "Succeed", (case["source"], case.get("failure_cause"), path)
        assert "Preflight" not in path and case["status"] == ("EXPIRED" if expire else "ACKNOWLEDGED")
        assert path.index("Enrich") < path.index("NotifyApproval")
        snapshot = case["decision_trace"]["triage"]
        assert snapshot["input_quality"] == "eligible"
        assert snapshot["baseline"]["rows"] == [] and snapshot["baseline"]["anomaly"] == "unassessed"
        assert snapshot["necessity"] == "unassessed" and lab.sgs() == [lab.sg]
        assert triage.replay(snapshot, case["source"]) == "match"
        actual = {"source": case["source"], "recommendation": snapshot["recommendation"],
                  "recent": len(snapshot["history"]["rows"])}
        assert actual == expected
        assert actual["recommendation"] in approval_email(case, "approval")
        observed.append({**actual, "enrich": state["steps"]["enrich"]["out"], "available_action": case["response_plan"]["type"],
                         "linked_sources": sorted(r["source"] for r in snapshot["history"]["rows"]),
                         "terminal_status": case["status"]})
    assert client.lookup_events.call_count == 3
    summary = notification_context(cases)["by_source"]
    assert all(summary[c["source"]]["compared"] == 1 for c in cases)
    assert summary["guardduty"]["linked_sources"] == {"wazuh": 1, "suricata": 1}
    assert summary["guardduty"]["observed"] == [{"requested": "ec2_isolate", "available": "ec2_isolate",
                                                 "advice": "investigate_shared_peer", "cases": 1}]
    stale = [{**cases[0], "audit": []}, {**cases[0], "decision_trace": None}, {**cases[0], "notified_at": None}]
    group = notification_context(stale)["by_source"]["suricata"]
    assert group["excluded"] == {"unverified_trace": 1, "not_recorded": 1, "not_notified": 1}
    assert group["compared"] == 0 and group["cases"] == 3
    if path := os.environ.get("CONTEXT_TRIAL_REPORT"):
        with Path(path).open("x", encoding="utf8", newline="\n") as stream:
            json.dump({"scope": protocol["scope"], "started": now.isoformat(), "plan_sha256": PIN,
                       "logic_sha256": triage.LOGIC, "results": observed}, stream, indent=2)
            stream.write("\n")
