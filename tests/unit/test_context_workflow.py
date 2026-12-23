"""Offline workflow comparison. Fixtures are never field evidence."""
import hashlib
import json
import os
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

from handlers import enrich
from siemsoar import aws
from siemsoar.analysis import triage
from siemsoar.decision import playbooks
from siemsoar.response.notifier import approval_email
from siemsoar.util import iso

from evaluation import ROOT
from evaluation.evidence.correlation import evidence_reader
from evaluation.evidence.link_audit import audit_links
from evaluation.metrics.pipeline import pipeline_times
from evaluation.readiness import integrity
from evaluation.validation import notification_context
from tests import asl_runner
from tests.unit.test_correlation import BUCKET, _events
from tests.unit.test_triage import _client
from tests.unit.test_workflow import CFG, Lab, gates, start

PIN = "5e86940104320fc5fcd231f29a996596b4de5858f1be75baff2d5cb07f45429b"


PAIR_PIN = "7571216159ea940041ea235e11bbc2ed75f0112eb5ae749acdd61b428053b89d"


def _paired(store, cid, conditions, monkeypatch):
    opening = store.get_case(cid)
    arms = {}
    for name in conditions:
        sink = Mock(table=store.table)
        with monkeypatch.context() as patch:
            patch.setattr(enrich, "load", lambda event, sink=sink: (sink, deepcopy(opening)))
            if name in ("history_unavailable", "both_unavailable"):
                patch.setattr(triage, "_history", Mock(side_effect=OSError))
            if name in ("cloudtrail_unavailable", "both_unavailable"):
                patch.setattr(triage, "_trail", Mock(side_effect=OSError))
            result = enrich.handler({"op": "enrich", "workflow_sha256": playbooks.revision(),
                                     "state": {"case_id": cid, "config": CFG}})
        snapshot = sink.update_case.call_args.kwargs["decision_trace"]["triage"]
        assert triage.replay(snapshot, opening["source"]) == "match"
        assert snapshot["input_quality"] == "eligible"
        assert snapshot["history"]["state"] == ("unavailable" if name in ("history_unavailable", "both_unavailable") else "read")
        assert snapshot["cloudtrail"]["state"] == ("unavailable" if name in ("cloudtrail_unavailable", "both_unavailable") else "read")
        arms[name] = {"advice": snapshot["recommendation"], "plan": result["plan_type"], "params": result["plan_params"]}
    assert store.get_case(cid) == opening
    for name, arm in arms.items():
        assert arm["advice"] == ("review_only" if name == "recorded_history" else "verify_sources")
    return arms


def test_context_workflow(store, versioned_evidence, sfn, monkeypatch):
    raw = (ROOT / "lab/context-trial-v2.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    protocol = json.loads(raw)
    pair_raw = (ROOT / "lab/context-pairs-plan-v2.json").read_bytes()
    assert hashlib.sha256(pair_raw).hexdigest() == PAIR_PIN
    design = json.loads(pair_raw)
    assert design["base_protocol_sha256"] == PIN
    paired = []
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
        before = client.lookup_events.call_count
        arms = _paired(store, cid, design["conditions"], monkeypatch)
        assert client.lookup_events.call_count - before == 2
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
        assert client.lookup_events.call_count - before == 3
        assert arms["recorded_history"]["advice"] == actual["recommendation"]
        for arm in arms.values():
            params = arm.pop("params")
            assert (arm["plan"], params) == (case["response_plan"]["type"], case["response_plan"]["params"])
        paired.append({"source": case["source"], "conditions": arms, "targets_equal": True})
        assert actual["recommendation"] in approval_email(case, "approval")
        observed.append({**actual, "enrich": state["steps"]["enrich"]["out"], "available_action": case["response_plan"]["type"],
                         "linked_sources": sorted(r["source"] for r in snapshot["history"]["rows"]),
                         "terminal_status": case["status"]})
    if path := os.environ.get("CONTEXT_PAIRS_REPORT"):
        with Path(path).open("x", encoding="utf8", newline="\n") as stream:
            json.dump({"scope": design["scope"], "started": now.isoformat(), "plan_sha256": PAIR_PIN,
                       "logic_sha256": triage.LOGIC, "pairs": paired}, stream, indent=2)
            stream.write("\n")
    summary = notification_context(cases)["by_source"]
    assert all(summary[c["source"]]["compared"] == 1 for c in cases)
    assert summary["guardduty"]["linked_sources"] == {"wazuh": 1, "suricata": 1}
    assert summary["guardduty"]["observed"] == [{"requested": "ec2_isolate", "available": "ec2_isolate",
                                                 "advice": "review_only", "cases": 1}]
    receipts = integrity(cases, aws.client("s3"), BUCKET)
    timings = pipeline_times(cases, [], receipts, set(), datetime.now(UTC))
    assert not timings["excluded"], timings
    assert {r["source"] for r in timings["rows"] if r["scope"] == "verified_opening"} == {
        "wazuh", "suricata", "guardduty"}
    verify = evidence_reader(aws.client("s3"), BUCKET)
    report = notification_context(cases, verify=verify)["link_audit"]
    assert report["link_states"] == {"match": 3}, report
    assert all(link["peer_comparison"] == "same" for link in report["links"])
    assert "link_audit" not in notification_context(cases)
    stale = [{**cases[0], "audit": []}, {**cases[0], "decision_trace": None}, {**cases[0], "notified_at": None}]
    group = notification_context(stale)["by_source"]["suricata"]
    assert group["excluded"] == {"unverified_trace": 1, "not_recorded": 1, "not_notified": 1}
    assert group["compared"] == 0 and group["cases"] == 3
    if path := os.environ.get("CONTEXT_TRIAL_REPORT"):
        with Path(path).open("x", encoding="utf8", newline="\n") as stream:
            json.dump({"scope": protocol["scope"], "started": now.isoformat(), "plan_sha256": PIN,
                       "logic_sha256": triage.LOGIC, "results": observed}, stream, indent=2)
            stream.write("\n")

    history = cases[-1]["decision_trace"]["triage"]["history"]["rows"]
    history[0]["same_peer"] = False
    history.pop()

    def check(reader=verify):
        return audit_links(cases, [cases[-1]], reader)

    assert check()["link_states"] == {"record_mismatch": 1, "not_recorded": 1}
    history.append(history[0])
    assert check()["link_states"]["duplicate_record"] == 1
    history.pop()
    assert check(lambda origin, time: "unversioned")["anchor_states"] == {"unversioned": 1}
    assert check(lambda origin, time: verify(origin, time) if origin["source"] == "guardduty"
                 else "unversioned")["link_states"] == {"unverified_prior": 1}
    cases[-1]["decision_trace"]["triage"]["window"]["start"] = "changed"
    assert check()["anchor_states"] == {"window_mismatch": 1}


def test_no_notifications_never_reads_raw_evidence():
    def forbidden(*args):
        raise AssertionError("unexpected evidence read")

    result = notification_context([], verify=forbidden)
    assert result["link_audit"]["state"] == "no_eligible_notifications"
