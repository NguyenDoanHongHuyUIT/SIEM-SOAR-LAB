"""Frozen proposal checks against synthetic Wazuh-shaped inputs, only under Moto."""
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

from siemsoar.decision.approval import DecisionRejected, apply_decision

from evaluation import ROOT
from evaluation.intel import changes
from tests import asl_runner
from tests.fixtures import events
from tests.unit.test_workflow import CFG, Lab, start
from tools import soarctl

PIN = "0396a94d2d58b797d39c89411d381723a62a29f458ff816ca1f0c64181141172"


def _observe(store, scenario, rule_id, index, tmp_path):
    lab = Lab({"siemsoar:protected": "true"} if scenario["protected"] else {})
    for n, actor in enumerate(scenario["registered_actors"]):
        changes.register(store.table, {
            "change_id": f"TEST-{index}-{n}", "instance_id": lab.iid, "rule_id": rule_id,
            "actor_field": "data.audit.auid", "actor": actor, "subject_field": "data.dstuser", "subject": "fixture",
            "start": "2026-10-06T09:59:00Z", "end": "2026-10-06T10:05:00Z",
        }, "synthetic")
    event = events.clone(events.WAZUH_FIM)
    event.update(account=store.table.table_arn.split(":")[4], region=store.table.meta.client.meta.region_name)
    detail = event["detail"]
    detail["agent"]["name"] = lab.iid
    detail.update(id=f"1759744800.{index}", full_log="synthetic response test", data={"dstuser": "fixture"})
    if scenario["observed_actor"] is not None:
        detail["data"]["audit"] = {"auid": scenario["observed_actor"]}
    detail["rule"] = {"id": rule_id, "level": 10, "description": "Synthetic change",
                      "groups": ["siemsoar_active", "resp_ec2_isolate", "siemsoar_rev_abc1234"]}
    cid = start(store, event)
    row = {"id": scenario["id"], "expected_plan": scenario["expected_plan"],
           "expected_context": scenario["expected_context"]}

    def review(gate, data, token):
        assert gate == "approval" and data["case_id"] == cid
        case = store.get_case(cid)
        dossier = tmp_path / f"test-{index}.json"
        assert soarctl.main(["investigate", cid, "--verify-bucket", os.environ["EVIDENCE_BUCKET"],
                             "--out", str(dossier)]) == 0
        context = json.loads(dossier.read_bytes())["change_context"]
        assert context["authorization"] == "unknown"
        delivery, = context["deliveries"]
        row["investigation_recommendation"] = context["review"]["recommendation"]
        plan = case["response_plan"]["type"]
        row.update(context=delivery["state"], proposed_plan=plan, requested_plan=case["origin"]["requested_plan"],
                   matches_expectation=plan == row["expected_plan"] if row["expected_plan"] is not None else None)
        try:
            apply_decision(store, cid, gate, "approve", actor="cli:UTEST", channel="cli")
        except DecisionRejected as err:
            assert "assessment" in str(err) or "no response plan" in str(err)
            row["rule_only_approval"] = False
        else:
            raise AssertionError("rule alone authorized containment")
        apply_decision(store, cid, gate, "acknowledge", actor="cli:UTEST", channel="cli")

    asl_runner.run(cid, CFG, review)
    assert store.get_case(cid)["status"] == "ACKNOWLEDGED" and lab.sgs() == [lab.sg]
    return row


def test_synthetic_proposals(store, sfn, versioned_evidence, tmp_path, monkeypatch):
    content = (ROOT / "lab/response-trials.json").read_bytes()
    assert hashlib.sha256(content).hexdigest() == PIN
    plan = json.loads(content)
    assert plan["scope"] == "synthetic_response_only"
    started = datetime.now(UTC)
    assert started > datetime.fromisoformat(plan["frozen_at"])
    # Simulated registration clock is independent of the actual experiment start.
    monkeypatch.setattr(changes, "iso", lambda: "2026-10-06T09:58:00Z")
    rows = [_observe(store, s, plan["rule_id"], i, tmp_path) for i, s in enumerate(plan["cases"])]
    report = {"scope": plan["scope"], "started": started.isoformat(), "plan_sha256": PIN, "results": rows,
              "proposal_disagreements": [r["id"] for r in rows if r["matches_expectation"] is False],
              "unscored": [r["id"] for r in rows if r["matches_expectation"] is None]}
    if path := os.environ.get("SYNTHETIC_RESPONSE_REPORT"):
        with Path(path).open("x", encoding="utf8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    assert next(r for r in rows if r["id"] == "routine")["investigation_recommendation"] == "review_only"
    assert next(r for r in rows if r["id"] == "overlapping")["investigation_recommendation"] == "resolve_conflict"
    assert all(r["context"] == r["expected_context"] for r in rows)
    assert all(r["rule_only_approval"] is plan["expected_rule_only_approval"] for r in rows)
    assert next(r for r in rows if r["id"] == "protected")["matches_expectation"]
