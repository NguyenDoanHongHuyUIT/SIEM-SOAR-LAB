"""Frozen proposal checks against synthetic Wazuh-shaped inputs, only under Moto."""
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

from siemsoar.decision.approval import DecisionRejected, apply_decision

from evaluation import ROOT
from evaluation.intel.investigation import review_reference
from tests import asl_runner
from tests.fixtures import events
from tests.unit.test_workflow import CFG, Lab, start
from tools import soarctl

PIN = "0396a94d2d58b797d39c89411d381723a62a29f458ff816ca1f0c64181141172"


def _observe(store, scenario, rule_id, index, tmp_path):
    lab = Lab({"siemsoar:protected": "true"} if scenario["protected"] else {})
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
           "registry": "retired"}

    def review(gate, data, token):
        assert gate == "approval" and data["case_id"] == cid
        case = store.get_case(cid)
        dossier = tmp_path / f"test-{index}.json"
        assert soarctl.main(["investigate", cid, "--verify-bucket", os.environ["EVIDENCE_BUCKET"],
                             "--out", str(dossier)]) == 0
        options = {}
        if scenario["id"] == "routine":
            ref = _check_administration(store, cid, dossier, tmp_path)
            options.update(detail={"investigation": ref}, reason="authorized fixture activity")
        plan = case["response_plan"]["type"]
        triage = case["decision_trace"]["triage"]
        assert json.loads(dossier.read_bytes())["cases"][0]["triage"] == triage
        row.update(recommendation=triage["recommendation"], proposed_plan=plan, requested_plan=case["origin"]["requested_plan"],
                   matches_expectation=plan == row["expected_plan"] if row["expected_plan"] is not None else None)
        try:
            apply_decision(store, cid, gate, "approve", actor="cli:UTEST", channel="cli")
        except DecisionRejected as err:
            assert "assessment" in str(err) or "no response plan" in str(err)
            row["rule_only_approval"] = False
        else:
            raise AssertionError("rule alone authorized containment")
        apply_decision(store, cid, gate, "acknowledge", actor="cli:UTEST", channel="cli", **options)

    asl_runner.run(cid, CFG, review)
    assert store.get_case(cid)["status"] == "ACKNOWLEDGED" and lab.sgs() == [lab.sg]
    if scenario["id"] == "routine":
        proof = tmp_path / "source.txt"
        assert soarctl.main(["explain", cid, "--evidence-file", str(proof)]) == 0
        proof.write_bytes(b"modified after decision")
        assert soarctl.main(["explain", cid, "--evidence-file", str(proof)]) == 2
    return row


def _check_administration(store, cid, dossier, tmp_path):
    proof = tmp_path / "source.txt"
    proof.write_bytes(b"synthetic operator record")
    path = tmp_path / "assessment.json"
    assessment = {"investigation_sha256": hashlib.sha256(dossier.read_bytes()).hexdigest(),
                  "evidence_sha256": hashlib.sha256(proof.read_bytes()).hexdigest(),
                  "evidence_ref": "fixture", "activity": "authorized", "necessity": "not_required"}
    before = store.get_case(cid)
    audit = store.list_audit(cid)

    def check(decision, **changes):
        path.write_text(json.dumps(dict(assessment, decision=decision, **changes)), encoding="utf8")
        return soarctl.main(["decide", cid, "--gate", "approval", "--decision", decision, "--check-only",
                             "--reason", "fixture assessment", "--investigation", str(dossier),
                             "--assessment", str(path), "--verify-bucket", os.environ["EVIDENCE_BUCKET"],
                             "--evidence-file", str(proof)])

    assert check("acknowledge") == 0
    assert check("approve") == 1
    assert check("approve", necessity="required") == 1
    assert check("approve", activity="unknown", necessity="required") == 1
    assert check("approve", activity="unauthorized", necessity="not_required") == 1
    required = {"activity": "unauthorized", "necessity": "required"}
    assert check("approve", **required) == 0
    assert check("approve_and_stop", **required) == 1
    assert check("approve_and_stop", **required, stop_necessity="required", stop_reason="fixture assessment") == 1
    assert check("approve_and_stop", **required, stop_necessity="required", stop_reason="distinct stop rationale") == 0
    proof.write_bytes(b"changed")
    assert check("approve", **required) == 1
    proof.write_bytes(b"")
    assert check("approve", **required) == 1
    assert store.get_case(cid) == before and store.list_audit(cid) == audit and store.has_open_token(cid, "approval")
    proof.write_bytes(b"synthetic operator record")
    assert check("acknowledge") == 0
    reference = review_reference(dossier, before, runs=soarctl._context_runs(store, before))
    reference["verified_opening"] = before["origin"]["evidence"]["sha256"]
    soarctl._check_assessment(path, proof, reference, "acknowledge", reference["verified_opening"])
    return reference


def test_synthetic_proposals(store, sfn, versioned_evidence, tmp_path):
    content = (ROOT / "lab/response-trials.json").read_bytes()
    assert hashlib.sha256(content).hexdigest() == PIN
    plan = json.loads(content)
    assert plan["scope"] == "synthetic_response_only"
    started = datetime.now(UTC)
    assert started > datetime.fromisoformat(plan["frozen_at"])
    rows = [_observe(store, s, plan["rule_id"], i, tmp_path) for i, s in enumerate(plan["cases"])]
    report = {"scope": plan["scope"], "started": started.isoformat(), "plan_sha256": PIN, "results": rows,
              "proposal_disagreements": [r["id"] for r in rows if r["matches_expectation"] is False],
              "unscored": [r["id"] for r in rows if r["matches_expectation"] is None]}
    if path := os.environ.get("SYNTHETIC_RESPONSE_REPORT"):
        with Path(path).open("x", encoding="utf8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    assert all(r["recommendation"] in {"review_only", "verify_sources"} for r in rows)
    assert all(r["rule_only_approval"] is plan["expected_rule_only_approval"] for r in rows)
    assert next(r for r in rows if r["id"] == "protected")["matches_expectation"]
