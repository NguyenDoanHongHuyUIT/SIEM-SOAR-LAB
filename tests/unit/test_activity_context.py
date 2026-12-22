"""Synthetic context and analyst review contracts, with no operational decisions."""
import json
from copy import deepcopy

import pytest
from siemsoar.decision import review
from siemsoar.detection.entities import fingerprint

from evaluation.intel.activity_context import activity_context
from evaluation.intel.investigation import investigate, review_reference
from tests.unit.test_correlation import _events, _ingest
from tools.soarctl import _context_runs, _unique_fields


def _trial(case, rid="run-first"):
    plan = {"run_id": rid, "scenario": "provision", "kind": "test", "malicious": False,
            "expect": [{"source": case["source"], "rule_id": case["rule_id"]}]}
    return {**plan, "target": case["resource_id"], "started_at": "2026-10-06T09:59:59Z",
            "ended_at": "2026-10-06T10:00:00Z", "settle_seconds": 120,
            "predeclared": {**deepcopy(plan), "recorded_at": "2026-10-06T09:59:58Z"},
            "siem_alerts": [{"rule_id": case["rule_id"], "timestamp": "2026-10-06T17:00:00+07:00"}]}


def test_all_candidates_preserved_and_stale_context_rejected(store, tmp_path):
    case, = _ingest(store, _events()[1])
    first = _trial(case)
    second = _trial(case, "run-second")
    second.pop("siem_alerts")
    second["execution_error"] = "private details"
    for run in [first, second]:
        plan = run["predeclared"]
        pk = "RUN#" + run["run_id"]
        store.table.put_item(Item={**plan, "pk": pk, "sk": "EXPECTATION"})
        store.put_run({k: v for k, v in run.items() if k != "predeclared"})
    runs = _context_runs(store, case)
    snapshot = investigate([case], case["case_id"], runs=runs)
    context = snapshot["activity_context"]
    assert context["authorization"] == "unknown" and context["necessity"] == "unassessed"
    assert "private details" not in json.dumps(context)
    row, = context["deliveries"]
    assert row["state"] == "ambiguous"
    assert [x["siem_timestamp_match"] for x in row["candidates"]] == [True, None]
    assert row["candidates"][1]["execution_error"]
    path = tmp_path / "dossier.json"
    path.write_text(json.dumps(snapshot))
    review_reference(path, case, runs=list(reversed(runs)))
    with pytest.raises(ValueError, match="activity context"):
        review_reference(path, case, runs=[first])


def test_context_does_not_infer_authorization_or_join_unrelated_delivery(store):
    case, = _ingest(store, _events()[1])
    run = _trial(case)
    late = deepcopy(run)
    late["predeclared"]["recorded_at"] = "2026-10-06T10:00:01Z"
    changed = deepcopy(run)
    changed["expect"][0]["rule_id"] = "other"
    other = dict(run, target="i-ffffffff")
    unrelated = [other, late, changed, dict(run, settle_seconds=-1), dict(run, sample=True)]
    assert activity_context(case, unrelated)["deliveries"][0]["state"] == "no_overlap"
    assert activity_context(case, None)["deliveries"][0]["state"] == "unavailable"
    case["origin"]["entity"]["run_hash"] = fingerprint("run", run["run_id"])
    assert activity_context(case, [_trial(case, "different")])["deliveries"][0]["state"] == "no_overlap"
    merged = deepcopy(case["origin"])
    merged["entity"]["entity_hash"] = "f" * 64
    case["audit"].append({"action": "alert_deduplicated", "detail": {"event_time": case["event_time"], "origin": merged}})
    context = activity_context(case, [run])
    assert [r["state"] for r in context["deliveries"]] == ["overlap", "unavailable"]
    assert context["authorization"] == "unknown"


def test_neither_policy_nor_unbound_assessment_can_authorize_containment():
    digest = "a" * 64
    assessment = {"investigation_sha256": digest, "activity": "unauthorized",
                  "necessity": "required", "evidence_ref": "TEST-001"}
    proof = "b" * 64
    assert review.assessment_state(assessment, digest, "approve", proof) == "invalid_fields"
    assessment.update(decision="approve", evidence_sha256=proof)
    assert review.assessment_state(assessment, digest, "approve", proof) == "supports_containment"
    for change in [{"activity": "authorized"}, {"activity": "unknown"}, {"necessity": "unassessed"},
                   {"necessity": "not_required"}, {"evidence_ref": ""}, {"evidence_ref": "line\nbreak"},
                   {"investigation_sha256": "b" * 64}, {"note": "untrusted"}]:
        assert review.assessment_state({**assessment, **change}, digest, "approve", proof) != "supports_containment"
    with pytest.raises(ValueError, match="duplicate"):
        json.loads('{"activity":"authorized","activity":"unauthorized"}', object_pairs_hook=_unique_fields)
