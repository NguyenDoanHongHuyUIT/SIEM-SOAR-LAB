"""Contract and replay tests. No live API or operational decisions."""
import hashlib
import json
from copy import deepcopy
from types import SimpleNamespace

import pytest
from handlers import enrich, preflight
from siemsoar.analysis import scope
from siemsoar.analysis.explanation import origin_of
from siemsoar.decision import playbooks, policy
from siemsoar.detection.schema import normalize_event
from siemsoar.errors import PreflightFailed

from evaluation.intel.investigation import investigate, review_reference
from tests.fixtures.events import guardduty_instance
from tools import gen_asl, soarctl
from tools.playbooks import MODULES, _validate_graph, assemble, ec2, iam


def test_catalog_in_sync_and_list_offline(capsys):
    workflow, catalog = gen_asl.compile_workflow()
    assert catalog == playbooks.catalog()
    assert set(catalog["playbooks"]) == policy.PLANS == set(scope.CHECKS) == set(enrich.FACTS)
    for key in ("Enrich", "Preflight"):
        assert workflow["States"][key]["Parameters"]["Payload"]["workflow_sha256"] == playbooks.revision()
    assert soarctl.main(["playbooks"]) == 0
    assert json.loads(capsys.readouterr().out) == catalog


@pytest.mark.parametrize("action,decision,mode,step,expected", [
    ("ec2_isolate", "approve", "live", "StopInstance", False),
    ("ec2_isolate", "approve_and_stop", "dry_run", "StopInstance", False),
    ("ec2_isolate", "approve_and_stop", "live", "StopInstance", True),
    ("iam_key_disable", "approve", "dry_run", "DisableKey", False),
    ("iam_key_disable", "approve", "live", "DisableKey", True),
])
def test_paths_match_gates(action, decision, mode, step, expected):
    route = playbooks.catalog()["playbooks"][action]["paths"][mode][decision]
    assert (step in route) is expected
    assert route[-1] == "VerifyContainment"
    assert "approve_and_stop" not in playbooks.approvals("iam_key_disable")


def test_compile_rejects_invalid_routes_and_duplicate_contracts():
    for destination in ("DoneRestored", "IsolateNetwork", "DisableKey"):
        branch = ec2.states()
        branch["IsolateNetwork"]["Next"] = destination
        with pytest.raises(ValueError, match="transition"):
            _validate_graph(ec2.ENTRY, branch)
    branch = iam.states()
    del branch["DisableKey"]["Catch"]
    with pytest.raises(ValueError, match="failure handler"):
        _validate_graph(iam.ENTRY, branch)
    machine = {"States": {"ApprovalChoice": gen_asl.build()["States"]["ApprovalChoice"]}}
    with pytest.raises(ValueError, match="duplicate"):
        assemble(machine, MODULES + (ec2,))
    collision = SimpleNamespace(ACTION="other", PARAMETERS=("id",), APPROVALS=("approve",),
                                ENTRY=iam.ENTRY, states=iam.states)
    with pytest.raises(ValueError, match="collision"):
        assemble(machine, MODULES + (collision,))


def _case():
    alert = normalize_event(guardduty_instance())
    plan = alert["response_plan"]
    return {"case_id": "case", **alert, "alert_count": 1, "dry_run": True,
            "origin": origin_of(alert, {"key": "raw/test", "sha256": "a" * 64}), "raw_ref": "raw/test",
            "decision_trace": {"playbook": playbooks.binding(plan)}}


def test_no_historical_backfill_or_permissive_parameters():
    case = _case()
    assert playbooks.preview(case)["state"] == "matched"
    case["response_plan"]["params"]["unknown"] = "x"
    assert playbooks.binding(case["response_plan"]) is None
    assert playbooks.preview(case)["state"] == "unmatched_revision"
    case.pop("decision_trace")
    assert playbooks.preview(case)["state"] == "unrecorded"


def test_stale_machine_never_requests_action(monkeypatch):
    from unittest.mock import Mock

    store = Mock()
    monkeypatch.setattr(enrich, "load", lambda _: (store, _case()))
    monkeypatch.setattr(enrich.response, "describe_instance", lambda _: pytest.fail("unexpected lookup"))
    out = enrich.handler({"op": "enrich", "workflow_sha256": "old"})
    assert out["plan_type"] == "none" and out["playbook"] is None
    assert store.update_case.call_args.kwargs["decision_trace"]["reason"] == "workflow_revision_mismatch"


@pytest.mark.parametrize("change", ["template", "frozen", "approval", "mode"])
def test_preflight_blocks_drift_before_lookup(monkeypatch, change):
    case = _case()
    case["approval_decision"] = "approve"
    plan = case["response_plan"]
    frozen = {"plan_type": plan["type"], "plan_params": plan["params"], "playbook": playbooks.binding(plan)}
    event = {"workflow_sha256": playbooks.revision(), "approval": {"decision": "approve"},
             "steps": {"enrich": {"out": frozen}}, "config": {"dry_run": True}}
    if change == "template":
        event["workflow_sha256"] = "old"
    elif change == "frozen":
        frozen["playbook"]["entry"] = "other"
    elif change == "approval":
        event["approval"]["decision"] = "approve_and_stop"
    else:
        event["config"]["dry_run"] = False
    monkeypatch.setattr(preflight, "load", lambda _: (None, case))
    monkeypatch.setattr(scope, "consistent", lambda *_: True)
    monkeypatch.setattr(preflight.response, "describe_instance", lambda _: pytest.fail("unexpected lookup"))
    with pytest.raises(PreflightFailed):
        preflight.handler(event)


def test_intelligence_cannot_change_route_and_old_snapshot_is_rejected(tmp_path):
    case = _case()
    dossier = investigate([case], "case")
    before = deepcopy(dossier)
    path = tmp_path / "review.json"
    for score in (0, 100):
        dossier["intelligence"] = {"reports": [{"provider": "abuseipdb", "values": {"abuseConfidenceScore": score}}]}
        path.write_text(json.dumps(dossier))
        ref = review_reference(path, case)
        assert ref == {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "review_key": playbooks.review_key(case)}
        assert playbooks.preview(case) == before["cases"][0]["playbook_preview"]
    case["alert_count"] += 1
    with pytest.raises(ValueError, match="stale"):
        review_reference(path, case)
