"""Synthetic fixtures test behaviour only. Never use them as operational accuracy observations."""
from copy import deepcopy

import pytest
from handlers import enrich, preflight
from siemsoar import pipeline
from siemsoar.analysis import scope
from siemsoar.analysis.explanation import decision_record, origin_of, verify_evidence
from siemsoar.decision import policy
from siemsoar.decision.policy import policy_digest
from siemsoar.detection import schema
from siemsoar.errors import PreflightFailed

from tests.fixtures.events import WAZUH_FIM, guardduty_instance, guardduty_key
from tools import refdata


def test_vendor_reference_is_an_exact_projection_and_local_actions_are_separate():
    catalogue = refdata.resource_catalogue(refdata.load_finding_types())
    assert catalogue == policy.finding_reference()["resource_catalogue"]
    alert = schema.normalize_event(guardduty_instance(sev=5.4))
    origin = origin_of(alert, None)
    sel = origin["selection"]
    assert origin["severity_native"] == 5.4 and sel["severity_path"] == "detail.severity"
    assert sel["vendor_band"]["minimum"] == 4 and sel["vendor_band"]["maximum"] == 6.9
    assert sel["operator_policy"]["basis"] == sel["resource_policy"]["basis"] == "operator-policy"
    assert "offer_response" not in sel["vendor_band"]


@pytest.mark.parametrize("finding", ["Unknown", "not-in-catalogue", guardduty_key()["detail"]["type"]])
def test_unverified_finding_or_incompatible_resource_stays_review_only(finding):
    alert = schema.normalize_event(guardduty_instance(ftype=finding))
    assert alert["response_plan"]["type"] == "none"


def test_unknown_or_fractional_level_is_not_a_vendor_zero():
    event = deepcopy(WAZUH_FIM)
    rule = event["detail"]["rule"]
    del rule["level"]
    alert = schema.normalize_event(event)
    assert alert["severity_native"] is None and alert["severity"] == "Unknown"
    assert alert["response_plan"]["rejected"] == "missing_rule_level"
    rule["level"] = 0
    assert schema.normalize_event(event)["severity_native"] == 0
    rule["level"] = 4.9
    with pytest.raises(schema.InvalidEvent):
        schema.normalize_event(event)


def test_ambiguous_severity_configuration_rejected():
    doc = deepcopy(policy.policy())
    doc["guardduty"]["levels"][0]["minimum"] = 8.5
    with pytest.raises(policy.PolicyError, match="overlapping"):
        policy.validate(doc)


def test_local_policy_cannot_claim_vendor_authority():
    doc = deepcopy(policy.policy())
    doc["guardduty"]["response"]["basis"] = "vendor"
    with pytest.raises(policy.PolicyError, match="operator-policy"):
        policy.validate(doc)


def _start(store, event):
    return pipeline.ingest(schema.normalize_event(event), store, start=lambda _: "arn:test")["case_id"]


def test_no_raw_evidence_no_action(store, monkeypatch):
    monkeypatch.setattr(pipeline, "store_raw", lambda _: None)
    monkeypatch.setattr(enrich.response, "describe_instance", lambda _: pytest.fail("unexpected lookup"))
    cid = _start(store, guardduty_instance())
    assert enrich.handler({"case_id": cid})["plan_type"] == "none"
    trace = store.get_case(cid)["decision_trace"]
    assert trace["reason"] == "raw_evidence_incomplete" and not trace["complete"]


def test_independent_replay_and_target_binding(store, monkeypatch, versioned_evidence):
    event = guardduty_instance()
    cid = _start(store, event)
    monkeypatch.setattr(enrich.response, "describe_instance", lambda _: {
        "state": "running", "name": "test", "vpc_id": "test", "tags": {"siemsoar:zone": "workload"},
        "public_ip": None, "security_groups": []})
    assert enrich.handler({"case_id": cid})["plan_type"] == "ec2_isolate"
    case = store.get_case(cid)
    assert scope.consistent(case, policy_digest())
    trace = case["decision_trace"]
    assert trace["necessity"] == "unassessed"
    _, protection, zone = trace["checks"]
    assert protection["observation"]["present"] is False and "value" not in protection["observation"]
    assert zone["observation"]["source"] == "ec2:DescribeInstances"
    assert zone["observation"]["observed_at"] and zone["observation"]["value"] == "workload"
    record = decision_record(case, store.list_audit(cid))
    assert verify_evidence(record, "siemsoar-evidence-test")
    assert record["selection_replay"] == "match"
    record["severity_native"] = 2
    assert not verify_evidence(record, "siemsoar-evidence-test")
    assert record["selection_replay"] == "mismatch" and record["evidence_checks"]["opening_alert"] == "match"
    frozen = {"plan_type": "ec2_isolate", "plan_params": {"instance_id": "i-99999999"}}
    with pytest.raises(PreflightFailed, match="workflow target"):
        preflight.handler({"case_id": cid, "steps": {"enrich": {"out": frozen}}})
    zone["observation"]["value"] = "security"
    assert not scope.consistent(case, policy_digest())
    plan = case["response_plan"]
    plan["params"]["instance_id"] = "i-99999999"
    store.update_case(cid, response_plan=plan)
    with pytest.raises(PreflightFailed, match="inconsistent"):
        preflight.handler({"case_id": cid})


def test_malformed_protection_tag_is_unknown():
    assert scope.protection({"protect": "unsure"}, "protect") is None
    assert scope.protection({"protect": "TRUE"}, "protect") is True
    assert scope.protection({"protect": "false"}, "protect") is False


@pytest.mark.parametrize("fault,expected", [("wrong_key", "reference_mismatch"), ("no_version", "unversioned"),
                                            ("wrong_version", "version_mismatch")])
def test_replay_requires_pinned_opening(store, monkeypatch, versioned_evidence, fault, expected):
    from siemsoar import aws

    cid = _start(store, guardduty_instance())
    record = decision_record(store.get_case(cid), store.list_audit(cid))
    ref = record["origin"]["evidence"]
    if fault == "wrong_key":
        record["raw_ref"] = "raw/other"
    elif fault == "no_version":
        ref["version_id"] = "null"
    else:
        client = aws.client("s3")
        get = client.get_object
        monkeypatch.setattr(client, "get_object", lambda **kw: {**get(**kw), "VersionId": "unrelated"})
    assert not verify_evidence(record, "siemsoar-evidence-test")
    assert record["evidence_checks"]["opening_alert"] == expected
    assert record["selection_replay"] == "unavailable"
