"""Synthetic regression for an operator tool. Never counted as detection evidence."""
import json
import os
from copy import deepcopy
from pathlib import Path

import pytest
from siemsoar.decision import review
from siemsoar.decision.policy import policy_digest

from tools import evidence_search, review_replay


def fixture(rule="100110"):
    ref = {"key": "key", "sha256": "a" * 64, "version_id": "v1", "truncated": False}
    origin = {"source": "wazuh", "rule_id": rule, "rule_revision": "b" * 40, "run_id_conflict": False,
              "policy_sha256": policy_digest(), "requested_plan": "ec2_isolate", "evidence": ref,
              "selection": {"lifecycle": ["siemsoar_active"], "response_groups": ["resp_ec2_isolate"]}}
    record = {"origin": origin, "source": "wazuh", "rule_id": rule, "raw_ref": "key", "dry_run": False, "sample": False}
    checks = review.eligibility_checks({**record, "response_plan": {"type": "ec2_isolate"}})
    assert set(checks) == set(evidence_search.FIELDS)
    allowed = rule == "100110"
    gate = {"checks": checks, "state": "eligible" if allowed else "blocked", "logic_sha256": review.LOGIC}
    trace = {"rule_review": gate, "candidate": "ec2_isolate", "effective": "ec2_isolate" if allowed else "none",
             "reason": "in_scope" if allowed else "rule_review_unavailable",
             "opening_sha256": ref["sha256"], "policy_sha256": policy_digest()}
    return dict(record, decision_trace=trace, history=[{"action": "enriched", "trace": deepcopy(trace)}],
                effective_plan=trace["effective"])


@pytest.mark.parametrize("rule", ["100110", "999999"])
def test_replay_and_optional_opa(rule, tmp_path):
    record = fixture(rule)
    assert review_replay.replay(record) == "match"
    assert review_replay.opa_binding(record, tmp_path / "missing") == "unavailable"
    if os.environ.get("OPA_TEST_BIN"):
        assert review_replay.opa_binding(record, Path(os.environ["OPA_TEST_BIN"])) == "match"


def test_audit_policy_and_trace_disagreement():
    record = fixture()
    assert review_replay.replay({}) == "unavailable"
    assert review_replay.replay(dict(record, decision_trace={})) == "audit_mismatch"
    assert review_replay.replay(dict(record, history=record["history"] * 2)) == "audit_mismatch"
    assert review_replay.replay(dict(record, effective_plan="none")) == "outcome_mismatch"
    record["origin"]["policy_sha256"] = "old"
    assert review_replay.replay(record) == "policy_version_mismatch"
    record = fixture()
    gate = record["decision_trace"]["rule_review"]
    gate["checks"]["evidence.not_truncated"] = 1
    record["history"][0]["trace"] = deepcopy(record["decision_trace"])
    assert review_replay.replay(record) == "checks_mismatch"
    gate["logic_sha256"] = "old"
    record["history"][0]["trace"] = deepcopy(record["decision_trace"])
    assert review_replay.replay(record) == "logic_version_mismatch"


def test_local_search_no_raw_values_or_invented_results(monkeypatch):
    report = fixture("999999")
    report["origin"]["private"] = "private text"
    monkeypatch.setattr(evidence_search, "rank", lambda q, folder: [("wazuh.response.reviewable", 0.85)])
    assert evidence_search.search({}, "query", None)["state"] == "unavailable"
    result = evidence_search.search(report, "query", None)
    assert result["results"][0]["recorded"] is False and "private text" not in json.dumps(result)
    del report["decision_trace"]["rule_review"]["checks"]["wazuh.response.reviewable"]
    assert evidence_search.search(report, "query", None)["results"][0]["recorded"] is None
