import json

import pytest

from evaluation import evaluate as ev
from evaluation.evidence.provenance import read_history, trace
from evaluation.live import application, snapshot
from tests.fixtures.trials import trials


def test_live_host_cache_and_failure(monkeypatch):
    now = [100]
    monkeypatch.setattr("evaluation.live.time.monotonic", lambda: now[0])
    calls = []

    def load():
        calls.append(True)
        if len(calls) > 1:
            raise RuntimeError("private error detail")
        return "test"

    app = application(8765, load)
    statuses = []

    def request(**overrides):
        env = {"HTTP_HOST": "127.0.0.1:8765", "REQUEST_METHOD": "GET", "PATH_INFO": "/", **overrides}
        return app(env, lambda status, headers: statuses.append(status.split()[0]))

    request(HTTP_HOST="example.org")
    request(HTTP_ORIGIN="https://example.org")
    request(REQUEST_METHOD="POST")
    request(PATH_INFO="/config")
    assert not calls
    assert request() == request() == [b"test"]
    assert len(calls) == 1
    now[0] += 31
    assert b"private" not in request()[0]
    assert statuses == ["403", "403", "405", "404", "200", "200", "503"]


def test_history_read_filters_tokens_and_renders_trace(store):
    store.table.put_item(Item={"pk": "CASE#c", "sk": "META", "case_id": "c", "rule_id": "1", "source": "wazuh",
                               "status": "RESTORED", "origin": {"basis": "<script>abc</script>", "policy_sha256": "test-hash"},
                               "plan_note": "IAM user sensitive-name is outside the containment scope"})
    store.table.put_item(Item={"pk": "CASE#c", "sk": "TOKEN#approval", "value": "private-token"})
    store.audit("c", "case_created", "system")
    store.audit("c", "decision:approval:dismiss", "slack:personal", {"channel": "slack", "reason": "sensitive-reason"})
    store.audit("c", "restore:verify", "system", {"verified": True})
    store.audit("c", "status:RESTORED", "system", {"dry_run": False})
    cases, runs = read_history(store.table)
    assert len(cases) == 1 and len(cases[0]["audit"]) == 4
    m = ev.compute_metrics(cases, runs)
    t = m["case_review"][0]["trace"]
    assert t["recovery"] == "legacy" and t["history_matches"]
    html = snapshot(store.table, {}, None)
    for raw in ("private-token", "sensitive-name", "sensitive-reason", "slack:personal"):
        assert raw not in html and raw not in json.dumps(m["case_review"])
    assert "test-hash" in html and "&lt;script&gt;abc" in html and 'data-mode="live"' in html


@pytest.mark.parametrize(("case", "detail", "result"), [
    ({"restore_verification": "ok"}, {}, "verified"),
    ({"restore_verification": "ok"}, {"verified": False}, "conflict"),
    ({}, {"verified": True}, "unknown"),
    ({}, {"verified": True, "dry_run": True}, "simulation"),
    ({"status": "FAILED"}, {"verified": True}, "incomplete"),
    ({}, {}, "unknown"),
])
def test_restore_requires_evidence(case, detail, result):
    c = {"status": "RESTORED", "audit": [{"action": "restore:verify", "detail": detail}], **case}
    assert trace(c, ev.dry_run(c))["recovery"] == result


def test_benign_analysis_preserves_release_and_counts_each_rule_once_per_run():
    run = {"scenario": "routine", "malicious": False, "siem_alerts": [{"rule_id": 1}, {"rule_id": 1}]}
    exception = {**run, "rules_release": "rev", "expect": [{"source": "wazuh", "rule_id": 1}]}
    rows = ev.detection_quality(trials([run, exception, dict(run, execution_error="error"), dict(run, malicious=True)]),
                                releases=lambda sha: None)["benign_cohorts"]
    assert len(rows) == 2
    assert rows[0]["false_positives"] == {"1": 1} and rows[0]["runs"] == 1
    assert rows[1]["expected"] == {"1": 1} and not rows[1]["false_positives"]
