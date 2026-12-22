"""Synthetic checks of the reporting logic. Not detection evidence."""
import sqlite3
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from handlers import enrich
from siemsoar import aws
from siemsoar.analysis import scope
from siemsoar.decision.policy import policy_digest

from evaluation import analysis
from evaluation.evidence.correlation import correlate, evidence_reader
from evaluation.intel import intel_cache, intelligence
from evaluation.metrics import releases
from tests.unit.test_correlation import BUCKET, _events, _ingest


def test_replay_and_setting_drift(store, monkeypatch):
    finding, host, network = _events()
    client = aws.client("s3")
    client.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    cases = _ingest(store, finding, host, network)
    cid = cases[0]["case_id"]
    monkeypatch.setattr(enrich.response, "describe_instance", lambda _: {
        "state": "running", "name": "test", "vpc_id": "test", "tags": {"siemsoar:zone": "workload"},
        "public_ip": None, "security_groups": []})
    enrich.handler({"case_id": cid})
    case = store.get_case(cid)
    before = deepcopy(case)
    assert analysis.simulate(case, True, zone="security")["candidate"] == "none"
    assert analysis.simulate(case, True, zone="workload")["candidate"] == "ec2_isolate"
    assert analysis.simulate(case, False, zone="workload")["state"] == "insufficient_evidence"
    assert case == before
    monkeypatch.setenv("PROTECTED_TAG", "different")
    assert not scope.consistent(case, policy_digest())
    checks = analysis.integrity(cases, client, BUCKET)
    verified = {r["delivery_hash"] for r in checks["rows"] if r["state"] == "verified"}
    replay = correlate(cases, verify=evidence_reader(client, BUCKET))
    assert len(list(analysis.hunt(replay, verified, 86400))) == 3
    assert not list(analysis.hunt(replay, set(), 86400))
    replay["groups"][0]["run_hash"] = "trial"
    assert not list(analysis.hunt(replay, verified, 86400))


def test_delivery_categories():
    now = datetime.now(UTC)
    cases = [{"source": "guardduty", "sample": True, "created_at": now.isoformat()},
             {"source": "wazuh", "run_id": "x", "created_at": now.isoformat()},
             {"source": "suricata", "created_at": (now - timedelta(days=1)).isoformat()}]
    rows = analysis.deliveries(cases, now, 60)
    assert rows["suricata"]["state"] == "no_observed_delivery"
    assert rows["guardduty"]["counts"] == {"sample": 1}
    assert rows["wazuh"]["counts"] == {"trial": 1}


def test_rule_releases(monkeypatch):
    sha, stamp = "a" * 40, "2026-10-06T10:10:00Z"
    meta = {"wazuh-1": {"rule_id": 1, "state": "shadow", "engine": "wazuh"}}
    run = {"run_id": "x", "rules_release": sha, "started_at": stamp, "ended_at": stamp,
           "malicious": True, "settle_seconds": 120, "expect": [{"rule_id": 1, "source": "wazuh"}],
           "siem_alerts": [{"rule_id": "1", "timestamp": stamp}]}
    monkeypatch.setattr(releases, "release_metadata", lambda _: {"wazuh-1.yml"})

    def rows():
        return analysis.rule_evidence([run], [run], meta)["rules"]["wazuh-1"]["releases"]

    assert not analysis.rule_evidence([run], [], meta)["rules"]["wazuh-1"]["releases"]
    assert not rows()
    run["siem_alerts"][0]["rule_revision"] = sha
    assert rows()[sha] == {"hit": ["x"]}
    run["siem_alerts"] = []
    assert not rows()  # silence cannot attest the running revision
    run["siem_alerts"] = [{"rule_id": "2", "timestamp": stamp, "rule_revision": sha}]
    assert rows()[sha] == {"miss": ["x"]}
    run["malicious"] = False
    run["expect"][0]["false_positive"] = True
    assert rows()[sha] == {"quiet": ["x"]}
    run["rules_release"] = None
    assert not rows()


def test_intel_cache(tmp_path, monkeypatch):
    path = tmp_path / "local.db"
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-secret")
    api = Mock(return_value={"status": "observed", "received_at": datetime.now(UTC).isoformat()})
    monkeypatch.setattr(intelligence, "lookup", api)

    def get(days=30):
        return intel_cache.lookup("abuseipdb", "8.8.8.8", days=days, cache_file=path, ttl=60)

    assert get()["cache"] == "miss" and get()["cache"] == "hit"
    assert api.call_count == 1
    assert get(60)["cache"] == "miss"
    assert b"8.8.8.8" not in path.read_bytes() and b"test-secret" not in path.read_bytes()
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "other")
    api.return_value = {"status": "rate_limited"}
    assert get()["cache"] == get()["cache"] == "miss"
    api.return_value = {"status": "observed", "received_at": "2020-01-01T00:00:00Z"}
    assert get()["cache"] == "miss" and get()["cache"] == "expired"
    db = sqlite3.connect(path)
    with db:
        db.execute("UPDATE observations SET body=x'00'")
    db.close()
    with pytest.raises(ValueError, match="signature"):
        get()


def test_shadow_review_is_release_specific_and_never_promotes(monkeypatch):
    from evaluation.monitoring.review import shadow_rows

    sha, stamp = "b" * 40, "2026-12-22T00:00:00Z"
    meta = {"wazuh-1": {"engine": "wazuh", "rule_id": 1, "state": "shadow", "response": "none"}}
    monkeypatch.setattr(releases, "release_metadata", lambda _: {k + ".yml" for k in meta})

    def trial(name, malicious, rid, rev):
        return {"run_id": name, "rules_release": sha, "started_at": stamp, "ended_at": stamp,
                "settle_seconds": 60, "malicious": malicious,
                "expect": [{"rule_id": 1, "source": "wazuh", "false_positive": not malicious}],
                "siem_alerts": [{"rule_id": rid, "timestamp": stamp, "rule_revision": rev}]}

    runs = [trial("hit", True, 1, sha), trial("quiet", False, 2, sha), trial("other", False, 1, "c" * 40)]

    def review(pointer=sha):
        return next(shadow_rows(analysis.rule_evidence(runs, runs, meta), pointer))

    assert review()["review"] == "manual_notification_review"
    assert review()["unverified"][sha]["mismatch"]["benign_trigger"]["count"] == 1
    assert review(None)["published_rates"]["detection"]["rate"] is None
    assert review("d" * 40)["review"] == "hold"
    meta["wazuh-1"]["response"] = "ec2_isolate"
    assert review()["reasons"] == ["response_requires_separate_review"]
    runs.append(trial("fp", False, 1, sha))
    assert review()["published_rates"]["benign_trigger"] == {"count": 1, "trials": 2, "rate": 0.5}
    assert "benign_trigger_observed" in review()["reasons"]
    meta.clear()
    meta["suricata-3"] = {"engine": "suricata", "rule_id": 3, "wazuh_rule_id": 1,
                          "response": "none", "state": "shadow"}
    for run in runs:
        run["expect"][0]["source"] = "suricata"
    assert review()["review"] == "hold"
    assert "native_signature_unverified" in review()["unverified"][sha]


def test_collector_id_never_substitutes_native_sid():
    from evaluation.metrics.trials import canary_ids, collector_id, unique_collectors

    rule = {"engine": "suricata", "rule_id": 3, "canary": True}
    assert collector_id(rule) is None
    assert unique_collectors({"a": {"rule_id": 1}, "b": {"rule_id": "1"}}) == {}
    rule["wazuh_rule_id"] = 110103
    assert canary_ids({"suricata-3": rule}) == {"110103"}
