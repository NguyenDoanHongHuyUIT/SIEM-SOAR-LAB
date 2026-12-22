"""Verify evidence gates, not the security of the operating system."""
import json
import sqlite3
from contextlib import closing

import pytest

from evaluation import ROOT
from evaluation.monitoring.wazuh_probe import sca
from evaluation.monitoring.wazuh_review import assess, summary
from tools.rulesctl import load_metadata


def sample():
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            CREATE TABLE sca_policy(id, name, hash_file);
            INSERT INTO sca_policy VALUES ('cis_test','benchmark','digest');
            CREATE TABLE sca_scan_info(policy_id,end_scan,pass,fail,invalid,total_checks,score);
            INSERT INTO sca_scan_info VALUES ('cis_test',200,1,1,1,3,50);
            CREATE TABLE sca_check(id,result,policy_id);
            INSERT INTO sca_check VALUES (1,'passed','cis_test'),(2,'failed','cis_test'),(3,'not applicable','cis_test');
            CREATE TABLE sca_check_compliance(id_check,key,value);
            INSERT INTO sca_check_compliance VALUES (1,'cis','1.1'),(2,'cis','1.2'),(3,'cis','1.3');
        """)
        posture = sca(db)
    return {"boot_epoch": 100, "collected_at": "2026-12-22T04:50:00Z", "agent_policy_sha256": "digest",
            "sca": posture, "ssh": {"3": {"parent": {"frequency": "2", "timeframe": "5"}, "same_source_ip": True,
                                          "if_matched_sid": "1", "samples": [
                                              {"ids": ["1", "3"], "revision": ["abc"], "shadow": True}]}}}


TESTS = {"3": [{"logs": ["first", "second"], "expect": "match"}]}


def test_inventory_does_not_publish_individual_controls():
    report = assess(sample(), TESTS, "abc")
    assert report["sca"]["usable"] and report["sca"]["score"] == 50
    assert "checks" not in summary(report)["sca"]
    assert len(report["sca"]["checks"]) == 3
    for update in ({"boot_epoch": 201}, {"agent_policy_sha256": "conflict"}):
        assert not assess({**sample(), **update}, TESTS, "abc")["sca"]["usable"]
    data = sample()
    data["sca"]["checks"].pop()
    assert not assess(data, TESTS, "abc")["sca"]["usable"]


@pytest.mark.parametrize("change", [{"revision": ["other"]}, {"ids": ["3"]}, {"shadow": False}, {"ids": ["3", "3"]}])
def test_correlation_rejects_ambiguous_runs(change):
    data = sample()
    data["ssh"]["3"]["samples"][0].update(change)
    assert not assess(data, TESTS, "abc")["ssh"]["3"]["samples"][0]["passed"]


def test_archived_correlation():
    report = json.loads((ROOT / "lab/wazuh-native.json").read_bytes())
    assert "checks" not in report["sca"]
    meta = load_metadata()
    for rid, rule in report["ssh"].items():
        spec = meta["wazuh-" + rid]
        assert spec["wraps"] == [int(rule["parent"]["id"])]
        assert rule["native"] and len(rule["samples"]) == len(spec["tests"])
        assert all(row["passed"] for row in rule["samples"])
