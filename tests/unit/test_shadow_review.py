"""Fixtures cover plumbing, not true or false positive rates."""
import json

import pytest
from siemsoar.decision.policy import policy

from evaluation import sysmon_shadow as shadow
from tools import rulesctl


def test_review_bindings_follow_rule_metadata():
    meta = rulesctl.load_metadata()
    for entry in policy()["wazuh"]["response"]["reviewable"]:
        source, rid, action = entry.split(":")
        matches = [r for r in meta.values() if r["engine"] == source
                   and str(r.get("wazuh_rule_id") or r["rule_id"]) == rid]
        rule, = matches
        assert rule["state"] in ("active", "enforce") and rule["response"] == action and not rule.get("canary")


def test_shadow_rejects_unpinned_content():
    with pytest.raises(ValueError, match="unreviewed"):
        shadow.load(b"unreviewed")


def test_sysmon_replay_redaction_and_unknowns():
    rule = {"title": "test", "id": "fixture", "status": "test", "falsepositives": [],
            "detection": {"selection_img": [{"Image|endswith": [r"\example.exe"]}, {"OriginalFileName": ["example.exe"]}],
                          "selection_cli": {"CommandLine|contains|all": ["alpha", "beta"]}}}

    def row(fields, provider="Microsoft-Windows-Sysmon"):
        system = {"channel": shadow.CHANNEL, "eventID": "1", "providerName": provider}
        return json.dumps({"data": {"win": {"system": system, "eventdata": fields}}}).encode()

    fields = {"image": r"C:\test\Example.exe", "commandLine": "BETA secret ALPHA"}
    report = shadow.replay([row(fields), row(fields, "other"), row({"commandLine": "alpha beta"}),
                            row({"commandLine": "alpha"}), b"bad-json"], rule)
    assert report["counts"] == {"match": 1, "unknown_provider": 1, "insufficient_fields": 1,
                                "no_match": 1, "invalid_record": 1}
    assert "secret" not in json.dumps(report)
