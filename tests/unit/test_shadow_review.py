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
        shadow.replay([], b"unreviewed")


def test_sysmon_replay_redaction_and_unknowns():
    rule = {"title": "test", "id": "c68de7ac-59e3-4a63-8c0e-66d06a89c96f", "status": "test", "falsepositives": [],
            "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {"condition": "all of selection_*",
                          "selection_img": [{"Image|endswith": [r"\example.exe"]}, {"OriginalFileName": ["example.exe"]}],
                          "selection_cli": {"CommandLine|contains|all": ["alpha", "beta"]}}}

    def row(fields, provider="Microsoft-Windows-Sysmon"):
        system = {"channel": shadow.CHANNEL, "eventID": "1", "providerName": provider}
        return json.dumps({"data": {"win": {"system": system, "eventdata": fields}}}).encode()

    fields = {"image": r"C:\test\Example.exe", "commandLine": "BETA secret ALPHA"}
    report = shadow._evaluate([row(fields), row(fields, "other"), row({"commandLine": "alpha beta"}),
                            row({"commandLine": "alpha"}), b"bad-json"], rule)
    assert report["counts"] == {"match": 1, "unknown_provider": 1, "insufficient_fields": 1,
                                "no_match": 1, "invalid_record": 1}
    assert "secret" not in json.dumps(report)

    assert report["engine"]["backend"]
    assert len(report["engine"]["query_sha256"]) == 64
    assert shadow._evaluate([row({"originalFileName": "EXAMPLE.EXE", "commandLine": "alpha beta"}),
                          row({"image": 42}), row({"commandLine": "' OR 1=1 --"})], rule)["counts"] == {
        "match": 1, "invalid_fields": 1, "no_match": 1}
    rule["detection"]["condition"] = "selection_cli"
    assert shadow._evaluate([row({"commandLine": "alpha beta"})], rule)["counts"] == {"match": 1}


def test_pinned_sigma_compatibility_when_available():
    """Regression against the old 392-row synthetic matrix. Not a detection metric."""
    from itertools import product

    from evaluation import ROOT

    path = ROOT / "reports/sigma-user-add.yml"
    if not path.exists():
        pytest.skip("use sysmon_shadow --fetch to enable pinned rule regression")
    content = path.read_bytes()
    detection = shadow.load(content)["detection"]
    by_path, by_name = detection["selection_img"]
    paths, names = by_path["Image|endswith"], by_name["OriginalFileName"]
    tokens = detection["selection_cli"]["CommandLine|contains|all"]
    system = dict(channel=shadow.CHANNEL, eventID="1", providerName="Microsoft-Windows-Sysmon")
    lines = []
    for image, original, command in product(
        [None, "", 123, "other.exe", *paths, paths[0].upper()],
        [None, "", 123, "other.exe", *names, names[0].upper()],
        [None, "", 123, "other", *tokens, " ".join(tokens), " ".join(tokens[::-1]).upper()],
    ):
        data = dict(image=image, originalFileName=original, commandLine=command)
        lines.append(json.dumps({"data": {"win": {"system": system, "eventdata": data}}}).encode())
    report = shadow.replay(lines, content)
    assert report["counts"] == {"invalid_fields": 140, "no_match": 112, "insufficient_fields": 86, "match": 54}
