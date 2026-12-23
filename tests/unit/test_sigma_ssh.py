import json
from pathlib import Path

import pytest

from evaluation import sigma_ssh as ssh
from evaluation.monitoring import audit_profile as audit


def test_external_digest_gate():
    with pytest.raises(ValueError, match="unreviewed"):
        ssh.parse(b"not the reviewed file")


def test_correlation_boundary_and_isolation():
    message = "Failed password for test"
    rows = [(1, 0, "Host", "a", message), (2, 120, "Host", "a", message),
            (3, 120, "host", "a", message), (4, 120, "Host", "b", message),
            (5, 241, "Host", "a", message), (6, 120, "Host", "a", "Accepted password for test"),
            (7, 120, "Host", "a", "Failed password for invalid user test"),
            (8, 120, "Host", "a", "Failed password for invalid user test")]
    labels = {i: "E9" for i in range(1, 6)} | {6: "E1", 7: "E10", 8: "E10"}
    for label in ("E9", "E10"):
        out = ssh.compare(rows, labels, label, 2, 120)
        assert out["reference_windows"] == out["sigma_windows"] == 1
        assert out["missing"] == out["unexpected"] == out["accepted_password_lines"] == 0
    labels[2] = "E1"
    out = ssh.compare(rows, labels, "E9", 2, 120)
    assert out["unexpected"] == out["accepted_password_lines"] == 1


def test_command_counts_preserve_delivery_ids_and_hide_command(monkeypatch):
    def records(start, end, coverage):
        for key in ("a", "b", "c", "c"):
            yield json.dumps({"agent": {"name": "s"}, "rule": {"id": 80792}, "id": key,
                              "timestamp": "2020-01-01T00:00:00+0000",
                              "data": {"audit": {"command": "private" if key != "c" else None}}}).encode()

    monkeypatch.setattr(audit, "retained", records)
    result = audit.profile("s", 1577836800, 1577836801, "80792")
    assert result["distinct_ids"] == 3 and result["top_counts"] == [2]
    assert result["missing_command"] == result["repeated_ids"] == 1
    assert "private" not in json.dumps(result)
    with pytest.raises(ValueError):
        audit.reconcile(result, {"groups": [{"rule_id": "80792", "route": "installed_wazuh_id"}]})


def test_published_results():
    def read(name):
        return json.loads(Path(f"lab/{name}.json").read_bytes())

    result = read("sigma-ssh-result")
    assert result["rows"] == result["projected"] + sum(result["excluded"].values())
    assert result["dataset_sha256"] == ssh.PLAN["sha256"]
    assert result["attack_accuracy"] == "unassessed"
    for label in (*ssh.PLAN["labels"], ssh.PLAN["control"]):
        assert not result["excluded"].get(label)
    for group in result["results"].values():
        assert group["sigma_windows"] == group["reference_windows"] > 0
        assert not group["unexpected"] and not group["missing"]
    report = read("audit-profile")
    assert audit.reconcile(report, read("intake-observation")) == report
