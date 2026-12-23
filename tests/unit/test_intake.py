import gzip
import hashlib
import json
from pathlib import Path

import pytest

from evaluation.monitoring import intake, session_refresh
from evaluation.monitoring import intake_probe as probe

REV = "siemsoar_rev_" + "a" * 40
TAGS = [REV, "siemsoar_shadow"]
MANAGED = {
    "1": {"tags": TAGS, "sid": None, "route": "shadow_wazuh"},
    "2": {"tags": TAGS, "sid": 123, "route": "shadow_suricata"},
}
START = 1577836800


def event(key="a", rid="1", groups=TAGS, **fields):
    return json.dumps({"timestamp": "2020-01-01T00:00:00+0000", "agent": {"name": "sensor"},
                       "id": key, "rule": {"id": rid, "groups": groups}, "log": "private",
                       **fields}).encode()


def project(*lines):
    return probe.project(lines, "sensor", START, START + 1, MANAGED, {"3"})


def test_identity_and_boundaries():
    line = event()
    out = project(line, line + b"\r\n", event("b"), event("c"), event("c", log="changed"),
                  event(None), event("d", agent={"name": "other"}),
                  event("e", timestamp="2020-01-01T00:00:01Z"))
    assert out["counts"] == {"sensor_rows": 6, "distinct_delivery_ids": 3,
                             "conflicting_ids": 1, "identical_repeats": 1}
    assert out["excluded"] == {"missing_delivery_id": 1, "conflicting_rows": 2}
    assert out["totals"] == {"shadow_wazuh": 2}
    assert "private" not in json.dumps(out)
    assert project()["groups"] == []


@pytest.mark.parametrize(("line", "reason"), [
    (event(groups=["siemsoar_rev_" + "b" * 40, "siemsoar_shadow"]), "other_revision"),
    (event(groups=[REV, "siemsoar_active"]), "revision_or_group_mismatch"),
    (event(rid="2", groups=[*TAGS, "suricata"], data={"alert": {"signature_id": 124}}), "signature_mismatch"),
    (event(rid="3", groups=[], data={"event_type": "alert"}), "unverified_mapping"),
    (event(rid="4", groups=[]), "unknown_origin"),
])
def test_unresolved(line, reason):
    out = project(line)
    assert out["excluded"] == {reason: 1}
    assert not out["groups"]


def test_archive_and_catalog(tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "ROOT", tmp_path)
    base = tmp_path / "logs/alerts/2020/Jan"
    base.mkdir(parents=True)
    data = b"\n".join([event("a", "2", [*TAGS, "suricata"], data={"alert": {"signature_id": 123}}),
                       event("b", "3", []), event("c", "4", []), event("d", "5", [])])
    (base / "ossec-alerts-01.json.gz").write_bytes(gzip.compress(data))
    vendor = tmp_path / "ruleset/rules"
    vendor.mkdir(parents=True)
    (vendor / "stock.xml").write_bytes(b'<rule id="3"/><rule id="4"/><rule id="4"/><rule id="5"/>')
    local = tmp_path / "etc/rules"
    local.mkdir(parents=True)
    xml = b'<rule id="5"/>'
    (local / "siemsoar_rules.xml").write_bytes(xml)
    args = ("sensor", START, START + 86401, MANAGED)
    with pytest.raises(ValueError):
        probe.observe(*args, "wrong")
    out = probe.observe(*args, hashlib.sha256(xml).hexdigest())
    assert out["files"] == {"2020-01-01": "read", "2020-01-02": "missing"}
    assert out["totals"] == {"installed_wazuh_id": 1, "shadow_suricata": 1}
    assert out["excluded"] == {"unknown_origin": 2}
    monkeypatch.setattr(probe, "READ_BYTES", 10)
    coverage = {}
    assert not list(probe.retained(START, START + 1, coverage))
    assert coverage == {"2020-01-01": "prefix_only"}


def test_watch(monkeypatch):
    messages = []
    monkeypatch.setattr(session_refresh, "emit", lambda name, **data: messages.append((name, data)))
    monkeypatch.setattr(intake, "collect", lambda guard: guard())
    session_refresh._intake(lambda: {"partial": True})

    def fail():
        raise ValueError("private")

    session_refresh._intake(fail)
    assert messages == [("intake_snapshot", {"report": {"partial": True}}),
                        ("intake_unavailable", {"error": "ValueError"})]


def test_published_observation_reconciles():
    report = json.loads(Path("lab/intake-observation.json").read_text(encoding="utf8"))
    assert report["partial"] and report["labels"] == "unknown" and report["actions"] == "none"
    assert report["omitted_groups"] == 0
    assert sum(report["totals"].values()) == sum(g["unique"] for g in report["groups"])
    assert report["counts"]["sensor_rows"] == (
        sum(report["totals"].values()) + sum(report["excluded"].values()) + report["counts"]["identical_repeats"]
    )
    assert sum(report["other_revision_by_rule"].values()) == report["excluded"]["other_revision"]
    assert all(item["quality"] == "unassessed" for item in report["shadow"])
