"""Synthetic inputs exercise identity handling only. They are not detection measurements."""
import json
from copy import deepcopy
from unittest.mock import Mock

import pytest
from siemsoar import aws, pipeline
from siemsoar.detection.schema import normalize_event

from evaluation.evidence.correlation import correlate, evidence_reader
from tests.fixtures.events import SURICATA, WAZUH_FIM, guardduty_instance, guardduty_key
from tools import soarctl

BUCKET = "siemsoar-evidence-test"
PEER = "192.0.2.7"


def _events():
    finding = guardduty_instance()
    finding["detail"]["service"]["action"] = {
        "networkConnectionAction": {"remoteIpDetails": {"ipAddressV4": PEER}}}
    host, network = deepcopy(WAZUH_FIM), deepcopy(SURICATA)
    for event in (host, network):
        event.update(account=finding["detail"]["accountId"], region=finding["detail"]["region"])
    host["detail"].update(full_log="fixture", data={"srcip": PEER})
    network["detail"]["agent"]["ip"] = "10.0.1.10"
    network["detail"]["data"].update(src_ip=PEER, dest_ip="10.0.1.10")
    return finding, host, network


def _ingest(store, *events):
    keys = [pipeline.ingest(normalize_event(e), store, start=lambda _: "test")["case_id"] for e in events]
    return [{**store.get_case(k), "audit": store.list_audit(k)} for k in dict.fromkeys(keys)]


def test_related_replays_each_delivery_including_merged(store, capsys):
    client = aws.client("s3")
    client.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    finding, host, network = _events()
    recurrence = deepcopy(finding)
    recurrence["detail"]["service"].update(count=4, eventLastSeen="2026-10-06T10:10:00Z")
    cases = _ingest(store, network, finding, host, recurrence)
    before = deepcopy(cases)
    result = correlate(cases, verify=evidence_reader(client, BUCKET))
    assert cases == before and len(cases) == 3 and result["multi_source_groups"] == 1
    group, = result["groups"]
    assert group["sources"] == ["guardduty", "suricata", "wazuh"]
    assert len(group["shared_peer_hashes"]) == 1
    assert [r["source"] for r in group["timeline"]] == ["guardduty", "wazuh", "suricata", "guardduty"]
    assert group["timeline"][-1]["opening"] is False
    assert soarctl.main(["related", cases[0]["case_id"], "--verify-bucket", BUCKET]) == 0
    output = capsys.readouterr().out
    assert json.loads(output) == result
    assert all(value not in output for value in (PEER, "123456789012", "i-0abc1234def567890", "full_log"))
    cases[0]["origin"]["entity"]["peer_hash"] = "a" * 64
    cases[2]["origin"]["evidence"]["sha256"] = "0" * 64
    bad = correlate(cases, verify=evidence_reader(client, BUCKET))
    assert bad["excluded_counts"] == {"projection_mismatch": 1, "digest_mismatch": 1}
    assert not bad["groups"]


@pytest.mark.parametrize("field,value", [("region", "us-east-1"), ("account", "999999999999"), ("account", None)])
def test_account_or_region_boundary_even_with_same_peer(store, field, value):
    finding, host, _ = _events()
    host[field] = value
    result = correlate(_ingest(store, finding, host))
    assert not result["groups"]
    if not value:
        assert result["excluded_counts"] == {"missing_scope": 1}


def test_sensor_is_not_the_target_and_run_markers_are_isolated(store):
    finding, host, network = _events()
    network["detail"]["agent"]["ip"] = "10.0.1.20"
    host["detail"]["full_log"] = "run_id=simulation"
    cases = _ingest(store, finding, host, network, guardduty_instance(sample=True))
    result = correlate(cases)
    assert not result["groups"]
    assert result["excluded_counts"] == {"observer_only": 1, "sample": 1}
    cases[1]["run_id"] = "changed"
    assert correlate(cases)["excluded_counts"]["run_conflict"] == 1


def test_missing_history_duplicates_and_conflicting_scope(store):
    finding, host, network = _events()
    finding["region"] = "us-east-1"
    cases = _ingest(store, finding, host, network)
    cases[2]["origin"].pop("entity")
    result = correlate(cases + [deepcopy(cases[1])])
    assert result["excluded_counts"] == {"scope_conflict": 1, "missing_or_duplicate_delivery": 2,
                                         "missing_or_unsupported_identity": 1}
    assert not result["groups"]


def test_only_permanent_iam_key_and_never_export_credentials(store):
    first, second = guardduty_key(), guardduty_key(fid="second")
    second["detail"]["region"] = "us-east-1"
    second["detail"]["type"] = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.InsideAWS"
    cases = _ingest(store, first, second, guardduty_key(key="ASIAEXAMPLE", fid="third"))
    result = correlate(cases)
    assert result["excluded_counts"] == {"unverified_access_key": 1}
    assert result["groups"][0]["kind"] == "iam_access_key" and not result["multi_source_groups"]
    assert "AKIA" not in json.dumps(result)
    assert not correlate(cases, focus=cases[-1]["case_id"])["groups"]


def test_explicit_window_is_based_on_source_time_and_rejects_naive_dates(store):
    cases = _ingest(store, *_events())
    result = correlate(cases, since="2026-10-06T16:59:00+07:00", until="2026-10-06T10:05:00Z")
    assert result["groups"][0]["sources"] == ["guardduty", "wazuh"]
    assert result["excluded_counts"] == {"outside_window": 1}
    with pytest.raises(ValueError, match="timezone"):
        correlate(cases, since="2026-10-06")
    with pytest.raises(ValueError, match="precede"):
        correlate(cases, since="2026-10-07T00:00:00Z", until="2026-10-06T00:00:00Z")


def test_target_conflict_not_bridged_by_remote_ip(store):
    cases = _ingest(store, *_events())
    cases[1]["resource"]["id"] = cases[1]["resource_id"] = "i-99999999"
    result = correlate(cases)
    assert result["excluded_counts"] == {"target_conflict": 1}
    assert result["groups"][0]["sources"] == ["guardduty", "suricata"]


def test_index_pagination(store):
    store.table = Mock()
    store.table.query.side_effect = [{"Items": [{"case_id": "one"}], "LastEvaluatedKey": {"pk": "next"}},
                                    {"Items": [{"case_id": "two"}]}]
    assert len(store.cases_for_resource("instance")) == 2
    assert store.table.query.call_args.kwargs["ExclusiveStartKey"] == {"pk": "next"}


def test_direct_comparison_requires_replay_and_explicit_gap():
    with pytest.raises(ValueError, match="verify-bucket"):
        correlate([], focus="a", max_gap_seconds=0)
    with pytest.raises(ValueError, match="verify-bucket"):
        correlate([], focus="a", verify=False, max_gap_seconds=0)
    for gap in (-1, True, 1.5):
        with pytest.raises(ValueError, match="non-negative"):
            correlate([], focus="a", verify=Mock(), max_gap_seconds=gap)


def test_direct_comparison_cli_and_snapshot(store, capsys):
    aws.client("s3").put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    finding, host, network = _events()
    finding["detail"]["service"]["eventLastSeen"] = "2026-10-06T10:00:00Z"
    host["detail"]["timestamp"] = "2026-10-06T17:00:00.000+0700"
    host["detail"]["data"] = {}
    network["detail"]["data"]["src_ip"] = "192.0.2.8"
    cases = _ingest(store, finding, host, network)
    focus, other, last = [c["case_id"] for c in cases]
    options = ["--verify-bucket", BUCKET, "--max-gap-seconds", "300"]
    assert soarctl.main(["related", focus, *options]) == 0
    report = json.loads(capsys.readouterr().out)["direct_comparison"]
    assert report["state"] == "compared" and report["max_gap_seconds_inclusive"] == 300
    assert report["linked_case_count"] == 2 and report["linked_sources"] == ["suricata", "wazuh"]
    assert report["same_peer_sources"] == []
    assert [(r["case_id"], r["delta_microseconds"], r["peer_comparison"]) for r in report["links"]] == [
        (other, 0, "unavailable"), (last, 300_000_000, "different")]
    assert soarctl.main(["investigate", focus, *options, "--include-case", other, "--include-case", last,
                         "--reason", "test"]) == 0
    assert json.loads(capsys.readouterr().out)["direct_comparison"] == report


def test_no_transitive_links_or_fallback_anchor(store):
    client = aws.client("s3")
    client.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    finding, host, network = _events()
    finding["detail"]["service"]["eventLastSeen"] = "2026-10-06T10:00:00Z"
    host["detail"]["timestamp"] = "2026-10-06T10:02:30.000+0000"
    recurrence = deepcopy(finding)
    recurrence["detail"]["service"].update(count=4, eventLastSeen="2026-10-06T10:05:00Z")
    cases = _ingest(store, finding, host, network, recurrence)

    def compare(focus):
        return correlate(cases, verify=evidence_reader(client, BUCKET), focus=focus["case_id"],
                         max_gap_seconds=150)["direct_comparison"]

    a, b, c = cases
    result = compare(a)
    link, = result["links"]
    assert link["case_id"] == b["case_id"] and link["peer_comparison"] == "same"
    assert result["skipped_counts"] == {"outside_gap": 1, "same_case": 1}
    reverse = compare(b)
    # At 10:02:30 both 10:00 and 10:05 are exactly 150s away.
    assert [r["case_id"] for r in reverse["links"]].count(a["case_id"]) == 2
    assert len(reverse["links"]) == 3 and reverse["linked_case_count"] == 2
    assert reverse["linked_sources"] == reverse["same_peer_sources"] == ["guardduty", "suricata"]
    assert reverse["anchor_evidence_sha256"] == b["origin"]["evidence"]["sha256"]
    assert reverse["links"][0]["evidence_sha256"] == a["origin"]["evidence"]["sha256"]
    assert any(r["delta_microseconds"] == -150_000_000 for r in compare(c)["links"])
    a["origin"]["evidence"]["sha256"] = "0" * 64
    assert compare(a)["state"] == "anchor_unavailable" and not compare(a)["links"]
