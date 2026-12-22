"""Provider contract fixtures. Never contact external services or count tests as detection results."""
import json
from copy import deepcopy
from unittest.mock import Mock

import pytest
from siemsoar import aws, pipeline
from siemsoar.detection.schema import normalize_event

from evaluation.intel import intelligence as ti
from tests.fixtures.events import WAZUH_FIM, guardduty_instance
from tools import soarctl

IP = "8.8.8.8"
BUCKET = "siemsoar-evidence-test"
VT = {"data": {"id": IP, "type": "ip_address", "attributes": {"last_analysis_date": 1700000000,
               "last_analysis_stats": {"malicious": 0, "undetected": 10}, "ignored": "private-text"}}}
ABUSE = {"data": {"ipAddress": IP, "isPublic": True, "abuseConfidenceScore": 42, "totalReports": 7,
                  "numDistinctUsers": 4, "lastReportedAt": "2026-10-12T12:12:00Z", "reports": ["private-text"]}}


@pytest.fixture(autouse=True)
def transport(monkeypatch):
    for _, env, _ in ti.PROVIDERS.values():
        monkeypatch.setenv(env, "test-only-token")
    request = Mock(side_effect=AssertionError("unexpected outbound request"))
    monkeypatch.setattr(ti, "_get", request)
    return request


def _cases(store, *, sample=False, run=False):
    aws.client("s3").put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    finding = guardduty_instance(sample=sample)
    finding["detail"]["service"]["action"] = {
        "networkConnectionAction": {"remoteIpDetails": {"ipAddressV4": IP}}}
    host = deepcopy(WAZUH_FIM)
    host.update(account=finding["detail"]["accountId"], region=finding["detail"]["region"])
    host["detail"].update(full_log="run_id=test123" if run else "private-log", data={"srcip": IP})
    return [pipeline.ingest(normalize_event(e), store, start=lambda _: "test")["case_id"] for e in (finding, host)]


def _lookup(cid):
    return ["investigate", cid, "--verify-bucket", BUCKET, "--lookup-ip", IP,
            "--provider", "virustotal", "--provider", "abuseipdb"]


def test_dossier_is_read_only_and_requires_explicit_case_selection(store, tmp_path, capsys):
    first, second = _cases(store)
    assert soarctl.main(["investigate", first]) == 0
    solo = json.loads(capsys.readouterr().out)
    assert solo["case_ids"] == [first] and solo["intelligence"] is None
    assert solo["cases"][0]["audit"][0]["action"] == "case_created"
    path = tmp_path / "incident.json"
    args = ["investigate", first, "--include-case", second, "--out", str(path)]
    with pytest.raises(SystemExit):
        soarctl.main(args)
    args.extend(["--reason", "Compare both observations"])
    assert soarctl.main(args) == 0
    data = json.loads(path.read_bytes())
    assert data["group"]["sources"] == ["guardduty", "wazuh"]
    assert data["inclusion_reason"] == args[-1]
    with pytest.raises(SystemExit):
        soarctl.main(args)
    assert all(store.get_case(cid)["status"] == "NEW" for cid in (first, second))


def test_verified_peer_only_and_no_combined_score(store, transport, capsys):
    first, second = _cases(store)
    before = store.list_audit(first)
    transport.side_effect = [(200, json.dumps(obj).encode()) for obj in (VT, ABUSE)]
    args = _lookup(first) + ["--include-case", second, "--reason", "Shared peer", "--abuse-days", "7",
                             "--provider", "virustotal"]
    assert soarctl.main(args) == 0
    output = capsys.readouterr().out
    for sensitive in (IP, "test-only-token", "private-text", "private-log", "123456789012"):
        assert sensitive not in output
    intel = json.loads(output)["intelligence"]
    assert len(intel["delivery_hashes"]) == 2
    vt, abuse = intel["reports"]
    assert len(intel["links"]) == 4
    assert {link["delivery_hash"] for link in intel["links"]} == set(intel["delivery_hashes"])
    assert {link["response_sha256"] for link in intel["links"]} == {vt["response_sha256"], abuse["response_sha256"]}
    assert all(link["state"] in ("at_or_before_event", "after_event") for link in intel["links"])
    assert vt["values"]["last_analysis_stats"] == {"malicious": 0, "undetected": 10}
    assert abuse["values"]["abuseConfidenceScore"] == 42 and abuse["maxAgeInDays"] == 7
    assert all(r["status"] == "observed" and r["received_at"] and len(r["response_sha256"]) == 64 for r in (vt, abuse))
    assert transport.call_count == 2
    assert transport.call_args_list[0].args[:3] == ("www.virustotal.com", "/api/v3/ip_addresses/" + IP, "x-apikey")
    assert transport.call_args_list[1].args[:3] == ("api.abuseipdb.com", "/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=7", "Key")
    assert store.list_audit(first) == before


def test_unverified_wrong_peer_or_digest_does_not_leave_lab(store):
    first, _ = _cases(store)
    with pytest.raises(SystemExit):
        soarctl.main(["investigate", first, "--lookup-ip", IP, "--provider", "virustotal"])
    with pytest.raises(SystemExit):
        soarctl.main(["1.1.1.1" if v == IP else v for v in _lookup(first)])
    origin = store.get_case(first)["origin"]
    origin["evidence"]["sha256"] = "0" * 64
    store.update_case(first, origin=origin)
    with pytest.raises(SystemExit):
        soarctl.main(_lookup(first))


def test_sample_and_marked_run_are_never_looked_up(store):
    first, second = _cases(store, sample=True, run=True)
    for cid in (first, second):
        with pytest.raises(SystemExit):
            soarctl.main(_lookup(cid))


@pytest.mark.parametrize("value", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.2.5",
                                   "224.1.2.3", "fc00::1", "::1", "::ffff:8.8.8.8", "fe80::1%0", "example.com", "8.8.8.8/?x"])
def test_reject_internal_or_invalid_inputs(value):
    with pytest.raises(ValueError):
        ti.lookup("virustotal", value)


def test_missing_credentials_and_partial_failure(store, transport, monkeypatch, capsys):
    first, _ = _cases(store)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY")
    transport.side_effect = [(429, b"private-error")]
    assert soarctl.main(_lookup(first)) == 2
    rows = json.loads(capsys.readouterr().out)["intelligence"]["reports"]
    assert [row["status"] for row in rows] == ["not_configured", "rate_limited"]
    assert transport.call_count == 1 and not any("values" in r for r in rows)


@pytest.mark.parametrize("provider,body", [("virustotal", {"data": {**VT["data"], "id": "1.1.1.1"}}),
                                          ("virustotal", {"data": {"type": "ip_address", "id": IP, "attributes": {}}}),
                                          ("abuseipdb", {"data": {**ABUSE["data"], "abuseConfidenceScore": 101}}),
                                          ("abuseipdb", {"data": {**ABUSE["data"], "totalReports": False}})])
def test_wrong_or_incomplete_response(provider, body, transport):
    transport.side_effect = [(200, json.dumps(body).encode())]
    result = ti.lookup(provider, IP, days=30)
    assert result["status"] == "invalid_response" and "values" not in result


def test_redirect_timeout_and_non_json_do_not_leak_details(transport):
    transport.side_effect = [(302, b""), TimeoutError("test-only-token"), (200, b"<html>private-text")]
    rows = [ti.lookup("virustotal", IP) for _ in range(3)]
    assert [row["status"] for row in rows] == ["http_error", "transport_error", "invalid_response"]
    assert "test-only-token" not in json.dumps(rows) and "private-text" not in json.dumps(rows)
