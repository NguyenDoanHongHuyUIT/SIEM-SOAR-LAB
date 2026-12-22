"""Fixtures exercise accounting, never detection performance."""
from copy import deepcopy

import pytest
from siemsoar import aws

from evaluation.evidence.correlation import evidence_reader
from evaluation.validation import validate
from tests.unit.test_correlation import BUCKET, _events, _ingest


def trial(malicious=True):
    plan = {"run_id": "r", "kind": "test", "scenario": "s", "malicious": malicious,
            "expect": [{"source": s, "rule_id": str(i)} for i, s in enumerate(("wazuh", "suricata"))]}
    return {**plan, "target": "host", "predeclared": {**deepcopy(plan), "recorded_at": "2026-01-01T00:00:00Z"},
            "started_at": "2026-01-01T00:00:01Z", "ended_at": "2026-01-01T00:01:00Z",
            "result": {"observed_cases": ["c"]}, "siem_alerts": [{"rule_id": "1"}]}


def opening():
    return {"case_id": "c", "source": "wazuh", "rule_id": "0", "resource_id": "host", "sample": False,
            "created_at": "2026-01-01T00:00:12Z", "event_time": "2026-01-01T07:00:09+07:00"}


def test_separate_receipts_and_siem_observations():
    report = validate([opening()], [trial()], set())
    a, b = report["trials"][0]["rows"]
    assert (a["label"], a["siem_rule_seen"]) == ("fn", True)
    assert (b["label"], b["siem_rule_seen"]) == ("tp", False)
    assert report["co_observation"][0]["not_both_observed"] == 1
    assert report["case_openings_by_source"]["suricata"]["recall"] == 0
    assert report["event_to_case"]["seconds_by_source"]["wazuh"]["mean"] == 3
    assert report["benign"]["fraction"] is None


def test_benign_fraction_counts_each_run_once():
    run = trial(False)
    run["result"]["observed_cases"].append("other")
    cases = [opening(), {**opening(), "case_id": "other"}]
    report = validate(cases, [run], set())
    assert report["benign"] == {"runs": 1, "runs_with_fp": 1, "fraction": 1}
    assert report["case_openings_by_source"]["wazuh"] == {"counts": {"fp": 1}, "recall": None}


@pytest.mark.parametrize("change,reason", [
    ({"sample": True}, "sample"), ({"predeclared": None}, "no_snapshot"),
    ({"expect": []}, "changed_expectation"), ({"result": {}}, "missing_observation"),
    ({"target": None}, "missing_target"), ({"observation_error": "error"}, "invalid_run"),
    ({"result": {"observed_cases": []}}, "observation_mismatch")])
def test_unusable_observations(change, reason):
    report = validate([opening()], [{**trial(), **change}], set())
    assert report["exclusion_counts"] == {reason: 1}
    assert not report["trials"] and not report["case_openings_by_source"]


def test_clock_and_canary():
    report = validate([{**opening(), "event_time": "2027-01-01T00:00:00Z"}], [], set())
    assert report["event_to_case"]["excluded"] == {"negative_delay": 1}
    assert validate([opening()], [trial()], {"0"})["exclusion_counts"] == {"canary_rule": 1}


def test_pair_requires_replayed_openings(store):
    client = aws.client("s3")
    client.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    cases = _ingest(store, *_events()[1:])
    run = trial()
    run.update(target=cases[0]["resource_id"], started_at=min(c["created_at"] for c in cases),
               ended_at=max(c["created_at"] for c in cases))
    run["result"]["observed_cases"] = [c["case_id"] for c in cases]
    run["expect"] = [{"source": c["source"], "rule_id": c["rule_id"]} for c in cases]
    run["predeclared"]["expect"] = deepcopy(run["expect"])

    def check(gap):
        report = validate(cases, [run], set(), verify=evidence_reader(client, BUCKET), gap=gap)
        return report["trials"][0]["pairs"][0]["state"]

    assert check(300) == "linked"
    assert check(299) == "no_direct_link"
    cases[0]["origin"]["evidence"]["sha256"] = "0" * 64
    assert check(300) == "incomplete_evidence"


def test_response_intervals_require_unique_ordered_non_simulated_stages():
    from evaluation.validation import response_intervals

    actions = ["case_created", "notified:approval", "decision:approval:approve", "status:ISOLATED"]
    rows = [{"action": action, "ts": f"2026-01-01T00:00:0{i}Z"} for i, action in enumerate(actions)]
    rows[-1]["detail"] = {"dry_run": False}
    case = {**opening(), "audit": rows}
    data = response_intervals([case, dict(case, dry_run=True), dict(case, audit=rows + rows[:1]),
                               dict(case, audit=[*rows[:-1], dict(rows[-1], ts=rows[0]["ts"])])], set())
    assert data["seconds"]["approval_to_isolated"]["p50"] == 1
    assert data["seconds"]["opening_to_isolated"]["n"] == 1
    assert data["excluded"] == {"simulation_or_unknown": 1, "missing_or_multiple_stages": 1, "invalid_times": 1}
    assert response_intervals([], set())["seconds"]["approval_to_isolated"]["p50"] is None


def test_published_release_is_not_assumed_active():
    from evaluation.validation import observed_release
    from simulation.runner import parse_siem_alerts

    sha = "a" * 40
    base = "100112\t2026-10-06T10:00:30.123+0000"
    tagged = parse_siem_alerts(base + "\t" + sha)
    short = parse_siem_alerts(base + "\t" + sha[:12])
    assert observed_release(short, sha)["state"] == "prefix_only"
    legacy = parse_siem_alerts(base)
    ambiguous = parse_siem_alerts(base + "\tabcdef012345,123456789abc")
    assert observed_release(tagged, sha)["state"] == "match"
    assert observed_release(tagged, "b" * 40)["state"] == "mismatch"
    assert observed_release(tagged, None)["state"] == "no_pointer"
    assert observed_release(legacy, sha)["state"] == "unavailable"
    assert observed_release(tagged + legacy, sha)["state"] == "incomplete"
    assert observed_release(ambiguous, sha)["state"] == "conflict"
    assert observed_release(tagged + [{"rule_revision": "b" * 40}], sha)["state"] == "conflict"


def test_benign_shadow_opening_counts_as_a_noisy_run():
    run = trial(False)
    run["expect"][0]["case"] = False
    run["predeclared"]["expect"][0]["case"] = False
    report = validate([opening()], [run], set())
    assert next(r for r in report["trials"][0]["rows"] if r["source"] == "wazuh")["label"] == "shadow_violation"
    assert report["benign"]["runs_with_fp"] == 1


def test_a_cut_ssm_answer_is_an_error_and_a_busy_day_still_fits():
    from simulation import runner

    run = {"target": "i-06c071a9fc8745d6c", "started_at": "2026-10-19T07:43:44Z",
           "ended_at": "2026-10-19T07:43:54Z", "settle_seconds": 120}
    row = "100110\t2026-10-19T07:43:50.123+0000\t" + "a" * 40 + "\n"
    r = object.__new__(runner.Runner)
    r.instance = lambda role: "i-0a00036dcb9d8047f"
    r.ssm_run = lambda *a, **k: row * 284   # alerts of the busiest host and day on the lab, 2026-10-19
    assert len(r.siem_alerts(run)) == 284
    r.ssm_run = lambda *a, **k: (row * 1000)[:runner.SSM_OUTPUT_LIMIT]
    with pytest.raises(ValueError, match="incomplete SSM observation"):
        r.siem_alerts(run)
    assert "siemsoar_rev_" in runner.siem_alerts_command(run["target"])


def test_manager_command_preserves_full_revisions_and_conflicts(tmp_path):
    import json
    import shutil
    import subprocess

    from simulation.runner import parse_siem_alerts, siem_alerts_command

    if not shutil.which("jq") or not shutil.which("sh"):
        pytest.skip("requires the manager's jq and shell")
    host = "i-06c071a9fc8745d6c"
    tag = "siemsoar_rev_" + "a" * 40
    other = tag[:-1] + "b"
    groups = [[tag], [other], [tag, other], [tag + "invalid"], [], [tag, tag]]
    path = tmp_path / "alerts.json"
    path.write_text("".join(json.dumps({"agent": {"name": host}, "timestamp": "2026-10-19T07:43:50.123+0000",
                                        "rule": {"id": "100110", "groups": ["siemsoar", *items]}}) + "\n"
                            for items in groups))
    cmd = siem_alerts_command(host).replace("/var/ossec/logs/alerts/alerts.json", "alerts.json")
    rows = parse_siem_alerts(subprocess.check_output(["sh", "-c", cmd], text=True, cwd=tmp_path))
    assert len(rows) == 6
    assert rows[0]["rule_revision"] == rows[5]["rule_revision"] == "a" * 40
    assert rows[1]["rule_revision"] == "a" * 39 + "b"
    assert rows[2]["revision_conflict"] and rows[3]["revision_conflict"]
    assert "rule_revision" not in rows[4]
    path.unlink()
    assert subprocess.run(["sh", "-c", cmd], cwd=tmp_path).returncode != 0


def test_pipeline_only_evidence_exposes_drift_without_scoring_detection():
    run = dict(trial(False), evaluation_scope="pipeline_only", rules_release="a" * 40,
               siem_alerts=[{"rule_id": "100110", "rule_revision": "b" * 40}])
    report = validate([opening()], [run], set())
    excluded, = report["excluded"]
    assert excluded["reason"] == "pipeline_only" and excluded["wazuh_release"]["state"] == "mismatch"
    assert not report["trials"] and report["benign"]["fraction"] is None


def test_live_shadow_observation_matches_predeclared_protocol():
    import hashlib
    import json
    from datetime import datetime

    from evaluation import ROOT
    from evaluation.validation import observed_release

    content = (ROOT / "lab/shadow-check.json").read_bytes()
    plan = json.loads(content)
    row = json.loads((ROOT / "lab/shadow-observation.json").read_bytes())
    assert hashlib.sha256(content).hexdigest() == row["plan_sha256"]
    assert row["scope"] == plan["scope"] == "live_pipeline_only"
    assert row["rule_id"] == plan["rule_id"] and row["lifecycle"] == plan["lifecycle"]
    assert all(row[k] is True for k in ("agent_match", "path_match", "digest_before_match",
                                       "digest_after_match", "digest_changed"))
    parse = datetime.fromisoformat
    check = row["case_check"]
    assert parse(row["start"]) <= parse(row["observed_alert"]) <= parse(check["at"])
    assert (parse(check["at"]) - parse(row["write_completed"])).total_seconds() >= plan["settle_seconds"]
    assert check["matching_receipts"] == check["matching_index_rows"] == plan["expected"]["soar_deliveries"]
    assert row["release_comparison"] == observed_release([{"rule_revision": row["xml"]["observed"]}],
                                                         row["published_revision"])
    assert row["xml"]["actual_xml_sha256"] == row["xml"]["observed_xml_sha256"]


def test_benign_fim_evidence_consistency():
    """Check the archived observations, not the accuracy of a deployed sensor."""
    import hashlib
    import json
    from collections import Counter
    from datetime import datetime, timedelta

    from evaluation import ROOT
    from simulation.runner import in_window

    raw = (ROOT / "lab/fim-control-plan.json").read_bytes()
    plan = json.loads(raw)
    report = json.loads((ROOT / "lab/fim-observation.json").read_bytes())
    assert report["plan_sha256"] == hashlib.sha256(raw).hexdigest()
    for snapshot in (report["before"], report["after"]):
        assert snapshot["published"] == plan["revision"]
        assert snapshot["manager"][2] == plan["manager_xml_sha256"]
        assert snapshot["sensor"][-2:] == ["status='connected'", "clean"]
    assert report["before"]["manager"] == report["after"]["manager"]
    assert report["before"]["sensor"] == report["after"]["sensor"]
    trials = report["trials"]
    assert len(set(t["run_id"] for t in trials)) == len(trials) == plan["repetitions"]
    parse = datetime.fromisoformat
    previous_end = parse(report["before"]["at"])
    for t in trials:
        assert previous_end < parse(t["started_at"]) <= parse(t["ended_at"])
        assert parse(t["recorded_at"]) <= parse(t["started_at"])
        assert t["settle_seconds"] == plan["settle_seconds"]
        previous_end = parse(t["ended_at"]) + timedelta(seconds=t["settle_seconds"])
        assert not t["execution_error"] and not t["observation_error"]
        assert t["cases"] == plan["expected_cases"]
        assert t["rules_release"] == plan["revision"]
        assert t["revision"] == {"observed": [plan["revision"]], "state": "match", "untagged": 0, "conflicts": 0}
        alerts = t["manager_alerts"]
        assert alerts == in_window(alerts, t["started_at"], t["ended_at"], t["settle_seconds"])
        assert Counter(a["rule_id"] for a in alerts) == t["counts"]
        assert all(a["lifecycle"] == "shadow" for a in alerts)
        assert plan["unexpected_active"] not in t["counts"]
        assert plan["expected_shadow_exception"] in t["counts"]
        for a in alerts:
            if a["rule_id"] in plan["unexpected_benign_triggers"]:
                assert a["event"] == "modified"
                assert a["path"] == {"100100": "/etc/passwd", "100102": "/etc/shadow"}[a["rule_id"]]
    assert previous_end <= parse(report["after"]["at"]) < parse(report["stopped_at"])
    for rid in plan["unexpected_benign_triggers"]:
        rate = report["benign_trigger"][rid]
        assert rate["trials"] == len(trials)
        assert rate["count"] == sum(rid in t["counts"] for t in trials)
        assert rate["rate"] == rate["count"] / rate["trials"]
