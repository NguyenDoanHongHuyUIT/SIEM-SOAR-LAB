import json

import pytest
from siemsoar.detection.schema import normalize_event

from evaluation import evaluate as ev
from evaluation.dashboard import render_dashboard
from tests.fixtures.events import guardduty_instance, guardduty_key
from tests.fixtures.trials import trials


def test_f1_uses_raw_counts_and_needs_both_rates():
    def run(malicious, detected):
        return {"malicious": malicious, "expect": [{"source": "wazuh", "rule_id": "1"}] if malicious else [],
                "siem_alerts": [{"rule_id": "1"}] if detected else []}

    positive = run(True, True)
    missed = run(True, False)
    false_alarm = run(False, True)
    for runs, expected in [
        ([positive], None),
        ([false_alarm], None),
        ([missed, false_alarm], 0),
        ([positive, missed, missed, false_alarm], .4),
    ]:
        assert ev.detection_quality(trials(runs), {"wazuh-1": {"rule_id": "1"}})["rules"]["1"]["f1"] == expected
    row = {"tp": 2, "fp": 0, "human_fp": 1, "shadow_violation": 1, "fn": 1, "precision": .5, "recall": .667}
    assert ev._with_intervals(row, ("fp", "human_fp", "shadow_violation"))["f1"] == .571


def test_dashboard_escapes_untrusted_fields_and_excludes_raw_data():
    case = {"case_id": "C-test", "source": "guardduty", "rule_id": "</td><script>alert(1)</script>",
            "status": "DISMISSED", "sample": True, "origin": {"evidence": {"key": "private-key", "sha256": "digest"}},
            "extra": {"secret": "private-key"}, "response_plan": {"type": "none", "params": {"key": "private-key"}}}
    m = ev.compute_metrics([case], [])
    dashboard = render_dashboard(m)
    assert "<script>alert" not in dashboard and "&lt;script&gt;" in dashboard
    assert "private-key" not in dashboard and "private-key" not in json.dumps(m["case_review"])
    assert "Mẫu thử" in dashboard and "Có mã băm" in dashboard and "Chưa đủ dữ liệu" in dashboard


def test_dashboard_offline(tmp_path):
    data = tmp_path / "empty.json"
    data.write_text("[]")
    assert ev.main(["--offline", str(data), str(data), "--out", str(tmp_path)]) == 0
    report = next(tmp_path.glob("*/dashboard.html"))
    assert "Chưa có luật" in report.read_text(encoding="utf-8")
    assert report.with_name("metrics.md").exists() and report.with_name("metrics.json").exists()


@pytest.mark.parametrize(("event", "expected", "params"), [
    (guardduty_instance(sev=2), "none", {}),
    (guardduty_instance(sev=5), "ec2_isolate", {"instance_id": "i-0abc1234def567890"}),
    (guardduty_instance(sev=8), "ec2_isolate", {"instance_id": "i-0abc1234def567890"}),
    (guardduty_instance(instance_id="invalid"), "none", {}),
    (guardduty_key(key="example-key"), "iam_key_disable", {"user_name": "lab-alice", "access_key_id": "example-key"}),
    (guardduty_key(key="ASIA" + "A" * 16), "none", {}),
])
def test_initial_policy_with_synthetic_alerts(event, expected, params):
    # Policy regression only. Never add synthetic examples to the operational accuracy denominator.
    alert = normalize_event(event)
    assert alert["response_plan"]["type"] == expected
    assert alert["response_plan"].get("params", {}) == params
    assert alert["plan_basis"]


def test_compact_views_keep_all_cases_and_escape_unknown_rules():
    states = ["NEW", "NOTIFIED", "FAILED", "EXPIRED", "ACKNOWLEDGED", "DISMISSED", "RESTORED"]
    cases = [{"case_id": f"C-{i}", "source": "guardduty", "rule_id": "<unknown>",
              "status": state, "sample": True} for i, state in enumerate(states)]
    html = render_dashboard(ev.compute_metrics(cases, []), live=True)
    assert html.count('class="incident"') == len(cases)
    assert 'Đang xử lý<strong>2' in html
    assert 'Lỗi / hết hạn<strong>2' in html
    assert 'Đã đóng<strong>3' in html
    assert 'id="analysis" class="view" hidden' in html and 'id="rules" class="view" hidden' in html
    assert '<unknown>' not in html and '&lt;unknown&gt;' in html


def test_log_feed_includes_older_and_undated_entries_in_time_order():
    from evaluation.activity import recent

    events = [{"time": f"2026-12-15T00:00:{i:02d}Z", "action": f"status:{i}"} for i in range(12)]
    events.extend([{"time": None, "action": "<undated>"},
                   {"time": "2026-12-15T05:00:00+07:00", "action": "earliest"}])
    feed = recent([{"case_id": "c", "title": "Original", "source": "wazuh", "trace": {"timeline": events},
                    "attribution": {"kind": "unknown"}}])
    assert feed.count('class="activity"') == len(events)
    assert feed.index("status:11") < feed.index("status:0") < feed.index("earliest") < feed.index("&lt;undated&gt;")
    assert "15/12/26 07:00:11" in feed and "2026-12-15T00:00:11Z" in feed
