"""Counterexamples for scoring and leakage, independent of the archived trial."""
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest

from evaluation.monitoring.fim import compare, profile
from evaluation.monitoring.fim_read import observe, read_today

START = datetime(2026, 12, 22, tzinfo=UTC)
REVISION = "b" * 40


def event(seconds, writer="/usr/bin/a"):
    return {"time": (START + timedelta(seconds=seconds)).isoformat(), "writer": writer, "path": "p",
            "revision": REVISION}


def test_no_learning_from_batch_or_matches_from_missing_context():
    history = [event(-3), event(-2, None), event(-1)]
    batch = [event(1, "new"), event(2, "new"), event(3, None), event(4)]
    rows = profile(history, batch, START.isoformat(), REVISION)
    assert [r["historical_share"] for r in rows] == [0, 0, None, 1]
    assert rows[0]["prior_rows"] == 3 and rows[0]["prior_known_writer"] == 2
    assert profile([], batch, START.isoformat(), REVISION)[0]["historical_share"] is None
    assert all(r["intent"] == "unassessed" for r in rows)
    with pytest.raises(ValueError):
        profile([event(0)], batch, START.isoformat(), REVISION)
    with pytest.raises(ValueError):
        profile(history, [dict(event(1), revision="different")], START.isoformat(), REVISION)


def test_independent_reference_detects_misses_duplicates_and_false_alarms():
    plan = dict(paths=["p"], window_seconds=30, gap_seconds=5, revision=REVISION)
    windows = [dict(start=event(t)["time"], end=event(t + 30)["time"], command="b",
                    before={"p": [0] * 5}, after={"p": [changed] * 5})
               for t, changed in ((0, 1), (35, 0), (70, 1), (105, 0))]
    alerts = [event(0), event(0), event(30), event(40)]
    result = compare(plan, windows, alerts)
    assert result["file_change"] == dict(tp=1, tn=1, fp=1, fn=1, recall=0.5, false_positive_rate=0.5)
    assert result["outside_windows"] == 1
    assert result["writer_agreement"] == {"unassessed": 1, "disagree": 1}
    assert compare(plan, windows[1:2], [])["file_change"]["recall"] is None
    with pytest.raises(ValueError):
        compare(plan, windows * 2, alerts)
    windows[0]["after"] = {}
    with pytest.raises(ValueError):
        compare(plan, windows, alerts)


def test_reader_rejects_ambiguous_evidence():
    runner = Mock()
    runner.rules_release.return_value = REVISION
    runner.instance.return_value = "i-12345678"
    runner.ssm_run.return_value = "x" * 23000
    with pytest.raises(ValueError, match="truncation"):
        observe(runner, None)
    runner.ssm_run.return_value = ""
    baseline = observe(runner, None)
    baseline["history"] = [event(-1)]
    baseline["cutoff"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    with pytest.raises(ValueError):
        observe(runner, baseline)
    with pytest.raises(ValueError):
        read_today(runner, "manager", "bad-id", REVISION)
