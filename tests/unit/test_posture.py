"""Accounting and provenance checks. Never start lab machines from tests."""
import json
import sqlite3
from contextlib import closing
from datetime import timedelta

import pytest

from evaluation import ROOT
from evaluation.monitoring.posture import link, public, totals_agree
from evaluation.monitoring.posture_probe import file_counts, index_result, inventory, markers
from tests.unit.test_triage import _subject


@pytest.mark.parametrize("body", [
    {}, {"count": 0}, {"count": 5, "_shards": {"total": 2, "successful": 1, "failed": 1}},
    {"count": 0, "_shards": {"total": 0, "successful": 0, "failed": 0}},
])
def test_missing_index_is_not_zero(body):
    assert index_result(body) == {"state": "incomplete", "documents": None}
    complete = {"count": 0, "_shards": {"total": 1, "successful": 1, "failed": 0}}
    assert index_result(complete) == {"state": "read", "documents": 0}


def test_partial_inventory_does_not_disclose_names():
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            CREATE TABLE sys_programs(name,scan_time);
            INSERT INTO sys_programs VALUES ('private-package','2026/11/01'), ('other','2026/12/01');
            CREATE TABLE sys_services(scan_time);
        """)
        result = inventory(db)
    assert result["packages"] == {"rows": 2, "oldest_row": "2026/11/01", "newest_row": "2026/12/01"}
    assert result["services"]["rows"] == 0 and result["processes"]["rows"] is None
    assert "private-package" not in json.dumps(result)


def test_logs_exclude_earlier_boot_and_stopped_modules():
    old, now = "2026/12/20 10:00:00", "2026/12/21 10:00:00"
    logs = [old + " wazuh-analysisd: INFO: Total rules enabled: '11'",
            now + " vulnerability-scanner: INFO: Vulnerability scanner module started.",
            now + " vulnerability-scanner: INFO: Stopping vulnerability_scanner module."]
    assert markers(logs, now) == {}
    logs.append(now + " wazuh-analysisd: INFO: Total rules enabled: '10'")
    assert markers(logs, now)["rules_enabled"] == 10


def test_disk_counts_are_not_runtime_counts(tmp_path):
    rules = tmp_path / "test.rules"
    engine = [{"rules_loaded": 2}]
    assert totals_agree(engine, {"test": file_counts(rules)}) is None
    rules.write_text("# comment\nalert sample\ndrop sample\n", encoding="utf8")
    files = {"test": file_counts(rules)}
    assert totals_agree(engine, files)
    assert totals_agree([{"rules_loaded": 3}], files) is False
    assert totals_agree(engine * 2, files) is None
    assert totals_agree(engine, {"test": {"unclassified": 2}}) is None


def test_current_context_requires_same_verified_asset(store):
    case, _, end, _ = _subject(store)
    subject = case["origin"]["entity"]["entity_hash"]
    receipts = {"rows": [{"case_id": case["case_id"], "opening": True, "state": "verified"}]}
    row = link([case], receipts, subject, end)
    assert row["linked"] == 1 and row["scope"] == "same_asset_current_context_only"
    assert case["case_id"] not in json.dumps(public({"context": row}))
    assert link([case], receipts, "other", end)["excluded"] == {"other_asset": 1}
    assert link([case], receipts, subject, end - timedelta(seconds=1))["excluded"] == {"future_event": 1}
    assert link([case], {"rows": []}, subject, end)["excluded"] == {"unverified_opening": 1}
    assert link([{**case, "sample": True}], receipts, subject, end)["linked"] == 0


def test_summary_has_no_private_case_or_cis_rows():
    snapshot = json.loads((ROOT / "lab/posture.json").read_bytes())
    assert "cases" not in snapshot["context"] and "checks" not in snapshot["sca"]
    assert snapshot["suricata_totals_agree"] == totals_agree(snapshot["suricata_engines"], snapshot["suricata_files"])
