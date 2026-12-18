"""Separate deterministic lab observations from live trial scoring."""
import json
from datetime import datetime, timedelta

import pytest
from siemsoar import aws

from evaluation import ROOT
from evaluation.evidence.correlation import correlate, evidence_reader
from lab.capture import inputs, sha
from lab.replay import validate_capture
from tests.unit.test_correlation import BUCKET, _events, _ingest

PLAN = (ROOT / "lab/replay.json").read_bytes()


@pytest.mark.parametrize("different_account", [False, True])
def test_frozen_pair_boundaries(store, versioned_evidence, different_account):
    criteria = json.loads(PLAN)["correlation"]
    finding, host, network = _events()
    finding["detail"]["service"]["eventLastSeen"] = "2026-10-06T10:00:00Z"
    host["detail"]["timestamp"] = "2026-10-06T10:02:30.000+0000"
    if different_account:
        host["account"] = "999999999999"
    cases = _ingest(store, finding, host, network)
    direct = correlate(cases, verify=evidence_reader(aws.client("s3"), BUCKET), focus=cases[0]["case_id"],
                       max_gap_seconds=criteria["fixture_gap_seconds"])["direct_comparison"]
    assert direct["state"] == "compared"
    key = "fixture_wrong_account_links" if different_account else "fixture_direct_links"
    assert len(direct["links"]) == criteria[key]
    if not different_account:
        assert direct["links"][0]["source"] == "wazuh"
    assert direct["skipped_counts"]["outside_gap"] == 1


def test_capture_excludes_missing_duplicate_reordered_and_uncommitted_inputs():
    logs = inputs(json.loads(PLAN))
    timestamp = (datetime.fromisoformat(json.loads(PLAN)["frozen_at"]) + timedelta(seconds=1)).isoformat()
    header = {"plan_sha256": sha(PLAN), "started": timestamp, "nonce": "fixture"}
    rows = [{"elapsed_ms": 1, "alert": {"location": f"dacn-replay-fixture-{i}", "id": str(i), "timestamp": timestamp,
                                        "agent": {"id": "000"}, "full_log": log}} for i, log in enumerate(logs)]

    def check(h, records):
        return validate_capture(PLAN, b"\n".join(json.dumps(r).encode() for r in [h, *records]))

    assert check(header, rows)[1] == rows
    for invalid in [rows[:-1], rows[::-1], [*rows[:-1], rows[0]]]:
        with pytest.raises(ValueError):
            check(header, invalid)
    with pytest.raises(ValueError):
        check(dict(header, plan_sha256="unbound"), rows)
    rows[1]["alert"]["id"] = "0"
    with pytest.raises(ValueError):
        check(header, rows)
