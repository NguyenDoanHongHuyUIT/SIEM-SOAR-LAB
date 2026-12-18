import pytest
from handlers import ingest as ingest_handler
from siemsoar import pipeline
from siemsoar.detection import schema
from siemsoar.states import Status

from tests.fixtures import events as ev


def test_ingest_creates_case_and_starts_workflow(store, sfn):
    out = ingest_handler.handler(ev.guardduty_instance())
    assert out["action"] == "created"
    case = store.get_case(out["case_id"])
    assert case["status"] == "NEW" and case["response_plan"]["type"] == "ec2_isolate"
    assert case["execution_arn"].endswith(out["case_id"])
    assert sfn.started[0]["name"] == out["case_id"]
    assert '"approval_timeout"' in sfn.started[0]["input"]
    assert case["raw_ref"].startswith("raw/2026-10-06/guardduty-")


@pytest.mark.parametrize("sample_first", [True, False])
def test_sample_and_regular_finding_do_not_share_delivery_or_case(store, sfn, sample_first):
    first = ingest_handler.handler(ev.guardduty_instance(sample=sample_first))
    second = ingest_handler.handler(ev.guardduty_instance(sample=not sample_first))
    assert first["case_id"] != second["case_id"]
    for sample in [True, False]:
        assert ingest_handler.handler(ev.guardduty_instance(sample=sample))["action"] == "duplicate_delivery"
        out = ingest_handler.handler(ev.guardduty_instance(fid="again", sample=sample))
        assert out["action"] == "deduplicated"
        assert store.get_case(out["case_id"])["sample"] is sample


def test_duplicate_delivery_is_ignored(store, sfn):
    first = ingest_handler.handler(ev.guardduty_instance())
    again = ingest_handler.handler(ev.guardduty_instance())  # same finding id (EventBridge retry)
    assert again["action"] == "duplicate_delivery"
    assert store.get_case(first["case_id"])["alert_count"] == 1
    assert len(sfn.started) == 1


def test_new_finding_same_resource_is_deduplicated(store, sfn):
    first = ingest_handler.handler(ev.guardduty_instance(fid="f1"))
    second = ingest_handler.handler(ev.guardduty_instance(fid="f2"))
    assert second == {"case_id": first["case_id"], "action": "deduplicated"}
    assert store.get_case(first["case_id"])["alert_count"] == 2
    assert len(sfn.started) == 1
    assert "alert_deduplicated" in [a["action"] for a in store.list_audit(first["case_id"])]
    third = ingest_handler.handler(ev.guardduty_instance(fid="f3"))
    case = store.get_case(third["case_id"])
    assert len(case["merged_at"]) == 2 and all(t >= case["created_at"] for t in case["merged_at"])


def test_dedup_target_closed_opens_new_case(store, sfn):
    first = ingest_handler.handler(ev.guardduty_instance(fid="f1"))
    store.transition(first["case_id"], Status.NOTIFIED)
    store.transition(first["case_id"], Status.DISMISSED)
    second = ingest_handler.handler(ev.guardduty_instance(fid="f2"))
    assert second["action"] == "created" and second["case_id"] != first["case_id"]


def test_start_failure_keeps_one_recoverable_intent(store, sfn):
    sfn.fail_start = True
    alert = schema.normalize_event(ev.guardduty_instance(fid="f9"))
    with pytest.raises(RuntimeError):
        pipeline.ingest(alert)
    sfn.fail_start = False
    assert pipeline.ingest(alert)["action"] == "duplicate_delivery"
    case, = store.list_cases()
    assert case["status"] == "NEW" and not case.get("execution_arn")
    assert store.table.get_item(Key={"pk": "DISPATCH#" + case["case_id"], "sk": "DISPATCH"})["Item"]["payload"]


def test_orphaned_dedup_lock_does_not_block_new_alerts(store, sfn):
    """A crash between acquire_dedup and create_case leaves a lock pointing at a case that does not exist."""
    alert = schema.normalize_event(ev.guardduty_instance(fid="f1"))
    store.acquire_dedup(alert["dedup_key"], "C-never-created", 3600)
    out = pipeline.ingest(alert)
    assert out["action"] == "created" and out["case_id"] != "C-never-created"


def test_unsupported_event_ignored(sfn):
    assert ingest_handler.handler({"source": "aws.s3", "detail": {}})["action"] == "ignored"


def test_wazuh_and_suricata_cases(store, sfn):
    a = ingest_handler.handler(ev.WAZUH_FIM)
    b = ingest_handler.handler(ev.SURICATA)
    assert store.get_case(a["case_id"])["run_id"] == "run-20261006-01"
    assert store.get_case(b["case_id"])["source"] == "suricata"


def test_a_recurring_guardduty_finding_is_not_mistaken_for_a_redelivery(store, versioned_evidence):
    """GuardDuty re-publishes a recurring finding with the SAME id and a new updatedAt/service.count. Only an
    identical event (EventBridge at-least-once delivery) is a duplicate; observed on AWS with sample findings."""
    first = ev.clone(ev.guardduty_instance())
    first["detail"]["updatedAt"] = "2026-10-17T15:52:00.000Z"
    a = pipeline.ingest(schema.normalize_event(first), store, start=lambda cid: "arn:exec")
    assert pipeline.ingest(schema.normalize_event(ev.clone(first)), store,
                           start=lambda cid: "arn:exec")["action"] == "duplicate_delivery"
    again = ev.clone(first)
    again["detail"]["updatedAt"] = "2026-10-17T16:01:00.000Z"
    again["detail"]["service"]["count"] = 4
    b = pipeline.ingest(schema.normalize_event(again), store, start=lambda cid: "arn:exec")
    assert b["action"] == "deduplicated" and b["case_id"] == a["case_id"]
    assert store.get_case(a["case_id"])["alert_count"] == 2
    from siemsoar.analysis.explanation import decision_record, verify_evidence
    record = decision_record(store.get_case(a["case_id"]), store.list_audit(a["case_id"]))
    merged = next(row["origin"] for row in record["history"] if row["action"] == "alert_deduplicated")
    assert merged["delivery_id"] != record["origin"]["delivery_id"]
    assert merged["evidence"]["key"] != record["raw_ref"]
    assert verify_evidence(record, "siemsoar-evidence-test")
    assert list(record["merged_selection_replay"].values()) == ["match"]
    delivery = merged["delivery_id"]
    merged["delivery_id"] = record["origin"]["delivery_id"]
    assert not verify_evidence(record, "siemsoar-evidence-test")
    assert "duplicate_delivery" in record["evidence_checks"].values()
    merged["delivery_id"] = delivery
    original = merged["requested_plan"]
    merged["requested_plan"] = "altered"
    assert not verify_evidence(record, "siemsoar-evidence-test")
    assert list(record["merged_selection_replay"].values()) == ["mismatch"]
    merged["requested_plan"] = original
    merged["evidence"]["sha256"] = "0" * 64
    assert not verify_evidence(record, "siemsoar-evidence-test")
    assert "mismatch" in record["evidence_checks"].values()


def test_explain_preserves_rule_revision_and_scope_decision(store, sfn, capsys, versioned_evidence):
    import json

    from tools import soarctl

    event = ev.clone(ev.WAZUH_FIM)
    event["detail"]["rule"]["groups"].append("siemsoar_rev_deadbee")
    cid = ingest_handler.handler(event)["case_id"]
    store.update_case(cid, plan_note="protected target", response_plan={"type": "none"}, task_token="do-not-print")
    assert soarctl.main(["explain", cid, "--verify-bucket", "siemsoar-evidence-test"]) == 0
    output = capsys.readouterr().out
    assert "do-not-print" not in output and "full_log" not in output
    record = json.loads(output)
    assert record["origin"]["rule_revision"] == "deadbee"
    assert record["origin"]["requested_plan"] == "ec2_isolate"
    assert record["effective_plan"] == "none" and record["plan_note"] == "protected target"
    assert len(record["origin"]["policy_sha256"]) == 64


def test_missing_evidence_never_counts_as_verified(store, sfn, capsys, monkeypatch):
    import json

    from tools import soarctl

    monkeypatch.setattr(pipeline, "store_raw", lambda alert: None)
    cid = ingest_handler.handler(ev.guardduty_instance(sev=2))["case_id"]
    assert soarctl.main(["explain", cid, "--verify-bucket", "siemsoar-evidence-test"]) == 2
    record = json.loads(capsys.readouterr().out)
    assert record["evidence_checks"]["opening_alert"] == "unavailable"
    assert "Low" in record["origin"]["basis"] and record["effective_plan"] == "none"


@pytest.mark.parametrize("opening", [True, False])
def test_failed_audit_rolls_back_entire_delivery(store, sfn, monkeypatch, opening):
    if not opening:
        original = ingest_handler.handler(ev.guardduty_instance(fid="base"))["case_id"]
    client = store.table.meta.client
    write = client.transact_write_items

    def reject_audit(**kwargs):
        kwargs["TransactItems"][-1]["Put"]["ConditionExpression"] = "attribute_exists(pk)"
        return write(**kwargs)

    alert = schema.normalize_event(ev.guardduty_instance(fid="retry-me"))
    with monkeypatch.context() as patch:
        patch.setattr(client, "transact_write_items", reject_audit)
        with pytest.raises(RuntimeError, match="contention"):
            pipeline.ingest(alert, store)
    if opening:
        assert not store.list_cases() and not store.active_lock(alert["dedup_key"])
    else:
        assert store.get_case(original)["alert_count"] == 1
        assert len(store.list_audit(original)) == 1
    assert pipeline.ingest(alert, store)["action"] == ("created" if opening else "deduplicated")
    assert pipeline.ingest(alert, store)["action"] == "duplicate_delivery"
    assert len(sfn.started) == 1


@pytest.mark.parametrize("race", ["counter", "close", "same_delivery", "new_owner"])
def test_stale_read_rereads_before_commit(store, sfn, monkeypatch, race):
    base = None if race == "new_owner" else ingest_handler.handler(ev.guardduty_instance(fid="base"))["case_id"]
    event = schema.normalize_event(ev.guardduty_instance(fid="incoming"))
    commit = store.record_delivery

    def interleave(*args):
        monkeypatch.setattr(store, "record_delivery", commit)
        if race == "close":
            store.transition(base, Status.NOTIFIED)
            store.transition(base, Status.DISMISSED)
        elif race == "same_delivery":
            pipeline.ingest(event, store)
        else:
            pipeline.ingest(schema.normalize_event(ev.guardduty_instance(fid="other")), store)
        return commit(*args)

    monkeypatch.setattr(store, "record_delivery", interleave)
    result = pipeline.ingest(event, store)
    if race == "close":
        assert result["action"] == "created" and store.get_case(base)["alert_count"] == 1
        assert len(sfn.started) == 2
        return
    assert result["action"] == ("duplicate_delivery" if race == "same_delivery" else "deduplicated")
    assert len(sfn.started) == 1
    case, = store.list_cases()
    count = 3 if race == "counter" else 2
    assert case["alert_count"] == count
    assert sorted(a["detail"]["alert_count"] for a in store.list_audit(case["case_id"])
                  if a["action"] == "alert_deduplicated") == list(range(2, count + 1))


def test_repeated_delivery_batch_preserves_each_audit_once(store, sfn):
    from evaluation.evidence.provenance import lineage

    events = [ev.guardduty_instance(fid=f"fixture-{i}") for i in range(20)]
    results = [ingest_handler.handler(event)["action"] for event in [*events, *reversed(events)]]
    assert results.count("created") == 1 and results.count("duplicate_delivery") == 20
    assert results.count("deduplicated") == 19 and len(sfn.started) == 1
    case, = store.list_cases()
    case["audit"] = store.list_audit(case["case_id"])
    assert case["alert_count"] == len(events)
    links = lineage(case)["links"]
    assert len(links) == len({r["delivery_hash"] for r in links}) == len(events)


def test_merge_reads_only_required_fields_and_skips_dispatch(store, sfn, monkeypatch):
    cid = ingest_handler.handler(ev.guardduty_instance(fid="opening"))["case_id"]
    assert set(store.merge_target(cid)) == {"case_id", "status", "alert_count", "sample"}
    monkeypatch.setattr(pipeline.dispatch, "intent", lambda *_: pytest.fail("unexpected workflow request"))
    result = ingest_handler.handler(ev.guardduty_instance(fid="next"))
    assert result == {"action": "deduplicated", "case_id": cid}
    assert len(sfn.started) == 1
