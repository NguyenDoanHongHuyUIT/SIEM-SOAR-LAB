import json
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError
from handlers.enrich import resolve_agent
from siemsoar.analysis import scope
from siemsoar.analysis.explanation import origin_of
from siemsoar.detection.schema import PLAN_IAM, normalize_event

from evaluation.assurance import detector, report, review_dlq
from evaluation.monitoring.telemetry import delivery_health, read_metrics
from tests.fixtures.events import SURICATA, WAZUH_FIM, clone, guardduty_instance
from tools import rulesctl


@pytest.mark.parametrize("extra", [["resp_none"], ["siemsoar_shadow"], ["siemsoar_rev_1111111", "siemsoar_rev_2222222"]])
def test_conflicting_groups(extra):
    event = clone(WAZUH_FIM)
    event["detail"]["rule"]["groups"].extend(extra)
    alert = normalize_event(event)
    assert alert["response_plan"]["type"] == "none"
    assert origin_of(alert, None)["selection"]["rejected"] == "conflicting_rule_groups"


def test_markers_and_lifecycle():
    event = clone(WAZUH_FIM)
    event["detail"].update(full_log="run_id=abcd", data={"msg": "run_id=efgh"})
    event["detail"]["rule"]["groups"] = ["resp_ec2_isolate"]
    alert = normalize_event(event)
    assert alert["run_id"] is None and origin_of(alert, None)["run_id_conflict"]
    assert alert["response_plan"]["rejected"] == "missing_lifecycle"


def test_exact_manifest_and_sid(tmp_path):
    manifest = rulesctl.build(tmp_path, "abc1234")
    event = clone(SURICATA)
    rule = event["detail"]["rule"]
    rule["groups"] = ["suricata", "siemsoar_shadow", "resp_none", "siemsoar_rev_abc1234"]
    origin = origin_of(normalize_event(event), None)
    assert detector(origin, [manifest])["kind"] == "et-open"
    assert detector(origin, [manifest, manifest])["kind"] == "unknown"
    assert detector(origin, [])["kind"] == "unknown"
    origin["selection"]["signature_id"] = 1
    assert detector(origin, [manifest])["kind"] == "unknown"
    event = clone(WAZUH_FIM)
    event["detail"]["rule"]["id"] = "100110"
    event["detail"]["rule"]["groups"].append("siemsoar_rev_abc1234")
    match = detector(origin_of(normalize_event(event), None), [manifest])
    assert match["kind"] == "project" and match["wraps"] == [5902]


def test_ambiguous_lookup_stops(monkeypatch):
    lookup = Mock(return_value=[{"id": "a"}, {"id": "b"}])
    monkeypatch.setattr("handlers.enrich.response.find_instances_where", lookup)
    result, _ = resolve_agent({"unresolved": {"agent_ip": "10.0.0.1", "agent_name": "test"},
                               "resolve_via": ["private_ip", "name_tag"]})
    assert result is None and lookup.call_count == 1


def test_shadow_never_calls_aws(monkeypatch):
    monkeypatch.setattr("siemsoar.aws.client", Mock(side_effect=AssertionError))
    facts = {"instance_exists": True, "protected": False, "workload": True}
    event = guardduty_instance()
    items = [{"event": event, "facts": facts}, {"event": event, "facts": {"instance_exists": 1}},
             {"event": event, "facts": {**facts, "protected": True}},
             {"event": guardduty_instance(sample=True), "facts": facts}, {}]
    a, b, c, d, e = report(events=items)["shadow"]["rows"]
    assert a["decision"]["effective"] == "ec2_isolate" and a["state"] == "no_history"
    assert b["decision"]["complete"] is False and b["decision"]["effective"] == "none"
    assert c["decision"]["reason"] == "protected" and c["decision"]["effective"] == "none"
    assert d["decision"]["reason"] == "provider_sample" and d["detector"]["kind"] == "native"
    assert e["state"] == "invalid_event"
    iam = scope.evaluate({"type": PLAN_IAM}, {"allowed_prefix": True, "user_exists": True, "key_active": False})
    assert iam["effective"] == "none" and iam["reason"] == "key_active"


def test_reconcile_merged_and_missing_history():
    event = guardduty_instance()
    origin = origin_of(normalize_event(event), None)
    case = {"case_id": "a", "source": "wazuh", "rule_id": "100110", "alert_count": 2,
            "audit": [{"action": "alert_deduplicated", "detail": {"origin": origin}}]}
    items = [{"event": event}, {"event": guardduty_instance(fid="other")}]
    result = report([case], events=items)
    assert result["shadow"]["states"] == {"observed_id": 1, "not_observed": 1}
    assert result["history"]["missing_delivery_id"] == 1
    assert result["history"]["detectors"] == {"unknown": 1, "native": 1}
    assert report([case], events=items * 2)["shadow"]["states"] == {"ambiguous": 4}
    assert report([case])["shadow"] is None


def test_missing_metrics_are_not_zero():
    client = Mock()
    client.describe_alarms.return_value = {"MetricAlarms": []}
    client.get_metric_statistics.side_effect = [
        {"Datapoints": [{"Timestamp": datetime.now(UTC), "Sum": 0}]},
        ClientError({"Error": {"Code": "AccessDenied"}}, "GetMetricStatistics"),
        *[{"Datapoints": []} for _ in range(10)]]
    series = read_metrics(client, "test")["series"]
    assert series["guardduty.Invocations"]["value"] == 0
    assert series["guardduty.FailedInvocations"]["status"] == "unavailable"
    assert series["workflow"]["status"] == "unavailable"
    assert series["ingest.Errors"]["value"] is None and series["ingest.Errors"]["status"] == "no_data"


def test_dlq_review_is_local_and_keeps_payload_private():
    event = guardduty_instance()
    origin = origin_of(normalize_event(event), None)
    case = {"case_id": "a", "source": "wazuh", "rule_id": "100110", "alert_count": 2,
            "audit": [{"action": "alert_deduplicated", "detail": {"origin": origin}}]}
    history = report([case])["history"]
    items = [{"Body": json.dumps(event), "MessageAttributes": {"RequestID": {}, "ErrorCode": {}}},
             {"Body": json.dumps(guardduty_instance(fid="other")),
              "MessageAttributes": {"RULE_ARN": {}, "ERROR_CODE": {}}},
             {"Body": "secret-content"}]
    result = review_dlq({"Messages": items}, history)
    assert result["states"] == {"observed_id": 1, "not_observed": 1, "invalid_event": 1}
    assert [r["attribute_hint"] for r in result["rows"]] == ["lambda", "eventbridge", "unknown"]
    assert result["rows"][0]["case_id"] == "a" and not result["rows"][0]["execution_recorded"]
    assert all(k not in json.dumps(result) for k in ("secret-content", "Body", "accountId"))
    assert review_dlq({"Messages": items * 2}, history)["states"]["ambiguous"] == 4


def test_delivery_health_is_passive_and_reports_drift():
    events, fn, sqs = Mock(), Mock(), Mock()
    sqs.get_queue_attributes.return_value = {"Attributes": {
        "QueueArn": "private-queue", "ApproximateNumberOfMessages": "0",
        "ApproximateNumberOfMessagesDelayed": "0", "ApproximateNumberOfMessagesNotVisible": "1"}}
    sqs.get_queue_url.return_value = {"QueueUrl": "private-url"}
    fn.get_function_configuration.return_value = {"FunctionArn": "private-function"}
    events.describe_rule.return_value = {"State": "ENABLED"}
    events.list_targets_by_rule.return_value = {"Targets": [
        {"Arn": "private-function", "DeadLetterConfig": {"Arn": "private-queue"}}]}
    result = delivery_health(events, fn, sqs, "lab")
    assert result["attention"] == ["lambda.dlq", "queue"]
    assert "private" not in json.dumps(result)
    sqs.receive_message.assert_not_called()
    sqs.delete_message.assert_not_called()
    sqs.get_queue_attributes.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "GetQueueAttributes")
    events.list_targets_by_rule.return_value = {"Targets": []}
    result = delivery_health(events, fn, sqs, "lab")
    assert result["approximate_messages"] is None
    assert result["checks"]["lambda.dlq"] == "unavailable"
    assert result["checks"]["wazuh.target"] == "unexpected_target_count"
