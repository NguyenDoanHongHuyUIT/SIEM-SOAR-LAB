import pytest
from siemsoar.detection import schema

from tests.fixtures import events as ev
from tests.fixtures.real_alerts import REAL_SURICATA_ALERT


def test_guardduty_instance_maps_to_ec2_plan():
    a = schema.normalize_event(ev.guardduty_instance())
    assert a["source"] == "guardduty"
    assert a["resource"] == {"type": "ec2_instance", "id": "i-0abc1234def567890",
                             "region": "ap-southeast-1", "account": "123456789012"}
    assert a["response_plan"] == {"type": "ec2_isolate", "params": {"instance_id": "i-0abc1234def567890"}}
    assert (a["severity_id"], a["severity"], a["severity_native"]) == (4, "High", 8.0)
    assert "severity_label" not in a
    assert a["mitre"] == ["T1110"]
    assert a["event_time"] == "2026-10-06T09:59:00.000Z"


def test_guardduty_access_key_maps_to_iam_plan():
    a = schema.normalize_event(ev.guardduty_key())
    assert a["response_plan"]["type"] == "iam_key_disable"
    assert a["response_plan"]["params"] == {"user_name": "lab-alice", "access_key_id": "AKIAIOSFODNN7EXAMPLE"}
    assert a["resource"]["id"] == "lab-alice/AKIAIOSFODNN7EXAMPLE"


def test_guardduty_sample_flag_and_fake_instance_id():
    a = schema.normalize_event(ev.guardduty_instance("i-99999999", sample=True))
    assert a["sample"] is True
    assert a["response_plan"]["type"] == "none" and "sample" in a["plan_basis"]
    event = ev.guardduty_key()
    event["detail"]["service"]["additionalInfo"] = {"sample": "true"}
    assert schema.normalize_event(event)["response_plan"]["type"] == "none"


def test_guardduty_unknown_resource_has_no_plan():
    e = ev.clone(ev.guardduty_instance())
    e["detail"]["resource"] = {"resourceType": "S3Bucket"}
    assert schema.normalize_event(e)["response_plan"]["type"] == "none"


def test_wazuh_alert_uses_agent_instance_and_run_id():
    a = schema.normalize_event(ev.WAZUH_FIM)
    assert a["source"] == "wazuh" and a["rule_id"] == "100100"
    assert a["run_id"] == "run-20261006-01"
    assert a["response_plan"]["params"]["instance_id"] == "i-0abc1234def567890"
    assert a["mitre"] == ["T1136.001"]
    assert (a["severity_id"], a["severity"], a["severity_native"]) == (4, "High", 12)


def test_wazuh_plan_requires_instance_id_agent_name():
    e = ev.clone(ev.WAZUH_FIM)
    e["detail"]["agent"]["name"] = "ubuntu-box"
    assert schema.normalize_event(e)["response_plan"]["type"] == "none"


def test_suricata_alert_detected_via_group_and_no_response_plan():
    a = schema.normalize_event(ev.SURICATA)
    assert a["source"] == "suricata"
    assert a["title"] == "ET MALWARE Sality - Fake Opera User-Agent"
    assert a["response_plan"]["type"] == "none"


def test_dedup_key_stable_and_distinguishes_src_ip():
    a, b = schema.normalize_event(ev.SURICATA), schema.normalize_event(ev.SURICATA)
    assert a["dedup_key"] == b["dedup_key"]
    e = ev.clone(ev.SURICATA)
    e["detail"]["data"]["src_ip"] = "10.0.1.100"
    assert schema.normalize_event(e)["dedup_key"] != a["dedup_key"]


def test_unsupported_events_rejected():
    with pytest.raises(schema.UnsupportedEvent):
        schema.normalize_event({"source": "aws.ec2", "detail": {}})
    with pytest.raises(schema.UnsupportedEvent):
        schema.normalize_event({"source": "aws.guardduty"})


def test_invalid_event_time_is_rejected():
    bad_time = ev.clone(ev.guardduty_instance())
    bad_time["detail"]["createdAt"] = "not-a-timestamp"
    bad_time["detail"]["service"].pop("eventFirstSeen")
    bad_time["detail"]["service"].pop("eventLastSeen", None)
    with pytest.raises(schema.InvalidEvent, match="event time"):
        schema.normalize_event(bad_time)

    bad_wazuh = ev.clone(ev.WAZUH_FIM)
    bad_wazuh["detail"]["timestamp"] = "2026-10-06T10:00:00"
    with pytest.raises(schema.InvalidEvent, match="timezone offset"):
        schema.normalize_event(bad_wazuh)


@pytest.mark.parametrize("value,severity_id,caption", [
    (1.0, 2, "Low"), (3.9, 2, "Low"), (4.0, 3, "Medium"), (6.9, 3, "Medium"), (7.0, 4, "High"), (8.9, 4, "High"),
    (9.0, 5, "Critical"), (10.0, 5, "Critical")])
def test_guardduty_bands_are_the_published_ones(value, severity_id, caption):
    a = schema.normalize_event(ev.guardduty_instance(sev=value))
    assert (a["severity_id"], a["severity"], a["severity_native"]) == (severity_id, caption, value)


@pytest.mark.parametrize("value,label", [
    (0.5, "0.5"), (10.5, "10.5"), (3.95, "3.95"), (-1, "-1"), ("unknown", "unknown"), (True, "True"), (float("nan"), "nan")])
def test_guardduty_value_outside_the_published_bands_is_kept_as_other(value, label):
    a = schema.normalize_event(ev.guardduty_instance(sev=value))
    assert (a["severity_id"], a["severity"]) == (99, label) and a["response_plan"]["type"] == "none"
    assert a["recommendation"] is None


def test_guardduty_missing_severity_is_unknown():
    e = ev.clone(ev.guardduty_instance())
    del e["detail"]["severity"]
    a = schema.normalize_event(e)
    assert (a["severity_id"], a["severity"], a["severity_native"]) == (0, "Unknown", None)
    assert schema.severity_summary(a) == "Unknown (OCSF: Unknown)"


def test_guardduty_low_gets_no_plan_and_the_quoted_recommendation():
    a = schema.normalize_event(ev.guardduty_instance(sev=2.0))
    assert a["response_plan"]["type"] == "none" and a["severity"] == "Low"
    assert a["recommendation"].startswith("There is no immediate recommended action")


def test_guardduty_medium_keeps_the_plan_and_states_what_the_analyst_could_not_confirm():
    a = schema.normalize_event(ev.guardduty_instance(sev=5.0))
    assert a["response_plan"]["type"] == "ec2_isolate"
    assert a["approve_statement"] == "could not confirm the activity is authorized"
    assert "you should consider the resource compromised" in a["recommendation"]


@pytest.mark.parametrize("sev", [7.0, 9.0])
def test_guardduty_high_and_critical_keep_the_existing_plan(sev):
    a = schema.normalize_event(ev.guardduty_instance(sev=sev))
    assert a["response_plan"]["type"] == "ec2_isolate" and a["approve_statement"] is None


@pytest.mark.parametrize("level,severity_id", [
    (0, 1), (3, 1), (4, 2), (7, 2), (8, 3), (10, 3), (11, 4), (14, 4), (15, 5), (16, 5)])
def test_wazuh_severity_is_wazuhs_own_normalize(level, severity_id):
    assert schema.wazuh_normalize(level) == severity_id
    e = ev.clone(ev.WAZUH_FIM)
    e["detail"]["rule"]["level"] = level
    a = schema.normalize_event(e)
    assert a["severity_id"] == severity_id and a["severity_native"] == level
    assert a["severity"] == schema.ocsf_caption(severity_id)


def test_wazuh_level_above_the_published_range_is_rejected():
    e = ev.clone(ev.WAZUH_FIM)
    e["detail"]["rule"]["level"] = 17
    with pytest.raises(schema.InvalidEvent, match="0 to 16"):
        schema.normalize_event(e)


def test_suricata_severity_is_the_et_label_as_delivered():
    a = schema.normalize_event(REAL_SURICATA_ALERT)  # verbatim Suricata + Wazuh output: signature_severity ["Major"]
    assert (a["severity_id"], a["severity"], a["severity_native"]) == (99, "Major", "Major")
    assert a["extra"]["signature_confidence"] == "High" and a["extra"]["alert_severity"] == 1


def test_suricata_without_signature_severity_is_unknown():
    a = schema.normalize_event(ev.SURICATA)
    assert (a["severity_id"], a["severity"]) == (0, "Unknown")


def test_a_recurring_finding_is_timed_from_its_latest_activity():
    """Lab 2026-10-19: RootCredentialUsage first seen 04:06:41, count 241, last seen 09:12:29, case at 09:30:16."""
    e = ev.clone(ev.guardduty_key())
    e["detail"]["service"].update(eventFirstSeen="2026-10-19T04:06:41.000Z", eventLastSeen="2026-10-19T09:12:29.000Z",
                                  count=241)
    a = schema.normalize_event(e)
    assert a["event_time"] == "2026-10-19T09:12:29.000Z" and a["extra"]["first_seen"] == "2026-10-19T04:06:41.000Z"


def test_temporary_credentials_are_one_identity_and_never_a_key_to_disable():
    """ASIA keys are STS session credentials: a new one per console session. Same user -> same resource (one case),
    and UpdateAccessKey cannot disable them, so no iam_key_disable plan."""
    def finding(key):
        e = ev.clone(ev.guardduty_key(user="lab-alice", key=key))
        return schema.normalize_event(e)
    a, b = finding("ASIAEXAMPLE000000001"), finding("ASIAEXAMPLE000000002")
    assert a["resource"]["id"] == b["resource"]["id"] == "lab-alice/temporary-credentials"
    assert a["dedup_key"] == b["dedup_key"] and a["response_plan"]["type"] == "none"
    long_term = finding("AKIAIOSFODNN7EXAMPLE")
    assert long_term["response_plan"]["type"] == "iam_key_disable" and long_term["resource"]["id"].endswith("EXAMPLE")


@pytest.mark.parametrize("event", [ev.guardduty_instance(), ev.guardduty_key(), ev.WAZUH_FIM, ev.SURICATA])
def test_detail_replay_matches_initial_detection(event):
    alert = schema.normalize_event(event)
    alert.pop("envelope_scope")
    assert schema.normalize_detail(alert["source"], event["detail"]) == alert


def test_replay_requires_a_verified_source():
    with pytest.raises(schema.UnsupportedEvent):
        schema.normalize_detail("unknown", ev.WAZUH_FIM["detail"])
    with pytest.raises(schema.InvalidEvent):
        schema.normalize_detail("wazuh", ev.SURICATA["detail"])
    with pytest.raises(schema.InvalidEvent):
        schema.normalize_detail("suricata", ev.WAZUH_FIM["detail"])
