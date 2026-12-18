import base64
import hashlib
import hmac
import json
import time
import urllib.parse
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from handlers import ingest as ingest_handler
from handlers import notify, slack_interact
from siemsoar import ssm
from siemsoar.response import notifier, slack

from tests.fixtures import events as ev

R = "ap-southeast-1"


# ------------------------------------------------------------------ Slack HTTP entry point
def _put_params(secret="sign-secret", approvers="U1,U2"):
    c = boto3.client("ssm", region_name=R)
    c.put_parameter(Name="/siemsoar/slack/signing_secret", Value=secret, Type="SecureString")
    c.put_parameter(Name="/siemsoar/slack/approver_ids", Value=approvers, Type="String")


def _request(case_id, decision, user="U1", gate="approval", secret="sign-secret", ts=None, retry=False, b64=False):
    payload = {"type": "block_actions", "user": {"id": user}, "response_url": "https://hooks.slack.com/actions/x",
               "actions": [{"action_id": "decide", "value": f"{case_id}|{gate}|{decision}"}]}
    body = "payload=" + urllib.parse.quote(json.dumps(payload))
    ts = ts or str(int(time.time()))
    sig = "v0=" + hmac.new(secret.encode(), f"v0:{ts}:{body}".encode(), hashlib.sha256).hexdigest()
    headers = {"X-Slack-Request-Timestamp": ts, "X-Slack-Signature": sig}
    if retry:
        headers["X-Slack-Retry-Num"] = "1"
    return {"headers": headers, "body": base64.b64encode(body.encode()).decode() if b64 else body, "isBase64Encoded": b64}


@pytest.fixture
def notified(store, sfn, monkeypatch):
    _put_params()
    monkeypatch.setattr(slack, "respond", lambda *a, **k: None)
    cid = ingest_handler.handler(ev.guardduty_instance())["case_id"]
    notify.handler({"op": "request", "gate": "approval", "task_token": "TT", "state": {
        "case_id": cid, "config": {"approval_timeout": 60}}})
    return cid


def test_slack_endpoint_happy_path_and_double_click(store, sfn, notified):
    res = slack_interact.handler(_request(notified, "approve", b64=True))
    assert res["statusCode"] == 200 and not json.loads(res["body"]).get("text")
    assert store.get_case(notified)["status"] == "APPROVED"
    assert sfn.success[0][0] == "TT" and sfn.success[0][1]["actor"] == "slack:U1"
    again = json.loads(slack_interact.handler(_request(notified, "approve"))["body"])
    assert "already handled" in again["text"] or "no pending approval" in again["text"]
    assert len(sfn.success) == 1


def test_slack_endpoint_rejects_bad_signature_replay_and_unknown_user(store, sfn, notified):
    assert slack_interact.handler(_request(notified, "approve", secret="wrong"))["statusCode"] == 401
    old = str(int(time.time()) - 3600)
    assert slack_interact.handler(_request(notified, "approve", ts=old))["statusCode"] == 401
    denied = slack_interact.handler(_request(notified, "approve", user="UEVIL"))
    assert "not an authorised approver" in json.loads(denied["body"])["text"]
    assert store.get_case(notified)["status"] == "NOTIFIED" and not sfn.success
    assert "decision_denied" in [a["action"] for a in store.list_audit(notified)]
    assert slack_interact.handler(_request(notified, "approve", retry=True))["statusCode"] == 200
    assert store.get_case(notified)["status"] == "NOTIFIED"


def test_slack_endpoint_placeholder_secret_is_rejected(store, sfn):
    boto3.client("ssm", region_name=R).put_parameter(Name="/siemsoar/slack/signing_secret", Value="CHANGE_ME", Type="String")
    assert slack_interact.handler(_request("C-1", "approve", secret="CHANGE_ME"))["statusCode"] == 401


# ------------------------------------------------------------------ notifier
def test_notify_falls_back_to_sns_when_slack_down(store, sfn, monkeypatch):
    boto3.client("ssm", region_name=R).put_parameter(Name="/siemsoar/slack/bot_token", Value="xoxb-1", Type="SecureString")
    boto3.client("ssm", region_name=R).put_parameter(Name="/siemsoar/slack/channel", Value="C123", Type="String")
    ssm.clear()

    def boom(*a, **k):
        raise OSError("slack unreachable")

    monkeypatch.setattr(slack, "post_message", boom)
    cid = ingest_handler.handler(ev.guardduty_instance())["case_id"]
    out = notify.handler({"op": "request", "gate": "approval", "task_token": "T", "state": {"case_id": cid, "config": {}}})
    assert out == {"slack": False, "sns": True}
    assert store.get_case(cid)["status"] == "NOTIFIED"  # workflow keeps waiting: operators can use soarctl


def test_notify_uses_slack_when_available(store, sfn, monkeypatch):
    c = boto3.client("ssm", region_name=R)
    c.put_parameter(Name="/siemsoar/slack/bot_token", Value="xoxb-1", Type="SecureString")
    c.put_parameter(Name="/siemsoar/slack/channel", Value="C123", Type="String")
    ssm.clear()
    sent = []
    monkeypatch.setattr(slack, "post_message", lambda token, ch, text, blocks: sent.append((ch, blocks)) or {"ok": True})
    cid = ingest_handler.handler(ev.guardduty_instance())["case_id"]
    out = notify.handler({"op": "request", "gate": "approval", "task_token": "SECRET-TASK-TOKEN-XYZ",
                          "state": {"case_id": cid, "config": {}}})
    assert out["slack"] and sent[0][0] == "C123"
    assert "SECRET-TASK-TOKEN-XYZ" not in json.dumps(sent[0][1])  # token stays server side


def test_notify_raises_when_no_channel_at_all(store, sfn, monkeypatch):
    cid = ingest_handler.handler(ev.guardduty_instance())["case_id"]
    monkeypatch.setattr(notifier, "sns_publish", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("sns down")))
    with pytest.raises(RuntimeError):
        notify.handler({"op": "info", "kind": "isolated", "state": {"case_id": cid}})


# ------------------------------------------------------------------ lab session (tools.labctl)
@pytest.fixture
def lab_env(monkeypatch):
    monkeypatch.setenv("SCHEDULER_ROLE_ARN", "arn:aws:iam::123456789012:role/siemsoar-lab-scheduler")
    ec2 = boto3.client("ec2", region_name=R)
    ids = []
    for role in ("wazuh-manager", "suricata-sensor"):
        r = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, TagSpecifications=[{
            "ResourceType": "instance", "Tags": [{"Key": "siemsoar:plane", "Value": "ondemand"},
                                                 {"Key": "siemsoar:role", "Value": role}]}])
        ids.append(r["Instances"][0]["InstanceId"])
    other = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
    return ec2, ids, other


def _state(ec2, iid):
    return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["State"]["Name"]


def test_labctl_down_up_and_native_timer(lab_env):
    from tools import labctl
    ec2, ids, other = lab_env
    assert sorted(labctl.down("siemsoar")["stopped"]) == sorted(ids)
    assert all(_state(ec2, i) == "stopped" for i in ids) and _state(ec2, other) == "running"  # untagged untouched
    out = labctl.up("siemsoar", hours=99)
    assert sorted(out["started"]) == sorted(ids) and out["auto_stop_at"].endswith("Z")
    sched = boto3.client("scheduler", region_name=R).get_schedule(Name="siemsoar-lab-autostop")
    assert sched["ScheduleExpression"].startswith("at(")
    # the timer is a universal target: it calls ec2:StopInstances itself, no Lambda in the path
    assert sched["Target"]["Arn"] == "arn:aws:scheduler:::aws-sdk:ec2:stopInstances"
    assert sorted(json.loads(sched["Target"]["Input"])["InstanceIds"]) == sorted(ids)
    assert labctl.status("siemsoar")["auto_stop"].startswith("at(")
    labctl.down("siemsoar")
    assert labctl.status("siemsoar")["auto_stop"] is None


def test_ensure_timer_covers_instances_created_after_the_session_started(lab_env):
    """Lab 2026-10-19: the timer armed at `up` stopped the manager and the sensor at 08:39; the two targets Terraform
    created at 08:01 kept running. After an apply, the timer is re-armed at the same time with every lab instance."""
    from tools import labctl
    ec2, ids, _ = lab_env
    first = labctl.up("siemsoar", hours=2)["auto_stop_at"]
    new = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1, TagSpecifications=[{
        "ResourceType": "instance", "Tags": [{"Key": "siemsoar:plane", "Value": "ondemand"},
                                             {"Key": "siemsoar:role", "Value": "lab-target"}]}])["Instances"][0]["InstanceId"]
    out = labctl.ensure_timer("siemsoar")
    sched = boto3.client("scheduler", region_name=R).get_schedule(Name="siemsoar-lab-autostop")
    assert out["auto_stop_at"] == first  # same end of session, not extended
    assert sorted(json.loads(sched["Target"]["Input"])["InstanceIds"]) == sorted(ids + [new])

    labctl.disarm_timer("siemsoar")  # instances running with no timer (e.g. an apply outside a session)
    guard = labctl.ensure_timer("siemsoar")
    when = datetime.strptime(guard["auto_stop_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    assert guard["guard"] and timedelta(minutes=55) < when - datetime.now(UTC) <= timedelta(hours=1, minutes=1)

    labctl.down("siemsoar")  # nothing running, no timer: nothing armed
    assert labctl.ensure_timer("siemsoar")["auto_stop_at"] is None


def test_refresh_agents_targets_running_lab_hosts_but_never_the_manager(lab_env):
    from tools import labctl
    ec2, ids, other = lab_env
    out = labctl.refresh_agents("siemsoar")
    roles = {i["id"]: i["role"] for i in labctl.instances()}
    assert out["hosts"] and all(roles[h] != "wazuh-manager" for h in out["hosts"]) and other not in out["hosts"]
    assert labctl.AGENT_REFRESH[-1].endswith("agent/install_wazuh_agent.sh")


def test_labctl_caps_hours_at_twelve(lab_env):
    from tools import labctl
    out = labctl.up("siemsoar", hours=500)
    when = datetime.strptime(out["auto_stop_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    assert when - datetime.now(UTC) <= timedelta(hours=12, minutes=1)


@pytest.mark.parametrize("hours", [0, -1, float("nan"), float("inf")])
def test_labctl_rejects_invalid_timer_hours(hours):
    from tools import labctl
    with pytest.raises(ValueError, match="finite number greater than zero"):
        labctl.arm_timer("siemsoar", hours, ["i-1234567890abcdef0"])


def test_labctl_refuses_to_arm_a_timer_without_instances(monkeypatch):
    from tools import labctl
    with pytest.raises(SystemExit):
        labctl.arm_timer("siemsoar", 1, [])



def test_injected_slack_fault_uses_sns_fallback(store, sfn, monkeypatch):
    c = boto3.client("ssm", region_name=R)
    c.put_parameter(Name="/siemsoar/slack/bot_token", Value="xoxb-1", Type="SecureString")
    c.put_parameter(Name="/siemsoar/slack/channel", Value="C123", Type="String")
    ssm.clear()
    called = []
    monkeypatch.setattr(slack, "post_message", lambda *a, **k: called.append(1) or {"ok": True})
    monkeypatch.setenv("LAB_FAULTS_ENABLED", "true")
    monkeypatch.setenv("FAULT_INJECT", "notify.slack")
    cid = ingest_handler.handler(ev.guardduty_instance())["case_id"]
    out = notify.handler({"op": "request", "gate": "approval", "task_token": "T", "state": {"case_id": cid, "config": {}}})
    assert out == {"slack": False, "sns": True} and not called


def test_the_decision_card_is_closed_whatever_channel_decided(store, sfn, monkeypatch):
    """A card that keeps its buttons after a CLI/SNS-fallback decision invites a click that can only be rejected."""
    import boto3
    from handlers import notify
    from siemsoar.decision import approval as decisions
    from siemsoar.response import slack
    ssm = boto3.client("ssm", region_name="ap-southeast-1")
    for name, value in (("bot_token", "xoxb-test"), ("channel", "C0TEST")):
        ssm.put_parameter(Name=f"/siemsoar/slack/{name}", Value=value, Type="String", Overwrite=True)
    monkeypatch.setattr(slack, "post_message", lambda *a, **k: {"ok": True, "channel": "C0TEST", "ts": "171.5"})
    updates = []
    monkeypatch.setattr(slack, "update_message", lambda token, ch, ts, text, blocks: updates.append((ch, ts, text)))
    cid = ingest_handler.handler(ev.guardduty_instance())["case_id"]
    sent = notify.handler({"op": "request", "gate": "approval", "task_token": "TOK",
                           "state": {"case_id": cid, "config": {"approval_timeout": 60}}})
    assert sent == {"slack": True, "sns": True}  # the card reference is stored on the case, not in the result
    assert store.get_case(cid)["slack_card"] == {"gate": "approval", "channel": "C0TEST", "ts": "171.5"}
    decisions.apply_decision(store, cid, "approval", "dismiss", actor="cli:U0APPROVER", channel="cli")
    assert updates == [("C0TEST", "171.5", "*dismiss* by `cli:U0APPROVER` via cli")]


# ------------------------------------------------------------------ configuration
@pytest.mark.parametrize(("value", "dry"), [(None, True), ("", True), ("true", True), ("yes", True),
                                            ("false", False), (" False ", False)])
def test_dry_run_is_on_unless_explicitly_turned_off(monkeypatch, value, dry):
    """Fail safe: a function deployed without DRY_RUN (or with a typo) must not touch AWS resources. Terraform always
    sets it (lambdas.tf); the code default only covers a missing or garbled variable."""
    from siemsoar import config
    if value is None:
        monkeypatch.delenv("DRY_RUN", raising=False)
    else:
        monkeypatch.setenv("DRY_RUN", value)
    assert config.settings().dry_run is dry
    assert config.settings().workflow_config()["dry_run"] is dry


# ------------------------------------------------------------------ Slack's 3 s ack window
class FakeLambda:
    def __init__(self, error=None):
        self.invoked, self.error = [], error

    def invoke(self, **kwargs):
        if self.error:
            raise self.error
        self.invoked.append(kwargs)


def test_slack_ack_makes_no_slack_call_and_the_card_is_replaced_by_the_follow_up(store, sfn, notified, monkeypatch):
    from siemsoar import aws
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "siemsoar-slack_interact")
    http, replaced, follow_up = [], [], FakeLambda()
    monkeypatch.setattr(slack, "_request", lambda *a, **k: http.append(a) or {"ok": True})
    monkeypatch.setattr(slack, "respond", lambda url, text, blocks: replaced.append((url, text)))
    monkeypatch.setattr(notifier, "close_card", lambda case, text: http.append("chat.update"))  # the blocking path
    monkeypatch.setattr(aws, "fast_client", lambda service: follow_up)
    res = slack_interact.handler(_request(notified, "approve"))
    assert res["statusCode"] == 200 and not http and not replaced  # no Slack HTTP call before the ack
    assert store.get_case(notified)["status"] == "APPROVED" and len(sfn.success) == 1  # the decision itself is complete
    [call] = follow_up.invoked
    assert call["FunctionName"] == "siemsoar-slack_interact" and call["InvocationType"] == "Event"
    slack_interact.handler(json.loads(call["Payload"]))
    assert replaced == [("https://hooks.slack.com/actions/x", f"{notified}: approve")]
    again = json.loads(slack_interact.handler(_request(notified, "approve"))["body"])  # still single use
    assert again.get("text") and len(sfn.success) == 1 and len(follow_up.invoked) == 1


def test_slack_ack_is_not_lost_when_the_follow_up_cannot_be_scheduled(store, sfn, notified, monkeypatch):
    from siemsoar import aws
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "siemsoar-slack_interact")
    monkeypatch.setattr(aws, "fast_client", lambda service: FakeLambda(error=RuntimeError("lambda api down")))
    assert slack_interact.handler(_request(notified, "dismiss"))["statusCode"] == 200
    assert store.get_case(notified)["status"] == "DISMISSED" and len(sfn.success) == 1


def test_slack_follow_up_uses_chat_update_without_a_response_url(store, sfn, notified, monkeypatch):
    closed = []
    monkeypatch.setattr(notifier, "close_card", lambda case, text: closed.append((case["case_id"], text)))
    slack_interact.handler({"close_card": {"case_id": notified, "decision": "approve", "user": "U1", "response_url": ""}})
    assert closed == [(notified, "*approve* by <@U1>")]


# ------------------------------------------------------------------ dismiss reason
def test_a_dismiss_reason_is_kept_on_the_case_and_shown_in_the_notice(store, sfn, notified, monkeypatch):
    from siemsoar.decision import approval as decisions
    sent = []
    monkeypatch.setattr(notifier, "sns_publish", lambda subject, text: sent.append(text))
    decisions.apply_decision(store, notified, "approval", "dismiss", actor="cli:U1", channel="cli", reason=" benign_admin ")
    assert store.get_case(notified)["fp_reason"] == "benign_admin"
    notify.handler({"op": "info", "kind": "dismissed", "state": {"case_id": notified, "config": {}}})
    assert "Reason: benign_admin" in sent[-1] and "By cli:U1" in sent[-1]
    assert "notified:dismissed" in [a["action"] for a in store.list_audit(notified)]
