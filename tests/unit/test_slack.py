import hashlib
import hmac
import json
import time
import urllib.parse

from siemsoar.response import slack


def _sign(secret, ts, body):
    return "v0=" + hmac.new(secret.encode(), f"v0:{ts}:{body}".encode(), hashlib.sha256).hexdigest()


def test_signature_valid_replay_and_tamper():
    ts, body = str(int(time.time())), "payload=%7B%7D"
    sig = _sign("s3cret", ts, body)
    assert slack.verify_signature("s3cret", ts, body, sig)
    assert not slack.verify_signature("s3cret", ts, body + "x", sig)
    assert not slack.verify_signature("other", ts, body, sig)
    old = str(int(time.time()) - 301)
    assert not slack.verify_signature("s3cret", old, body, _sign("s3cret", old, body))
    assert not slack.verify_signature("s3cret", "abc", body, sig)
    assert not slack.verify_signature("s3cret", ts, body, "")


def test_parse_interaction():
    payload = {"type": "block_actions", "actions": [{"value": "C-1|approval|approve"}]}
    body = "payload=" + urllib.parse.quote(json.dumps(payload))
    assert slack.parse_interaction(body) == payload


CASE = {"case_id": "C-1", "title": "T", "source": "guardduty", "rule_id": "r", "severity_id": 4, "severity": "High",
        "severity_native": 8.0, "enrichment": {"criticality": "High"},
        "resource": {"type": "ec2_instance", "id": "i-1"}, "response_plan": {"type": "ec2_isolate"},
        "mitre": ["T1110"]}


def test_cards_hold_only_case_id_gate_decision_never_token():
    blocks = slack.card_blocks({**CASE, "task_token": "SECRET-TOKEN"}, "approval")
    blob = json.dumps(blocks)
    assert "SECRET-TOKEN" not in blob
    values = [b["value"] for blk in blocks if blk["type"] == "actions" for b in blk["elements"]]
    assert values == ["C-1|approval|approve", "C-1|approval|approve_and_stop", "C-1|approval|dismiss"]
    restore = [b["value"] for blk in slack.card_blocks(CASE, "restore") if blk["type"] == "actions"
               for b in blk["elements"]]
    assert restore == ["C-1|restore|restore_tp", "C-1|restore|restore_fp"]


def test_no_plan_card_offers_acknowledge():
    case = {**CASE, "response_plan": {"type": "none"}}
    values = [b["value"] for blk in slack.card_blocks(case, "approval") if blk["type"] == "actions"
              for b in blk["elements"]]
    assert values == ["C-1|approval|acknowledge", "C-1|approval|dismiss"]


def test_respond_ignores_non_slack_hosts(monkeypatch):
    called = []
    monkeypatch.setattr(slack, "_request", lambda *a, **k: called.append(a))
    slack.respond("https://evil.example/x", "t", [])
    assert not called


def test_every_button_has_its_own_action_id():
    """Slack answers invalid_blocks ("action_id already exists") when two buttons of one block share an action_id:
    observed on the real API with the first deployed card, every notification then fell back to SNS."""
    from siemsoar.response import slack as sl
    for plan in ("none", "ec2_isolate"):
        for gate in ("approval", "restore"):
            case = {"case_id": "C-1", "title": "t", "source": "guardduty", "rule_id": "r", "response_plan": {"type": plan}}
            for block in sl.card_blocks(case, gate):
                if block["type"] == "actions":
                    ids = [e["action_id"] for e in block["elements"]]
                    assert len(ids) == len(set(ids)), (plan, gate, ids)
                    assert all(len(e["value"].split("|")) == 3 for e in block["elements"])


def _text(blocks):
    return json.dumps(blocks)


def _buttons(blocks):
    return [b for blk in blocks if blk["type"] == "actions" for b in blk["elements"]]


def test_iam_plan_offers_approve_without_a_stop_button():
    case = {**CASE, "response_plan": {"type": "iam_key_disable"}}
    assert [b["value"] for b in _buttons(slack.card_blocks(case, "approval"))] == [
        "C-1|approval|approve", "C-1|approval|dismiss"]


def test_card_shows_vendor_native_severity_ocsf_caption_and_asset_criticality():
    text = _text(slack.card_blocks(CASE, "approval"))
    assert "8.0 (OCSF: High)" in text and "*Asset criticality:* High" in text
    assert "Risk" not in text and "/100" not in text
    no_tag = {k: v for k, v in CASE.items() if k != "enrichment"}
    assert "*Asset criticality:* Unknown" in _text(slack.card_blocks(no_tag, "approval"))


def test_card_shows_the_et_label_for_suricata():
    suricata = {**CASE, "source": "suricata", "severity_id": 99, "severity": "Major", "severity_native": "Major",
                "response_plan": {"type": "none"}}
    assert "Major (OCSF: Other)" in _text(slack.card_blocks(suricata, "approval"))


def test_review_context_is_shared_without_exposing_raw_data():
    from siemsoar.analysis.explanation import decision_context
    from siemsoar.response.notifier import approval_email

    case = {**CASE, "sample": True, "dry_run": True, "raw": {"secret": "private-log"},
            "origin": {"basis": "Matched policy", "policy_sha256": "b" * 64,
                       "evidence": {"sha256": "a" * 64, "truncated": True}},
            "plan_note": "protected target", "response_plan": {"type": "none"}}
    context = decision_context(case)
    assert all(value in context for value in ("DRY RUN", "SAMPLE FINDING", "Matched policy", "protected target", "partial"))
    assert context in approval_email(case, "approval") and "private-log" not in context
    assert {"type": "section", "text": {"type": "plain_text", "text": context}} in slack.card_blocks(case, "approval")
    assert "unavailable" in decision_context(CASE)


def test_approval_card_quotes_aws_recommendation_and_medium_states_it():
    from siemsoar.decision.policy import policy
    from siemsoar.detection.schema import normalize_event

    from tests.fixtures.events import guardduty_instance

    levels = {lv["caption"]: lv for lv in policy()["guardduty"]["levels"]}
    medium = {**CASE, **normalize_event(guardduty_instance(sev=5.0))}
    assert medium["approve_statement"] == policy()["guardduty"]["response"]["medium_approval"]
    blocks = slack.card_blocks(medium, "approval")
    assert levels["Medium"]["recommendation"] in _text(blocks)
    for button in _buttons(blocks):
        if button["value"].endswith(("approve", "approve_and_stop")):
            assert "could not confirm the activity is authorized" in button["text"]["text"]
            assert len(button["text"]["text"]) <= 75 and "could not confirm" in button["confirm"]["text"]["text"]
    plain = _buttons(slack.card_blocks(CASE, "approval"))
    assert plain[0]["text"]["text"] == "Approve containment" and "stop" in plain[1]["text"]["text"]


def test_review_shows_only_opening_observations_and_gate_specific_effects():
    from siemsoar.analysis.explanation import decision_record
    from siemsoar.response.notifier import approval_email

    case = {**CASE, "alert_count": 2, "extra": {"api_call": "ListBuckets", "remote_ip": "192.0.2.1",
            "user_agent": "private browser", "url": "private url", "access_key_id": "private key"},
            "response_plan": {"type": "iam_key_disable"}}
    blocks = slack.card_blocks(case, "approval")
    review = blocks[2]["text"]
    assert review["type"] == "plain_text" and review["text"] in approval_email(case, "approval")
    assert all(word in review["text"] for word in ("ListBuckets", "192.0.2.1", "merged", "Disable"))
    assert "private" not in review["text"]
    assert decision_record(case, [])["opening_observations"] == {"API": "ListBuckets", "Remote IP": "192.0.2.1"}
    assert "rotates the key" in approval_email(case, "restore")
    assert "rotates the key" in _text(slack.card_blocks(case, "restore"))
    assert "Simulation only" in approval_email({**case, "dry_run": True}, "approval")
    for gate in ("approval", "restore"):
        buttons = _buttons(slack.card_blocks({**CASE, "dry_run": True}, gate))
        assert buttons[0]["confirm"]["text"]["text"].startswith("Simulate")


def test_review_bounds_untrusted_fields_and_retains_zero_values():
    from siemsoar.analysis.explanation import decision_context

    case = {**CASE, "source": "wazuh", "extra": {"file_path": "/etc/x\n" + "x" * 4000, "user": "alice"}}
    text = decision_context(case)
    assert "Account: alice" in text and "/etc/x\n" not in text and len(text) < 3000
    network = {**CASE, "source": "suricata", "extra": {"dest_port": 0, "signature_id": 123, "user": "private"}}
    text = decision_context(network)
    assert "Destination port: 0" in text and "Signature: 123" in text and "private" not in text


def test_old_cases_with_a_numeric_severity_still_render():
    old = {"case_id": "C-OLD", "title": "T", "source": "guardduty", "rule_id": "r", "severity": 89.9, "severity_label": "critical",
           "risk_score": 77, "resource": {"type": "ec2_instance", "id": "i-1"}, "response_plan": {"type": "ec2_isolate"}}
    assert "critical (legacy score 89.9/100)" in _text(slack.card_blocks(old, "approval"))
    from siemsoar.response.notifier import approval_email
    assert "critical (legacy score 89.9/100)" in approval_email(old, "approval")


def test_approval_email_offers_the_stop_decision_and_the_recommendation():
    from siemsoar.response.notifier import approval_email
    body = approval_email({**CASE, "recommendation": "Quoted text.", "approve_statement": "could not confirm"}, "approval")
    assert "approve | approve_and_stop | dismiss" in body and "Quoted text." in body and "Approving states: could not confirm" in body
    assert "Risk" not in body and "Asset criticality: High" in body
