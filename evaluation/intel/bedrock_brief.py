"""Opt-in Bedrock extractive brief. The model selects references, never supplies facts or actions."""
import hashlib
import json

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

MODEL = "amazon.nova-micro-v1:0"
PROMPT = ("Select up to three distinct observation numbers most useful for reviewing related activity. "
          "Prefer shared audit tuples or peers over resource-only matches. No causal inference. "
          "Respond only with a JSON array of integer observation numbers. Use [] to abstain.")
BASIS = {"same_resource", "same_peer", "same_audit_tuple"}
SOURCES = {"guardduty", "wazuh", "suricata"}


def validate(text, size):
    try:
        choices = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return None
    if (not isinstance(choices, list) or len(choices) > 3
            or any(type(n) is not int or not 1 <= n <= size for n in choices)
            or len(set(choices)) != len(choices)):
        return None
    return choices


def project(brief):
    links = brief["links"]
    if brief["state"] != "verified" or not 1 <= len(links) <= 24:
        return []
    rows = []
    for n, link in enumerate(links, 1):
        first, second = (brief["timeline"][link[key]]["source"] for key in ("from", "to"))
        if first not in SOURCES or second not in SOURCES or not set(link["basis"]) <= BASIS:
            return []
        a, b = (brief["timeline"][link[key]]["event_time"] for key in ("from", "to"))
        rows.append({"observation": n, "sources": [first, second], "basis": link["basis"],
                     "order": "earlier" if b < a else "later" if b > a else "same_time"})
    return rows


def select(brief, client=None):
    payload = project(brief)
    if not payload:
        return {"state": "not_sent", "citations": []}
    text = PROMPT + "\n" + json.dumps(payload, separators=(",", ":"))
    result = {"model": MODEL, "input_sha256": hashlib.sha256(text.encode()).hexdigest(), "citations": []}
    try:
        if client is None:
            import boto3
            client = boto3.client("bedrock-runtime", region_name="us-east-1",
                                  config=Config(read_timeout=30, retries={"mode": "adaptive", "total_max_attempts": 2}))
        answer = client.converse(modelId=MODEL, messages=[{"role": "user", "content": [{"text": text}]}],
                                 inferenceConfig={"maxTokens": 64, "temperature": 0.0})
    except (BotoCoreError, ClientError) as exc:
        return {**result, "state": "unavailable", "error": type(exc).__name__}
    result["usage"] = answer.get("usage", {})
    content = answer.get("output", {}).get("message", {}).get("content", [])
    if (answer.get("stopReason") != "end_turn" or len(content) != 1 or set(content[0]) != {"text"}):
        return {**result, "state": "invalid_response"}
    choices = validate(content[0]["text"], len(payload))
    if choices is None:
        return {**result, "state": "invalid_response"}
    result["citations"] = [f"/analyst/links/{n-1}" for n in choices]
    return {**result, "state": "selected" if choices else "abstained"}
