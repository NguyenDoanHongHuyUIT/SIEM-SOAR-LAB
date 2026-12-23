"""Opt-in Bedrock extractive brief. The model selects references, never supplies facts or actions."""
import hashlib
import json

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from evaluation.evidence.analyst import compare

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
    links = brief.get("links")
    if brief.get("state") != "verified" or not isinstance(links, list) or not 1 <= len(links) <= 24:
        return []
    timeline = brief.get("timeline")
    if not isinstance(timeline, list) or not all(isinstance(r, dict) for r in timeline):
        return []
    gap = brief.get("gap_seconds")
    if type(gap) is not int or gap <= 0 or type(brief.get("anchor")) is not int:
        return []
    rows = []
    seen = set()
    for n, link in enumerate(links, 1):
        if not isinstance(link, dict):
            return []
        a, b = link.get("from"), link.get("to")
        basis = link.get("basis")
        if (any(type(i) is not int or not 0 <= i < len(timeline) for i in (a, b))
                or a == b or a != brief["anchor"] or b in seen
                or not isinstance(basis, list) or "same_resource" not in basis
                or not all(type(v) is str and v in BASIS for v in basis) or len(set(basis)) != len(basis)):
            return []
        if basis != compare(timeline[a], timeline[b], gap):
            return []
        seen.add(b)
        first, second = (timeline[link[key]].get("source") for key in ("from", "to"))
        if any(type(v) is not str or v not in SOURCES for v in (first, second)):
            return []
        a, b = (timeline[link[key]].get("event_time") for key in ("from", "to"))
        if not isinstance(a, str) or not isinstance(b, str):
            return []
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
