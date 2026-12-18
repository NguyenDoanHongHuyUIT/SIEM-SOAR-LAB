"""Compare each alert with a bounded, read-only projection of its S3 evidence."""
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

from botocore.exceptions import BotoCoreError, ClientError


def read_raw(client, bucket, key, version, digest):
    """Validate the returned version before parsing bytes. Legacy projections may lack a version."""
    params = {"VersionId": version} if version else {}
    obj = client.get_object(Bucket=bucket, Key=key, **params)
    with obj["Body"] as stream:
        if version and version != "null" and obj.get("VersionId") != version:
            return None, "version_mismatch"
        body = stream.read(1048577)
    if len(body) > 1048576:
        return None, "oversized"
    if digest and hashlib.sha256(body).hexdigest() != digest:
        return None, "digest_mismatch"
    return json.loads(body), None


def reader(client, bucket):
    @lru_cache(maxsize=512)
    def read(key, version, digest, source):
        payload, error = read_raw(client, bucket, key, version, digest)
        if error:
            return error
        d = payload.get("detail", payload)
        if source == "guardduty":
            service = d.get("service") or {}
            version = d.get("updatedAt") or service.get("count") or ""
            return d.get("id"), d.get("type"), d.get("title"), service.get("eventLastSeen"), f'{d.get("id")}@{version}'
        if source in {"wazuh", "suricata"}:
            rule = d.get("rule") or {}
            signature = ((d.get("data") or {}).get("alert") or {}).get("signature")
            return d.get("id"), rule.get("id"), signature if source == "suricata" else rule.get("description"), None, d.get("id")
        return None

    def compare(case):
        case.pop("source_check", None)
        evidence = (case.get("origin") or {}).get("evidence") or {}
        key = case.get("raw_ref")
        if not isinstance(key, str) or not key.startswith("raw/") or not bucket:
            return
        if evidence.get("key", key) != key:
            case["source_check"] = {"state": "reference_mismatch"}
            return
        if evidence.get("truncated"):
            case["source_check"] = {"state": "truncated"}
            return
        digest = evidence.get("sha256")
        version = evidence.get("version_id")
        try:
            row = read(key, version, digest, case["source"])
        except (BotoCoreError, ClientError, OSError, ValueError, AttributeError, TypeError):
            return
        if not row:
            return
        if isinstance(row, str):
            case["source_check"] = {"state": row}
            return
        sid, rule, title, last, delivery = row
        stored_delivery = (case.get("origin") or {}).get("delivery_id")
        if case["source"] == "guardduty" and isinstance(stored_delivery, str):
            stored_delivery = stored_delivery.removeprefix("sample:")
        if stored_delivery and delivery and delivery != stored_delivery:
            case["source_check"] = {"state": "reference_mismatch"}
            return
        if not sid or not rule or not case.get("source_id"):
            return
        if sid != case["source_id"] or str(rule) != str(case["rule_id"]):
            case["source_check"] = {"state": "reference_mismatch"}
            return
        if isinstance(title, str) and title.strip():
            stored = (case.get("extra") or {}).get("last_seen") if case["source"] == "guardduty" else None
            case["source_check"] = {"state": "match" if title == case.get("title") else "title_mismatch",
                                    "time_mismatch": bool(last and stored and last != stored),
                                    "case_last_seen": stored, "s3_last_seen": last,
                                    "title": title, "digest_verified": bool(digest),
                                    "versioned": bool(version and version != "null")}

    def merged(event):
        event.pop("source_check", None)
        detail = event.get("detail") or {}
        origin = detail.get("origin") or {}
        evidence = origin.get("evidence") or {}
        if not origin.get("source") or not origin.get("rule_id") or not origin.get("title"):
            return
        alert = {"source": origin["source"], "source_id": detail.get("source_id"), "rule_id": origin["rule_id"],
                 "raw_ref": evidence.get("key"), "origin": origin, "title": origin["title"],
                 "extra": {"last_seen": origin.get("last_seen")}}
        compare(alert)
        event["source_check"] = alert.get("source_check")

    def enrich(cases):
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(compare, cases))
            list(pool.map(merged, (e for c in cases for e in c.get("audit") or []
                                   if e.get("action") == "alert_deduplicated")))

    return enrich
