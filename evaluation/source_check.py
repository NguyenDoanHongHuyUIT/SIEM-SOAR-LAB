"""Compare the opening case with a bounded, read-only projection of its S3 evidence."""
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

from botocore.exceptions import BotoCoreError, ClientError


def reader(client, bucket):
    @lru_cache(maxsize=512)
    def read(key, version, digest, source):
        params = {"VersionId": version} if version else {}
        with client.get_object(Bucket=bucket, Key=key, **params)["Body"] as stream:
            body = stream.read(1048577)
        if len(body) > 1048576:
            return None
        if digest and hashlib.sha256(body).hexdigest() != digest:
            return "digest_mismatch"
        payload = json.loads(body)
        d = payload.get("detail", payload)
        if source == "guardduty":
            return d.get("id"), d.get("type"), d.get("title"), (d.get("service") or {}).get("eventLastSeen")
        if source in {"wazuh", "suricata"}:
            rule = d.get("rule") or {}
            signature = ((d.get("data") or {}).get("alert") or {}).get("signature")
            return d.get("id"), rule.get("id"), signature if source == "suricata" else rule.get("description"), None
        return None

    def compare(case):
        evidence = (case.get("origin") or {}).get("evidence") or {}
        key = case.get("raw_ref")
        if not isinstance(key, str) or not key.startswith("raw/") or not bucket:
            return
        if evidence.get("key", key) != key:
            case["source_check"] = {"state": "reference_mismatch"}
            return
        digest = evidence.get("sha256")
        try:
            row = read(key, evidence.get("version_id"), digest, case["source"])
        except (BotoCoreError, ClientError, ValueError, AttributeError, TypeError):
            return
        if not row:
            return
        if row == "digest_mismatch":
            case["source_check"] = {"state": row}
            return
        sid, rule, title, last = row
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
                                    "versioned": bool(evidence.get("version_id"))}

    def enrich(cases):
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(compare, cases))

    return enrich
