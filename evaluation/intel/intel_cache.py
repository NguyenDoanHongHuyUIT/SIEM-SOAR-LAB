"""Opt-in local reuse of projected observations. No keys, addresses or raw payloads stored."""
import hmac
import json
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime

from evaluation.intel import intelligence


def lookup(provider, ip, *, days, cache_file=None, ttl=None):
    if cache_file is None and ttl is None:
        return intelligence.lookup(provider, ip, days=days)
    if not cache_file or type(ttl) is not int or ttl <= 0:
        raise ValueError("provide --cache-file and positive --cache-ttl-seconds together")
    ip = intelligence.public_ip(ip)
    key = os.getenv(intelligence.PROVIDERS[provider][1], "").strip()
    if not key:
        return intelligence.lookup(provider, ip, days=days)
    context = json.dumps(["intel-v1", provider, ip, days if provider == "abuseipdb" else None])
    secret = hmac.digest(key.encode(), context.encode(), "sha256")
    index = hmac.digest(secret, b"index", "sha256")
    with closing(sqlite3.connect(cache_file)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS observations (id BLOB PRIMARY KEY, body BLOB, mac BLOB)")
        cached = db.execute("SELECT body,mac FROM observations WHERE id=?", (index,)).fetchone()
        state = "miss"
        if cached:
            body, mac = cached
            if (not isinstance(body, bytes) or not isinstance(mac, bytes)
                    or not hmac.compare_digest(mac, hmac.digest(secret, body, "sha256"))):
                raise ValueError("invalid intelligence cache signature")
            row = json.loads(body)
            age = (datetime.now(UTC) - datetime.fromisoformat(row["received_at"])).total_seconds()
            if 0 <= age < ttl:
                return {**row, "cache": "hit", "age_seconds": age, "ttl_seconds": ttl}
            state = "expired"
        row = intelligence.lookup(provider, ip, days=days)
        if row["status"] == "observed":
            body = json.dumps(row).encode()
            db.execute("INSERT OR REPLACE INTO observations VALUES (?,?,?)",
                       (index, body, hmac.digest(secret, body, "sha256")))
        return {**row, "cache": state, "ttl_seconds": ttl}
