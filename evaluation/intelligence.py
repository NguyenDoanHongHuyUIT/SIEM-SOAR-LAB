"""On-demand public IP reports. No submissions, verdicts or response actions."""
import hashlib
import http.client
import ipaddress
import json
import os
from datetime import UTC, datetime
from urllib.parse import quote, urlencode

PROVIDERS = {
    "virustotal": ("www.virustotal.com", "VIRUSTOTAL_API_KEY", "x-apikey"),
    "abuseipdb": ("api.abuseipdb.com", "ABUSEIPDB_API_KEY", "Key"),
}
MAX_BYTES = 1024 * 1024
ABUSE_DEFAULT_DAYS = 30  # CHECK default documented at https://docs.abuseipdb.com/#check-endpoint


def public_ip(text):
    if not isinstance(text, str) or "%" in text:
        raise ValueError("expected a public IP address")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise ValueError("expected a public IP address") from None
    if (not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback
            or (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo))
            or (ip.version == 4 and ip in ipaddress.ip_network("192.0.0.0/24"))):
        raise ValueError("only public unicast IP addresses are eligible")
    return str(ip)


def _get(host, path, header, token):
    # Fixed hosts, TLS verification, no redirects, no ambient cookies, proxies or .netrc credentials.
    conn = http.client.HTTPSConnection(host, timeout=8)
    try:
        conn.request("GET", path, headers={header: token, "Accept": "application/json"})
        response = conn.getresponse()
        return response.status, response.read(MAX_BYTES + 1) if response.status == 200 else b""
    finally:
        conn.close()


def _count(value):
    if type(value) is not int or value < 0:
        raise ValueError
    return value


def _project(provider, ip, data):
    if provider == "virustotal":
        if data["type"] != "ip_address" or public_ip(data["id"]) != ip:
            raise ValueError
        attrs = data["attributes"]
        stats = attrs["last_analysis_stats"]
        fields = ("harmless", "malicious", "suspicious", "timeout", "undetected")
        if not isinstance(stats, dict):
            raise ValueError
        counts = {key: _count(stats[key]) for key in fields if key in stats}
        if not counts:
            raise ValueError
        result = {"last_analysis_stats": counts}
        if attrs.get("last_analysis_date") is not None:
            result["last_analysis_date"] = _count(attrs["last_analysis_date"])
        return result
    if public_ip(data["ipAddress"]) != ip or data.get("isPublic") is not True:
        raise ValueError
    result = {k: _count(data[k]) for k in ("abuseConfidenceScore", "totalReports", "numDistinctUsers") if k in data}
    if result["abuseConfidenceScore"] > 100:
        raise ValueError
    when = data.get("lastReportedAt")
    if when is not None:
        if not isinstance(when, str) or datetime.fromisoformat(when).utcoffset() is None:
            raise ValueError
        result["lastReportedAt"] = when
    return result


def lookup(provider, address, *, days=None):
    ip = public_ip(address)
    host, env, header = PROVIDERS[provider]
    row = {"provider": provider, "host": host, "status": "not_configured"}
    if provider == "virustotal":
        row["endpoint"] = "/api/v3/ip_addresses/{ip}"
        path = row["endpoint"].format(ip=quote(ip, safe=":"))
    else:
        if type(days) is not int or not 1 <= days <= 365:
            raise ValueError("AbuseIPDB maxAgeInDays must be between 1 and 365")
        row["maxAgeInDays"] = days
        row["endpoint"] = "/api/v2/check"
        path = row["endpoint"] + "?" + urlencode({"ipAddress": ip, "maxAgeInDays": days})
    key = os.getenv(env, "").strip()
    if not key:
        return row
    if not key.isascii() or not key.isprintable() or any(c.isspace() for c in key):
        return {**row, "status": "invalid_credentials"}
    row["requested_at"] = datetime.now(UTC).isoformat()
    try:
        status, body = _get(host, path, header, key)
    except (OSError, http.client.HTTPException):
        return {**row, "status": "transport_error"}
    row.update(received_at=datetime.now(UTC).isoformat(), http_status=status)
    if status != 200:
        return {**row, "status": {401: "unauthorized", 403: "forbidden", 404: "not_found",
                                  429: "rate_limited"}.get(status, "http_error")}
    if len(body) > MAX_BYTES:
        return {**row, "status": "oversized"}
    row["response_sha256"] = hashlib.sha256(body).hexdigest()
    try:
        values = _project(provider, ip, json.loads(body)["data"])
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        return {**row, "status": "invalid_response"}
    return {**row, "status": "observed", "values": values}
