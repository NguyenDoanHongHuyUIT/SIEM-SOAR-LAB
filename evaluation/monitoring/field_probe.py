"""Read-only probes for the predeclared HTTPS observation. Sent with auth_probe through SSM."""
import json
import re
from collections import Counter
from datetime import datetime

EVE = "/var/log/suricata/eve.json"
ALERTS = "/var/ossec/logs/alerts/alerts.json"


def count_rows(lines, start, end, *, sensor=None, address=None):
    counts = Counter()
    flows = {49387: set(), 49388: set()}
    for line in lines:
        try:
            row = json.loads(line)
            at = datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", row["timestamp"].replace("Z", "+00:00")))
            if at.utcoffset() is None:
                raise ValueError
            if not start <= at.timestamp() < end:
                continue
            if sensor:
                if row.get("agent", {}).get("name") != sensor:
                    continue
                counts["sensor_alerts"] += 1
                if row.get("predecoder", {}).get("program_name") != "sudo":
                    continue
                text = row.get("full_log") or ""
                if ("COMMAND=/usr/bin/curl " in text and "https://aws.amazon.com/" in text
                        and "--local-port 49387 " in text):
                    counts["matching_sudo"] += 1
                    if set(row["rule"]["groups"]) & {"siemsoar_active", "siemsoar_enforce"}:
                        counts["in_forwarding_group"] += 1
            elif row.get("event_type") == "tls":
                counts["tls"] += 1
                port = row.get("src_port")
                if (address and row.get("src_ip") == address and row.get("dest_port") == 443
                        and row.get("tls", {}).get("sni") == "aws.amazon.com" and port in flows
                        and type(row.get("flow_id")) is int):
                    flows[port].add(row["flow_id"])
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
            counts["invalid"] += 1
    if sensor:
        counts["matching_sudo"] += 0
        counts["in_forwarding_group"] += 0
    else:
        counts.update(matching_tls=len(flows[49387]), control_tls=len(flows[49388]))
    return dict(counts)


def observation(start, end, *, sensor=None, address=None):
    from pathlib import Path

    path = ALERTS if sensor else EVE
    with Path(path).open("rb") as stream:
        size = stream.seek(0, 2)
        stream.seek(max(0, size - 16 * 1024 * 1024))
        partial = bool(stream.tell())
        if partial:
            stream.readline()
        result = count_rows(stream, start, end, sensor=sensor, address=address)
    return {"coverage": "tail_only" if partial else "current_file", "counts": result}
