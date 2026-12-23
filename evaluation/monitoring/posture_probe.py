"""SSM payload for the lab hosts. Project counts only, never raw inventory or index documents."""
import hashlib
import http.client
import json
import os
import re
import sqlite3
import ssl
import subprocess
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def index_result(body):
    shards = body.get("_shards", {})
    if not (shards.get("failed") == 0 and shards.get("total") == shards.get("successful")
            and shards.get("total", 0) > 0 and type(body.get("count")) is int and body["count"] >= 0):
        return {"state": "incomplete", "documents": None}
    return {"state": "read", "documents": body["count"]}


def vulnerability_count(agent):
    """Fixed local count request, verified TLS. Never retrieve findings or credentials over SSM."""
    certs = Path("/etc/wazuh-indexer/certs")
    try:
        ctx = ssl.create_default_context(cafile=certs / "root-ca.pem")
        ctx.load_cert_chain(certs / "admin.pem", certs / "admin-key.pem")
        with closing(http.client.HTTPSConnection("127.0.0.1", 9200, context=ctx, timeout=8)) as conn:
            conn.request("POST", "/wazuh-states-vulnerabilities-*/_count?allow_no_indices=false",
                         json.dumps({"query": {"term": {"agent.id": agent}}}), {"Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status != 200:
                return {"state": f"http_{response.status}", "documents": None}
            return index_result(json.load(response))
    except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError) as error:
        return {"state": type(error).__name__, "documents": None}


def inventory(db):
    output = {}
    for category, table in (("packages", "sys_programs"), ("services", "sys_services"),
                            ("processes", "sys_processes"), ("operating_system", "sys_osinfo")):
        try:
            count, first, last = db.execute(
                f"SELECT count(*),min(scan_time),max(scan_time) FROM {table}"  # noqa: S608 - fixed tables above
            ).fetchone()
            output[category] = {"rows": count, "oldest_row": first, "newest_row": last}
        except sqlite3.OperationalError:
            output[category] = {"rows": None, "state": "unavailable"}
    return output


def boot():
    return int(next(line.split()[1] for line in Path("/proc/stat").read_text(encoding="ascii").splitlines()
                    if line.startswith("btime ")))


def markers(lines, since):
    result = {}
    for line in lines:
        if line[:19] < since:
            continue
        match = re.search(r"wazuh-analysisd: INFO: Total rules enabled: '(\d+)'", line)
        if match:
            result["rules_enabled"] = int(match[1])
            result["rules_at"] = line[:19]
        if "vulnerability-scanner: INFO: Vulnerability scanner module started." in line:
            result["scanner_started"] = line[:19]
        if "vulnerability-scanner: INFO: Stopping vulnerability_scanner module." in line:
            result.pop("scanner_started", None)
        if "syscollector: INFO: Evaluation finished." in line:
            result["syscollector_finished"] = line[:19]
    return result


def recent():
    if datetime.now().astimezone().utcoffset().total_seconds() != 0:
        raise ValueError("lab log timestamps must be UTC")
    start = datetime.fromtimestamp(boot(), timezone.utc).strftime("%Y/%m/%d %H:%M:%S")  # noqa: UP017 - Ubuntu 22.04
    with Path("/var/ossec/logs/ossec.log").open(encoding="utf8", errors="replace") as stream:
        return markers(stream, start)


def manager(agent, sca_reader, index_count):
    subprocess.run(["systemctl", "is-active", "--quiet", "wazuh-manager"], check=True)
    path = Path("/var/ossec/queue/db") / (agent + ".db")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        sca = sca_reader(db)
        assets = inventory(db)
    xml = Path("/var/ossec/etc/rules/siemsoar_rules.xml")
    return {"sca": sca, "inventory": assets, "manager": recent(), "xml_sha256": hashlib.sha256(xml.read_bytes()).hexdigest(),
            "vulnerabilities": vulnerability_count(agent) if index_count else {"state": "not_requested", "documents": None}}


def file_counts(path):
    """Disk only. Count action prefixes independently of the runtime engine."""
    if not path.is_file():
        return None
    actions = Counter()
    with path.open(encoding="utf8", errors="replace") as stream:
        for line in stream:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            word = line.split(maxsplit=1)[0]
            actions[word if word in ("alert", "pass", "drop", "reject", "rejectboth", "rejectsrc", "rejectdst")
                    else "unclassified"] += 1
    return dict(actions)


def inventory_interval(xml):
    # Return no interval for an ambiguous local configuration.
    blocks = re.findall(r'<wodle\s+name="syscollector"\s*>(.*?)</wodle>', re.sub(r"<!--.*?-->", "", xml, flags=re.S), re.S)
    if len(blocks) != 1 or re.search(r"<disabled>\s*yes\s*</disabled>", blocks[0]):
        return None
    values = re.findall(r"<interval>\s*([0-9]+)([smhd]?)\s*</interval>", blocks[0])
    if len(values) != 1:
        return None
    value, unit = values[0]
    return int(value) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def capture_state(engine_log, stats, pid, process_start, now):
    """Require the current process and fresh samples. An idle interface is inconclusive."""
    dates = re.findall(r"(?m)^\[" + str(pid) + r" - Suricata-Main\] ([0-9: -]{19}) .*Engine started\.", engine_log)
    if not dates:
        return {"state": "engine_start_unobserved"}
    started = datetime.strptime(dates[-1], "%Y-%m-%d %H:%M:%S")
    if not process_start <= started <= now:
        return {"state": "engine_start_unobserved"}
    samples = []
    for part in re.split(r"(?m)^Date: ", stats)[1:]:
        packet = re.search(r"(?m)^capture\.kernel_packets\s+\|\s+Total\s+\|\s+(\d+)", part)
        if packet:
            at = datetime.strptime(part[:22], "%m/%d/%Y -- %H:%M:%S")
            if started <= at <= now:
                samples.append((at, int(packet[1])))
    state = {"state": "awaiting_samples", "engine_started_utc": started.isoformat(),
             "samples": [{"utc": t.isoformat(), "kernel_packets": n} for t, n in samples[-2:]]}
    if len(samples) >= 2:
        (a, previous), (b, current) = samples[-2:]
        # Only extrapolate for one measured sampling interval.
        if b <= a or now - b > b - a:
            state["state"] = "stale_or_unordered"
        elif current > previous:
            state["state"] = "packets_observed"
        else:
            state["state"] = "no_increase"
    return state


def capture_health():
    def tail(name):
        with (Path("/var/log/suricata") / name).open("rb") as stream:
            stream.seek(max(0, stream.seek(0, 2) - 512 * 1024))
            return stream.read().decode("utf8", "replace")

    try:
        if datetime.now().astimezone().utcoffset().total_seconds() != 0:
            return {"state": "non_utc_clock"}
        # On the lab Ubuntu service MainPID is zero even while the engine is running.
        pid = int(Path("/run/suricata.pid").read_text(encoding="ascii"))
        if Path(f"/proc/{pid}/exe").resolve(strict=True).name != "suricata":
            return {"state": "unavailable"}
        fields = Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
        start = datetime.fromtimestamp(boot() + int(fields[19]) / os.sysconf("SC_CLK_TCK"))
        return capture_state(tail("suricata.log"), tail("stats.log"), pid, start, datetime.now())
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return {"state": "unavailable"}


def sensor(policy):
    subprocess.run(["systemctl", "is-active", "--quiet", "wazuh-agent"], check=True)
    policy_file = Path("/var/ossec/ruleset/sca") / (policy + ".yml")
    try:
        raw = json.loads(subprocess.check_output(["suricatasc", "-c", "ruleset-stats"], timeout=10))
        if raw["return"] != "OK" or not raw["message"]:
            raise ValueError("no stats")
        engines = [{key: entry[key] for key in ("id", "rules_loaded", "rules_failed", "rules_skipped")}
                   for entry in raw["message"]]
    except (KeyError, OSError, ValueError, TypeError, subprocess.SubprocessError):
        engines = None
    rules = Path("/var/lib/suricata/rules/siemsoar.rules")
    return {"agent_policy_sha256": hashlib.sha256(policy_file.read_bytes()).hexdigest(), "boot_epoch": boot(),
            "sensor": recent(), "suricata_engines": engines, "capture_health": capture_health(),
            "interval_seconds": inventory_interval(Path("/var/ossec/etc/ossec.conf").read_text(encoding="utf8")),
            "suricata_files": {name: file_counts(rules.with_name(name)) for name in ("siemsoar.rules", "suricata.rules")},
            "managed_sha256": hashlib.sha256(rules.read_bytes()).hexdigest() if rules.is_file() else None}
