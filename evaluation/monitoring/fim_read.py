"""Read only projected FIM fields for one lab sensor. No reference labels or response calls."""
import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from evaluation.monitoring.fim import profile
from simulation.runner import INSTANCE_RE, Runner


def read_today(runner, manager, sensor, revision):
    if not INSTANCE_RE.fullmatch(sensor):
        raise ValueError("invalid agent")
    command = """set -e
test -r /var/ossec/logs/alerts/alerts.json
jq -Rc 'fromjson? | select(.agent.name=="AGENT" and .syscheck.event=="modified"
and (.syscheck.path=="/etc/passwd" or .syscheck.path=="/etc/shadow"))
| {time:.timestamp, path:.syscheck.path, writer:.syscheck.audit.process.name,
rid:.rule.id, tags:[.rule.groups[] | select(startswith("siemsoar_rev_"))]}' /var/ossec/logs/alerts/alerts.json"""
    data = runner.ssm_run(manager, [command.replace("AGENT", sensor)])
    if len(data.encode()) >= 23000:
        raise ValueError("possible SSM truncation")
    result = []
    today = datetime.now(UTC).date()
    for line in data.splitlines():
        row = json.loads(line)
        stamp = datetime.fromisoformat(row["time"])
        if stamp.tzinfo is None:
            raise ValueError("missing timezone")
        if stamp.astimezone(UTC).date() != today:
            continue
        if row.pop("tags") != ["siemsoar_rev_" + revision]:
            raise ValueError("mixed or unverified ruleset")
        result.append({**row, "revision": revision})
    return result


def observe(runner, baseline):
    revision = runner.rules_release()
    if not revision:
        raise ValueError("missing published release")
    rows = read_today(runner, runner.instance("wazuh-manager"), runner.instance("suricata-sensor"), revision)
    now = datetime.now(UTC)
    if baseline is None:
        profile(rows, [], now.isoformat(), revision)
        return {"history": rows, "cutoff": now.isoformat(), "revision": revision}
    cutoff = datetime.fromisoformat(baseline["cutoff"])
    published = baseline.get("revision") or baseline.get("before", {}).get("published")
    if cutoff.date() != now.date() or cutoff >= now or published != revision:
        raise ValueError("need same-day, same-release history")
    prior = baseline["history"]
    if rows[:len(prior)] != prior:
        raise ValueError("log rotated or history changed")
    events = profile(prior, rows[len(prior):], baseline["cutoff"], revision)
    return {"events": events, "read_at": now.isoformat(), "cutoff": baseline["cutoff"], "revision": revision}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = observe(Runner(), json.loads(args.baseline.read_bytes()) if args.baseline else None)
    with args.out.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")
