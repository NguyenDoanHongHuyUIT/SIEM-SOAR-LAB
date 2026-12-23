"""Read a previously measured interval on the Manager. No command names leave the host."""
import hashlib
import json
import re
from collections import Counter
from datetime import datetime

from evaluation.monitoring.intake_probe import retained


def profile(sensor, start, end, rid):
    coverage, names, ids = {}, Counter(), set()
    latest = None
    missing = repeats = malformed = 0
    for line in retained(start, end, coverage):
        try:
            raw = line.rstrip(b"\r\n")
            row = json.loads(raw)
            if row["agent"]["name"] != sensor or str(row["rule"]["id"]) != rid:
                continue
            stamp = datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", row["timestamp"].replace("Z", "+00:00")))
            if stamp.utcoffset() is None:
                raise ValueError
            if not start <= stamp.timestamp() < end:
                continue
            key = row["id"]
            if not isinstance(key, str) or not key.strip():
                raise ValueError
            if key in ids:
                repeats += 1
                continue
            ids.add(key)
            mark = (stamp.timestamp(), hashlib.sha256(raw).hexdigest())
            if latest is None or mark > latest:
                latest = mark
            name = (row.get("data") or {}).get("audit", {}).get("command")
            if isinstance(name, str) and name.strip():
                names[name] += 1
            else:
                missing += 1
        except (KeyError, TypeError, AttributeError, ValueError, OverflowError):
            malformed += 1
    return {"rule_id": rid, "files": coverage, "distinct_ids": len(ids), "repeated_ids": repeats,
            "last_line_sha256": latest[1] if latest else None, "malformed": malformed,
            "missing_command": missing, "distinct_commands": len(names),
            "top_counts": [n for _, n in names.most_common(10)],
            "rows_with_repeated_command": sum(n for n in names.values() if n > 1)}


def reconcile(report, original):
    group, = [g for g in original["groups"] if g["rule_id"] == report["rule_id"]
              and g["route"] == "installed_wazuh_id"]
    if (report["malformed"] or report["repeated_ids"] or report["files"] != original["files"]
            or not report["distinct_ids"] or report["distinct_ids"] != group["unique"]
            or report["last_line_sha256"] != group["last_line_sha256"]):
        raise ValueError("profile does not reconcile with the observation")
    return {**report, "start": original["start"], "end_exclusive": original["end_exclusive"],
            "scope": "retained sensor rows only", "legitimacy": "unassessed"}



def collect(original, rid="80792"):
    import inspect
    from pathlib import Path

    from evaluation.monitoring import intake_probe
    from simulation.runner import Runner
    from tools import labctl

    runner = Runner()
    manager = runner.instance("wazuh-manager")
    sensor, = [i["id"] for i in labctl.instances() if i["role"] == "suricata-sensor"]
    start, end = (datetime.fromisoformat(original[key]).timestamp() for key in ("start", "end_exclusive"))
    source = Path(intake_probe.__file__).read_text(encoding="utf8") + "\n" + inspect.getsource(profile)
    command = f"python3 - <<'PY'\n{source}\nprint(json.dumps(profile({sensor!r},{start},{end},{rid!r})))\nPY"
    return reconcile(json.loads(runner.ssm_run(manager, [command])), original)
