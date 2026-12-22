"""Read the Wazuh CIS inventory and exercise native SSH correlation with existing offline log fixtures."""
import argparse
import base64
import json
import re
import zlib
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from evaluation.monitoring import wazuh_probe
from simulation.runner import Runner
from tools.rulesctl import load_metadata
from tools.wazuh_logtest import lines_of


def assess_sca(data):
    posture = data["sca"]
    counts = Counter(row[1] for row in posture["checks"])
    posture["consistent"] = (
        posture["sha256"] == data["agent_policy_sha256"] and posture["total"] > 0
        and len({row[0] for row in posture["checks"]}) == len(posture["checks"]) == posture["total"]
        and counts == Counter({"passed": posture["passed"], "failed": posture["failed"],
                               "not applicable": posture["invalid"]}))
    posture["manager_end"] = datetime.fromtimestamp(posture["end_epoch"], UTC).isoformat()
    posture["predates_boot"] = posture["end_epoch"] < data["boot_epoch"]
    posture["usable"] = (posture["consistent"] and not posture["predates_boot"]
                         and posture["end_epoch"] <= datetime.fromisoformat(data["collected_at"]).timestamp())


def assess(data, tests, revision):
    assess_sca(data)
    if not tests or set(tests) != set(data["ssh"]):
        raise ValueError("missing correlation rule")
    for rid, info in data["ssh"].items():
        parent = info["parent"]
        info["native"] = bool(info["if_matched_sid"] and parent.get("frequency") and parent.get("timeframe")
                              and info["same_source_ip"])
        for sample, fixture in zip(info["samples"], tests[rid], strict=True):
            ids = sample["ids"]
            sample["expected"] = fixture["expect"]
            sample["complete"] = len(ids) == len(lines_of(fixture)) > 0
            if fixture["expect"] == "match":
                ok = ids and ids[-1] == rid and rid not in ids[:-1]
            else:
                ok = fixture["expect"] == "no_match" and rid not in ids
            if any(value in tests for value in ids):
                ok = ok and sample["revision"] == [revision] and sample["shadow"]
            sample["passed"] = bool(info["native"] and sample["complete"] and ok)
    return data


def summary(data):
    """Omit per-check results from any shared report."""
    return {**data, "sca": {key: value for key, value in data["sca"].items() if key != "checks"}}


def collect():
    runner = Runner()
    sensor = runner.instance("suricata-sensor")
    manager = runner.instance("wazuh-manager")
    revision = runner.rules_release()
    if not re.fullmatch("[0-9a-f]{40}", revision or ""):
        raise ValueError("missing published version")
    meta = load_metadata()
    tests = {rid: meta["wazuh-" + rid]["tests"] for rid in ("100120", "100121")}
    logs = {rid: [lines_of(t) for t in samples] for rid, samples in tests.items()}
    packed = base64.b64encode(zlib.compress(json.dumps(logs).encode())).decode()
    script = Path(wazuh_probe.__file__).read_text(encoding="utf8")
    script += f"\nimport base64,json,zlib\nlogs=json.loads(zlib.decompress(base64.b64decode('{packed}')))\n"
    script += f"print(json.dumps(probe({sensor!r},logs),separators=(',',':')))"
    data = json.loads(runner.ssm_run(manager, ["python3 - <<'PY'\n" + script + "\nPY"], timeout=180))
    policy = data["sca"]["policy"]
    if not re.fullmatch(r"cis_[a-zA-Z0-9_-]+", policy):
        raise ValueError("unexpected policy filename")
    lines = runner.ssm_run(sensor, ["set -e", "systemctl is-active wazuh-agent",
                                    "awk '/^btime /{print $2}' /proc/stat", "dpkg-query -W wazuh-agent",
                                    f"sha256sum /var/ossec/ruleset/sca/{policy}.yml"]).splitlines()
    data.update(boot_epoch=int(lines[1]), agent_version=lines[2].split()[-1], agent_policy_sha256=lines[3].split()[0],
                published=revision, collected_at=datetime.now(UTC).isoformat())
    return assess(data, tests, revision)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--summary", action="store_true", help="omit per-check results")
    args = parser.parse_args()
    result = collect()
    with args.out.open("x", encoding="utf8", newline="\n") as stream:
        json.dump(summary(result) if args.summary else result, stream, indent=2)
        stream.write("\n")
