"""Run pinned syslog records through an isolated local analysisd. Never send to AWS."""
import argparse
import hashlib
import json
import secrets
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
# Embedded Python runs inside a disposable, network-disabled manager.
_CAPTURE = r"""
import json, socket, sys, time
file = "/var/ossec/logs/alerts/alerts.json"
spec = json.load(sys.stdin)
for i, log in enumerate(spec["logs"]):
    label = "dacn-replay-" + spec["nonce"] + "-" + str(i)
    with open(file, "rb") as fh:
        fh.seek(0, 2)
        start = time.monotonic()
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.settimeout(spec["timeout"])
            sock.sendto(("1:" + label + ":" + log).encode(), "/var/ossec/queue/sockets/queue")
        while time.monotonic() - start < spec["timeout"]:
            pos = fh.tell()
            line = fh.readline()
            if not line.endswith(b"\n"):
                fh.seek(pos)
                time.sleep(0.05)
                continue
            alert = json.loads(line)
            if alert.get("location") == label and alert.get("full_log") == log:
                print(json.dumps({"elapsed_ms": round(1000*(time.monotonic()-start),2), "alert":alert}), flush=True)
                break
        else:
            print(json.dumps({"timeout":True}), flush=True)
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inputs(plan):
    logs = []
    for spec in plan["inputs"]:
        data = yaml.safe_load((ROOT / spec["path"]).read_bytes())
        log = data["tests"][spec["index"]]["log"]
        if sha(log.encode()) != spec["log_sha256"]:
            raise ValueError("fixture changed")
        logs.append(log)
    return logs * plan["repetitions"]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--container", required=True)
    args = ap.parse_args()
    raw = (ROOT / "lab/replay.json").read_bytes()
    plan = json.loads(raw)
    name = args.container
    info, = json.loads(subprocess.check_output(["docker", "inspect", "--type=container", name]))
    if (info["Image"] != plan["image"] or info["HostConfig"]["NetworkMode"] != "none"
            or (info["Config"]["Labels"] or {}).get("dacn.trial") != "110"):
        ap.error("expected a dedicated offline Wazuh container")
    cmd = ["docker", "exec", "-i", info["Id"]]
    rule = subprocess.check_output([*cmd, "cat", "/var/ossec/etc/rules/siemsoar_rules.xml"])
    if sha(rule) != plan["rules_sha256"]:
        ap.error("generated XML differs from frozen release")
    request = {"logs": inputs(plan), "nonce": secrets.token_hex(8), "timeout": plan["timeout_seconds"]}
    with args.out.open("xb") as out:
        header = {"plan_sha256": sha(raw), "started": datetime.now(UTC).isoformat(), "nonce": request["nonce"]}
        out.write((json.dumps(header) + "\n").encode())
        out.flush()
        subprocess.run([*cmd, "/var/ossec/framework/python/bin/python3", "-c", _CAPTURE],
                       input=json.dumps(request).encode(), stdout=out, check=True,
                       timeout=len(request["logs"]) * request["timeout"] + 30)


if __name__ == "__main__":
    main()
