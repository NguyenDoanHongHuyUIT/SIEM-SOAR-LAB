"""Run only via SSM on the designated temporary lab sensor with explicit opt-in."""

import datetime
import json
import os
import secrets
import subprocess
import time

if os.environ.get("SIEMSOAR_FIM_TRIAL") != "holdout" or not __debug__:
    raise SystemExit("lab trial not enabled")


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()  # noqa: UP017 - sensor Python 3.10


def snapshot():
    data = {}
    for path in ("/etc/passwd", "/etc/shadow"):
        s = os.stat(path)
        data[path] = [s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns]
    return data


def connected():
    assert "status='connected'" in open("/var/ossec/var/run/wazuh-agentd.state").read()
    assert subprocess.check_output(["timedatectl", "show", "-p", "NTPSynchronized", "--value"]).strip() == b"yes"


name = "siemsoar_svc_" + secrets.token_hex(5)
assert subprocess.run(["id", "-u", name], capture_output=True).returncode == 1
create, remove = sorted(secrets.SystemRandom().sample(range(4), 2))
created = None
rows = []


def cleanup():
    assert created and subprocess.check_output(["id", "-u", name]) == created
    subprocess.run(["userdel", name], check=True)


try:
    for i in range(4):
        if i:
            time.sleep(5)
        connected()
        start = stamp()
        before = snapshot()
        if i == create:
            command = "useradd"
            subprocess.run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", name], check=True)
            created = subprocess.check_output(["id", "-u", name])
        elif i == remove:
            command = "userdel"
            cleanup()
            created = None
        else:
            command = "id"
            subprocess.run(["id", "-u"], check=True, capture_output=True)
        time.sleep(30)
        after = snapshot()
        end = stamp()
        connected()
        rows.append(dict(start=start, end=end, before=before, after=after, command=command))
finally:
    if created:
        cleanup()
assert subprocess.run(["id", "-u", name], capture_output=True).returncode == 1
print(json.dumps(rows))
