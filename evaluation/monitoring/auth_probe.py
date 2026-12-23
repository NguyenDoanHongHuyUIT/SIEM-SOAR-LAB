"""Read-only probes sent to the two lab nodes. No raw log lines in the response."""
import hashlib
import json
import re
import subprocess
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

AUTH = "/var/log/auth.log"
AUDIT = "/var/log/audit/audit.log"
LIMIT = 100
UTC_ZONE = timezone.utc  # noqa: UP017 - Ubuntu 22.04 uses Python 3.10


def counters(state):
    rows = state.get("global", {}).get("files", [])
    out = {}
    for path in (AUTH, AUDIT, "journald"):
        files = [f for f in rows if f.get("location") == path]
        entry = {"entries": len(files), "events": None, "drops": None}
        if len(files) == 1:
            events = files[0].get("events")
            drops = [t.get("drops") for t in files[0].get("targets", []) if t.get("name") == "agent"]
            if type(events) is int and events >= 0:
                entry["events"] = events
            if len(drops) == 1 and type(drops[0]) is int and drops[0] >= 0:
                entry["drops"] = drops[0]
        out[path] = entry
    return out


def _clock():
    result = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
                            capture_output=True, text=True, timeout=5)
    ntp = result.stdout.strip()
    return {"epoch": time.time(), "ntp": ntp if result.returncode == 0 and ntp in ("yes", "no") else "unknown"}


def _tail(path, status):
    try:
        with Path(path).open("rb") as stream:
            size = stream.seek(0, 2)
            stream.seek(max(size - 16 * 1024 * 1024, 0))
            status[path] = "tail_only" if stream.tell() else "current_file"
            if stream.tell():
                stream.readline()
            for line in stream:
                yield line.decode("utf8", "replace").rstrip("\n")
    except OSError:
        status[path] = "unavailable"


def _tag(salt, text):
    return hashlib.sha256((salt + text).encode()).hexdigest()


def _session(line):
    # Use the audit header, never the embedded command or account name.
    match = re.match(r"^type=\w+ msg=audit\([0-9.]+:\d+\): .*?\bauid=(\d+) (?:uid=.*? )?ses=(\d+) ", line)
    if match and all(len(v) <= 10 and int(v) < 4294967295 for v in match.groups()):
        return match.groups()


def audit_rows(lines, start, end, salt):
    counts = Counter()
    sessions = []
    rows = []
    for line in lines:
        line = line.partition("\x1d")[0]
        match = re.match(r"^type=(USER_LOGIN|USER_START|USER_END|USER_CMD|SYSCALL) msg=audit\((\d+\.\d+):(\d+)\): ", line)
        if not match:
            continue
        kind, epoch, serial = match.groups()
        stamp = float(epoch)
        if not start <= stamp < end:
            continue
        if kind == "SYSCALL" and ' exe="/usr/bin/sudo" ' not in line:
            continue
        sshd = ' exe="/usr/sbin/sshd" ' in line
        if kind in ("USER_START", "USER_END") and not sshd:
            continue
        counts[kind] += 1
        key = _session(line)
        if not key:
            counts["missing_login_uid_or_session"] += 1
        elif sshd and line.endswith(" res=success'"):
            if kind == "USER_LOGIN":
                sessions.append((stamp, key, "login"))
            elif kind == "USER_START" and "msg='op=PAM:session_open " in line:
                sessions.append((stamp, key, "open"))
            elif kind == "USER_END" and "msg='op=PAM:session_close " in line:
                sessions.append((stamp, key, "close"))
        elif kind == "USER_CMD" and ' exe="/usr/bin/sudo" ' in line and line.endswith(" res=success'"):
            sessions.append((stamp, key, "command"))
        elif kind == "SYSCALL" and " success=yes " in line:
            sessions.append((stamp, key, "sudo"))
        rows.append(["audit", _tag(salt, "audit:" + epoch + ":" + serial), stamp])
    logins, opened = Counter(), Counter()
    closed = set()
    # Equal timestamps cannot establish order. A close wins any tie.
    order = {"close": 0, "command": 1, "sudo": 1, "login": 2, "open": 2}
    for _, key, event in sorted(sessions, key=lambda x: (x[0], order[x[2]])):
        if event == "close":
            closed.add(key)
        elif event == "open":
            opened[key] += 1
            counts["sshd_pam_open_with_session"] += 1
        elif event == "login":
            logins[key] += 1
            counts["ssh_login_with_session"] += 1
        else:
            label = "sudo" if event == "sudo" else "sudo_user_cmd"
            counts[label + "_with_session"] += 1
            unique = key not in closed and logins[key] <= 1 and opened[key] <= 1
            counts[label + "_after_one_matching_login"] += int(unique and logins[key] == 1)
            counts[label + "_after_one_sshd_pam_open"] += int(unique and opened[key] == 1)
    return rows, dict(counts)


def auth_rows(lines, start, end, salt):
    rows = []
    year = datetime.fromtimestamp(start, UTC_ZONE).year
    for line in lines:
        match = re.match(r"^(\S+|[A-Z][a-z]{2} +\d+ \d+:\d+:\d+) \S+ (sshd|sudo)(?:\[\d+\])?: ", line)
        if not match:
            continue
        value, kind = match.groups()
        try:
            when = (datetime.fromisoformat(value.replace("Z", "+00:00")) if "T" in value else
                    datetime.strptime(str(year) + " " + value, "%Y %b %d %H:%M:%S").replace(tzinfo=UTC_ZONE))
            if when.utcoffset() is not None and start <= when.timestamp() < end:
                rows.append([kind, _tag(salt, line), when.timestamp()])
        except (ValueError, OverflowError):
            continue
    return rows


def _journal_tag(salt, program, body):
    return _tag(salt, "journal:" + program + ":" + body.strip())


def journal_rows(lines, start, end, salt):
    rows, issues = [], Counter()
    for line in lines:
        try:
            item = json.loads(line)
            program = item["_COMM"]
            if program not in ("sshd", "sudo"):
                continue
            stamp = int(item["__REALTIME_TIMESTAMP"]) / 1_000_000
            if not start <= stamp < end:
                continue
            if not isinstance(item["MESSAGE"], str) or not item["MESSAGE"].strip():
                raise ValueError
            if not all(re.fullmatch("[0-9]{1,10}", str(item.get(k))) and int(item[k]) < 4294967295
                       for k in ("_AUDIT_LOGINUID", "_AUDIT_SESSION")):
                issues["missing_login_uid_or_session"] += 1
            rows.append(["journal_" + program, _journal_tag(salt, program, item["MESSAGE"]), stamp])
        except (TypeError, KeyError, ValueError, OverflowError):
            issues["invalid_record"] += 1
    return rows, dict(issues)


def _journal(start, end, salt, status):
    result = subprocess.run(["journalctl", "-b", "--no-pager", "-o", "json", "--since", "@" + str(int(start)),
                             "--until", "@" + str(int(end) + 1), "-n", "1001", "_COMM=sshd", "+", "_COMM=sudo"],
                            capture_output=True, timeout=15)
    if result.returncode:
        status["journald"] = "unavailable"
        return [], {}
    lines = result.stdout.splitlines()
    status["journald"] = "tail_only" if len(lines) >= 1001 else "current_boot"
    return journal_rows(lines, start, end, salt)


def sensor(since, end, salt):
    if time.localtime().tm_gmtoff != 0:
        raise ValueError("lab timezone must be UTC")
    boot = int(
        next(line.split()[1] for line in Path("/proc/stat").read_text(encoding="utf-8").splitlines() if line.startswith("btime "))
    )
    start = max(since, boot)
    status = {}
    audit, counts = audit_rows(_tail(AUDIT, status), start, end, salt)
    auth = auth_rows(_tail(AUTH, status), start, end, salt)
    try:
        state = json.loads(Path("/var/ossec/var/run/wazuh-logcollector.state").read_bytes())
        collector = counters(state)
    except (ValueError, OSError):
        collector = None
    kernel = subprocess.check_output(["auditctl", "-s"], text=True, timeout=5)
    journal, issues = _journal(start, end, salt, status)
    rows = journal + audit + auth
    return {"start": start, "clock": _clock(), "files": status, "collector": collector,
            "kernel": {k: int(v) for k, v in re.findall(r"^(enabled|lost|backlog) +(\d+)$", kernel, re.M)},
            "session_counts": counts, "journal_issues": issues,
            "observed": dict(Counter(r[0] for r in rows)),
            "truncated": len(rows) > LIMIT, "rows": rows[:LIMIT]}


def manager(sensor_name, start, end, salt):
    status, rows, counts = {}, [], Counter()
    for line in _tail("/var/ossec/logs/alerts/alerts.json", status):
        try:
            alert = json.loads(line)
            if (alert.get("agent") or {}).get("name") != sensor_name:
                continue
            when = datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", alert["timestamp"]))
            if when.utcoffset() is None:
                raise ValueError
            stamp = when.timestamp()
            if not start <= stamp < end:
                continue
            raw = alert.get("full_log") or ""
            if alert.get("location") in (AUTH, "journald"):
                program = (alert.get("predecoder") or {}).get("program_name")
                if program not in ("sshd", "sudo"):
                    continue
                if alert["location"] == AUTH:
                    tag = _tag(salt, raw)
                else:
                    header = re.match(r"^(?:[A-Z][a-z]{2} +\d+ \d+:\d+:\d+|\S+) \S+ (sshd|sudo)(?:\[\d+\])?: (.+)$", raw)
                    if not header or header[1] != program:
                        counts["unsupported_journal_format"] += 1
                        continue
                    tag = _journal_tag(salt, program, header[2])
            elif alert.get("location") == AUDIT:
                m = re.search(r"\bmsg=audit\((\d+\.\d+):(\d+)\)", raw)
                if not m or not re.search(r"\btype=(USER_LOGIN|USER_START|USER_END|USER_CMD) | exe=\"/usr/bin/sudo\" ", raw):
                    continue
                tag = _tag(salt, "audit:" + m[1] + ":" + m[2])
                fields = (alert.get("data") or {}).get("audit") or {}
                original = _session(raw.partition("\x1d")[0])
                if original:
                    decoded = tuple(str(fields.get(k, "")) for k in ("auid", "session"))
                    if not all(re.fullmatch("[0-9]{1,10}", v) and int(v) < 4294967295 for v in decoded):
                        counts["session_decode_unavailable"] += 1
                    elif original == decoded:
                        counts["session_decode_matches_raw"] += 1
                    else:
                        counts["session_decode_mismatch"] += 1
                for name in ("auid", "session"):
                    if name in fields:
                        counts[name + "_field"] += 1
                        value = str(fields[name])
                        if re.fullmatch("[0-9]{1,10}", value) and int(value) < 4294967295:
                            counts[name + "_usable"] += 1
            else:
                continue
            groups = alert["rule"]["groups"]
            forwarded = bool({"siemsoar_active", "siemsoar_enforce"}.intersection(groups))
            rows.append([tag, stamp, forwarded, _tag(salt, alert["id"])])
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
            counts["invalid_alert"] += 1
    return {"clock": _clock(), "files": status, "counts": dict(counts), "observed": len(rows),
            "truncated": len(rows) > LIMIT, "rows": rows[:LIMIT]}
