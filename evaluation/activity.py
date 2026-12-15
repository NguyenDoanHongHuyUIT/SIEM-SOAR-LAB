"""Human-readable operational views built from recorded events, never from assumed workflow steps."""
from datetime import datetime, timedelta, timezone
from html import escape

SERVICES = {"guardduty": "GuardDuty", "ec2": "EC2 lab", "events": "EventBridge",
            "lambda": "Lambda ingest", "stepfunctions": "Step Functions", "cloudwatch": "CloudWatch"}


def stamp(value):
    return f'<time class=raw>{escape(str(value))}</time>' if value else "Chưa rõ giờ"


def event_title(event):
    return escape(event["action"] or "—")


def elapsed(start, end):
    try:
        seconds = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
    except (TypeError, ValueError):
        return ""
    if seconds < 0:
        return ""
    if seconds < 60:
        return f"+{seconds:.1f} giây"
    return f"+{int(seconds // 60)} phút {int(seconds % 60)} giây"


INTEGRITY = {"verified": "Khớp phiên bản và SHA-256", "unknown": "Chưa xác minh",
             "conflict": "Có chênh lệch", "duplicate": "Trùng mã giao nhận"}


def link_detail(link):
    if not link:
        return ""
    fields = [link.get(k) for k in ("source", "rule_id", "event_time", "title")]
    info = " · ".join(escape(str(v)) for v in fields if v is not None)
    code = link.get("delivery_hash")
    tracking = f' · delivery SHA-256 · {escape(code[:16])}…' if code else ""
    return f'<small>{info}</small><small>{INTEGRITY[link["integrity"]]}{tracking}</small>'


def journey(case):
    events = case["trace"]["timeline"]
    if not events:
        return "<p>Chưa có nhật ký để dựng lại quá trình xử lý.</p>"
    start = next((e["time"] for e in events if e["action"] == "case_created"), None)
    items = []
    for event in events:
        meta = [event["role"], event.get("channel"), *event.get("sent", [])]
        detail = " · ".join(escape(str(v)) for v in meta if v)
        lag = elapsed(start, event["time"])
        items.append(f'<li><b>{event_title(event)}</b><small>{stamp(event["time"])} · {detail}</small>'
                     f'{link_detail(event.get("link"))}<span>{lag}</span></li>')
    warning = "<p class=bad>Chạy thử · các bước mô phỏng không xác nhận thay đổi trên AWS.</p>" if case["dry_run"] else ""
    return (f'<h4>Log · Δt từ lúc mở</h4>{warning}'
            f'<ol class="journey">{"".join(items)}</ol>')


def services(operations):
    cards = []
    readings = operations.get("services", {})
    for key, name in SERVICES.items():
        tone, value = readings.get(key, ("na", "Chưa kiểm tra"))
        cards.append(f'<div class="service">{name}<span class="indicator {escape(tone)}">{escape(value)}</span></div>')
    return "".join(cards)


def title(case):
    check = case.get("source_check") or {}
    if check.get("versioned") and check.get("digest_verified") and not check.get("time_mismatch"):
        return check.get("title") or case.get("title") or f'rule_id · {case["rule_id"]}'
    return case.get("title") or f'rule_id · {case["rule_id"]}'


def log_stamp(value):
    try:
        ts = datetime.fromisoformat(value)
        if ts.tzinfo:
            return ts.astimezone(timezone(timedelta(hours=7))).strftime("%d/%m/%y %H:%M:%S")
    except (TypeError, ValueError):
        pass
    return escape(str(value or "—"))


def recent(cases):
    entries = [(e.get("time") or "", i, c, e) for c in cases for i, e in enumerate(c["trace"]["timeline"])]
    def order(row):
        try:
            stamp = datetime.fromisoformat(row[0])
            if stamp.tzinfo:
                return stamp.timestamp(), row[1]
        except ValueError:
            pass
        return float("-inf"), row[1]

    entries.sort(key=order, reverse=True)
    rows = []
    for when, _, case, event in entries:
        name = title(case)
        source = case["source"]
        if event.get("action") == "alert_deduplicated":
            link = event.get("link") or {}
            source = link.get("source") or "Chưa xác minh"
            name = link.get("title") or case["case_id"]
        elif case["attribution"]["kind"] == "sample":
            source += " · Mẫu thử"
        elif case["attribution"]["kind"] == "simulation":
            source += " · Mô phỏng"
        rows.append(f'<button class="activity" data-case="{escape(case["case_id"])}">'
                    f'<time class="raw" title="{escape(when)}">{log_stamp(when)}</time><span>{escape(source)}</span>'
                    f'<b>{event_title(event)}</b><span title="{escape(str(name))}">{escape(str(name))}</span></button>')
    return "".join(rows) or "<p>Chưa có log</p>"
