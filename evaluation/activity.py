"""Human-readable operational views built from recorded events, never from assumed workflow steps."""
from datetime import datetime
from html import escape

SERVICES = {
    "guardduty": ("GuardDuty", "Phát hiện hoạt động bất thường trong tài khoản AWS."),
    "ec2": ("Wazuh và Suricata", "Thu thập sự kiện máy chủ và mạng. Chỉ kiểm tra trạng thái EC2 của lab."),
    "events": ("EventBridge", "Hai luật chuyển cảnh báo từ GuardDuty và Wazuh tới Lambda."),
    "lambda": ("Lambda ingest", "Chuẩn hóa, lọc bản gửi trùng và tạo hoặc gộp hồ sơ."),
    "stepfunctions": ("Step Functions", "Điều phối kiểm tra, chờ duyệt, ngăn chặn và khôi phục."),
    "cloudwatch": ("CloudWatch", "Theo dõi lỗi Lambda, quy trình thất bại và hàng đợi gửi lỗi."),
}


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
    return (f'<h4>Quá trình xử lý</h4>{warning}<small>Thời gian cộng dồn từ khi mở hồ sơ. '
            'Kênh nhận yêu cầu gửi chưa xác nhận người nhận đã đọc.</small>'
            f'<ol class="journey">{"".join(items)}</ol>')


def services(operations):
    cards = []
    readings = operations.get("services", {})
    for key, (name, note) in SERVICES.items():
        tone, value = readings.get(key, ("na", "Chưa kiểm tra"))
        if key == "ec2" and tone == "idle":
            note = "EC2 đã dừng. Chưa kiểm tra tiến trình Wazuh và Suricata."
        cards.append(f'<div class="service"><b>{name}</b><span class="indicator {escape(tone)}">{escape(value)}</span>'
                     f'<small>{note}</small></div>')
    return "".join(cards)


def title(case):
    check = case.get("source_check") or {}
    if check.get("versioned") and check.get("digest_verified") and not check.get("time_mismatch"):
        return check.get("title") or case.get("title") or f'rule_id · {case["rule_id"]}'
    return case.get("title") or f'rule_id · {case["rule_id"]}'


def recent(cases):
    entries = [(e["time"], i, c, e) for c in cases for i, e in enumerate(c["trace"]["timeline"]) if e.get("time")]
    entries.sort(key=lambda row: (row[0], row[1]), reverse=True)
    rows = []
    for when, _, case, event in entries[:8]:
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
                    f'<small>{stamp(when)} · {escape(source)}</small><b>{event_title(event)}</b>'
                    f'<small>{escape(str(name))} ›</small></button>')
    return "".join(rows) or "<p>Chưa ghi nhận hoạt động trong phạm vi này.</p>"
