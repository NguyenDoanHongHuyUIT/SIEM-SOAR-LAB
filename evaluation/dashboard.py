"""Self-contained report. Only insert escaped text into the static HTML template."""
from html import escape
from pathlib import Path
from string import Template

REASONS = {
    "missing_expectation": "Thiếu phương án kỳ vọng trước khi chạy",
    "missing_proposal": "Thiếu phương án SOAR",
    "plan_mismatch": "Sai phương án",
    "review_only": "Đúng yêu cầu chỉ xem xét",
    "missing_target": "Thiếu dữ liệu đối chiếu đích",
    "target_mismatch": "Sai tài nguyên đích",
    "match": "Đúng phương án và đích",
}
LABELS = {"shadow_violation": "Vi phạm shadow", "unplanned": "Ngoài dự kiến", "robustness": "Thử khả năng chịu lỗi",
          "sample": "Mẫu thử", "pipeline_only": "Chỉ thử luồng", "invalid_run": "Lượt thử lỗi",
          "unlabelled": "Chưa gán nhãn", "canary": "Canary", "fp_human": "Người duyệt báo sai"}
PLANS = {"ec2_isolate": "Cô lập EC2", "none": "Chỉ xem xét", "iam_key_disable": "Vô hiệu hóa khóa IAM",
         "unknown": "Chưa rõ"}
TIMES = {"approval_wait_s": "Chờ duyệt", "time_to_containment_s": "Duyệt đến ngăn chặn",
         "case_to_containment_s": "Mở case đến ngăn chặn", "time_to_restore_s": "Khôi phục"}


def text(value):
    return escape(str(value)) if value is not None else "—"


def percent(value):
    return f"{value:.1%}" if value is not None else "—"


def rate(row, key):
    value = row[key]
    ci = row.get(key + "_ci95")
    interval = f"<small>{percent(ci[0])} – {percent(ci[1])}</small>" if ci else ""
    bar = f'<meter min="0" max="1" value="{float(value)}"></meter>' if value is not None else ""
    return f"<td>{percent(value)}{bar}{interval}</td>"


def rules_table(rules):
    rows = []
    for rid, r in sorted(rules.items()):
        fp = r["fp"] + r.get("human_fp", 0) + r.get("shadow_violation", 0)
        note = f'{text(r.get("state"))} · {r["benign_runs"]} lượt lành tính' if "benign_runs" in r else (
            f'{r.get("shadow_violation", 0)} vi phạm shadow · {r.get("human_fp", 0)} FP do người duyệt')
        scores = "".join(rate(r, k) for k in ("precision", "recall", "f1"))
        rows.append(f'<tr><th>{text(rid)}<small>{note}</small></th><td>{r["tp"]}</td><td>{fp}</td>'
                    f'<td>{r["fn"]}</td>{scores}</tr>')
    return "".join(rows) or '<tr><td colspan="7">Chưa có luật được ghi nhận.</td></tr>'


RECOVERY = {"verified": "Đã xác minh", "legacy": "Xác minh theo nhật ký cũ", "unknown": "Thiếu bằng chứng",
            "simulation": "Chạy thử", "conflict": "Cần kiểm tra kết quả", "incomplete": "Chưa hoàn tất"}


STATES = {"NEW": "Mới", "NOTIFIED": "Đã thông báo", "APPROVED": "Đã duyệt",
          "ISOLATING": "Đang cô lập", "ISOLATED": "Đã cô lập", "RESTORING": "Đang khôi phục",
          "RESTORED": "Đã khôi phục", "DISMISSED": "Đã bỏ qua", "ACKNOWLEDGED": "Đã ghi nhận",
          "FAILED": "Xử lý lỗi", "EXPIRED": "Hết hạn"}
TITLES = {"UnauthorizedAccess:EC2/SSHBruteForce": "Nhiều lần thử đăng nhập SSH",
          "Recon:EC2/PortProbeUnprotectedPort": "Dò cổng mạng trên EC2",
          "Stealth:IAMUser/CloudTrailLoggingDisabled": "CloudTrail bị tắt ghi nhật ký",
          "Policy:IAMUser/RootCredentialUsage": "Sử dụng tài khoản gốc AWS",
          "Backdoor:EC2/C&CActivity.B": "Kết nối nghi vấn từ EC2",
          "100110": "Tạo tài khoản người dùng"}
SOURCES = {"guardduty": "GuardDuty", "wazuh": "Wazuh", "suricata": "Suricata"}


def group(state):
    if state in {"FAILED", "EXPIRED"}:
        return "issues"
    if state in {"ACKNOWLEDGED", "DISMISSED", "RESTORED"}:
        return "closed"
    return "open"


def trace_panel(case):
    t = case["trace"]
    rows = "".join(
        f'<li><small>{text(e["time"])} · {text(e["role"])} · {text(e["channel"])}</small>{text(e["action"])}</li>'
        for e in t["timeline"])
    match = {None: "Thiếu mốc mở case", True: "Khớp lịch sử", False: "Lệch số cảnh báo"}[t["history_matches"]]
    return (f'<b>Căn cứ ban đầu</b><p>{text(t["basis"] or "Hồ sơ không lưu lý do gốc")}</p>'
            f'<b>Phạm vi</b><p>{text(t["scope"])} · Mức quan trọng {text(t["criticality"])}</p>'
            f'<details><summary>Thông tin kỹ thuật</summary><p>Phiên bản luật · {text(t["revision"])}</p>'
            f'<p>SHA-256 chính sách · {text(t["policy"])}</p></details>'
            f'<details><summary>Nhật ký · {text(t["alerts"])} cảnh báo · {match}</summary>'
            f'<ol>{rows or "<li>Chưa có nhật ký</li>"}</ol></details>')


def restore_table(cases):
    rows = []
    for c in cases:
        result = c["trace"]["recovery"]
        if result:
            rows.append(f'<tr><th>{text(c["case_id"])}</th><td>{text(STATES.get(c["status"], c["status"]))}</td>'
                        f'<td>{PLANS.get(c["effective"], "—")}</td><td>{RECOVERY[result]}</td></tr>')
    return "".join(rows) or '<tr><td colspan="4">Chưa ghi nhận lượt khôi phục.</td></tr>'


def cohort_table(groups):
    def counts(d):
        return " · ".join(f"{text(rid)} × {int(n)}" for rid, n in sorted(d.items())) or "—"

    rows = [f'<tr><th>{text(g["scenario"])}</th><td>{text(g["release"][:8] or "Chưa rõ")}</td>'
            f'<td>{g["runs"]}</td><td>{counts(g["false_positives"])}</td><td>{counts(g["expected"])}</td></tr>'
            for g in groups]
    return "".join(rows) or '<tr><td colspan="5">Chưa quan sát lượt lành tính.</td></tr>'


ORIGINS = {"sample": "Mẫu thử", "simulation": "Gắn với mô phỏng", "unknown": "Chưa xác minh"}
BASIS = {
    "provider_sample": "GuardDuty đánh dấu đây là dữ liệu mẫu.",
    "event_id": "Mã lượt thử trong cảnh báo khớp với hồ sơ thử nghiệm.",
    "runner_action": "Trình mô phỏng đã xử lý sự cố này. Chưa đủ để kết luận ai tạo sự kiện ban đầu.",
    "target_window": "Suy luận từ cùng tài nguyên, khoảng thời gian và luật dự kiến.",
    "unique_target": "Khớp tài nguyên dành riêng cho lượt thử và luật dự kiến.",
    "ambiguous": "Nhiều lượt thử cùng khớp.",
    "invalid_run": "Lượt thử hoặc bước thu thập dữ liệu gặp lỗi.",
    "time_only": "Chỉ trùng thời gian. Không có tài nguyên đích để đối chiếu.",
    "unexpected_rule": "Luật không nằm trong danh sách dự kiến của lượt thử.",
    "no_link": "Chưa tìm thấy lượt thử phù hợp trong phạm vi báo cáo.",
    "conflict": "Mã lượt thử trong cảnh báo khác mã trong nhật ký duyệt.",
}
VERDICTS = {"threat": "Đã xác nhận đe dọa", "benign": "Đã xác nhận lành tính", "false_alarm": "Đã xác nhận báo sai",
            "test": "Dữ liệu thử nghiệm", "benign_test": "Kịch bản lành tính", "unverified": "Chưa có kết luận"}


def attribution_panel(a):
    link = f'<p>{text(a["scenario"])} · {text(a["run_id"])}</p>' if a["run_id"] else ""
    actor = "<p>Quyết định do trình mô phỏng ghi nhận.</p>" if a["runner_decision"] else ""
    return (f'<div class="origin"><b>{ORIGINS[a["kind"]]} · {VERDICTS[a["verdict"]]}</b>'
            f'<p>{BASIS[a["basis"]]}</p>{link}{actor}</div>')


def flow_stats(cases):
    """Observed stages, counted once per case. Never infer an approval from notification alone."""
    stages = {"case_created": "Mở hồ sơ", "enriched": "Bổ sung bối cảnh", "status:NOTIFIED": "Đã thông báo",
              "status:APPROVED": "Đã duyệt", "status:ISOLATED": "Đã ngăn chặn", "status:RESTORED": "Đã khôi phục"}
    counts = dict.fromkeys(stages, 0)
    for c in cases:
        if c["dry_run"] or c["attribution"]["kind"] == "sample":
            continue
        for action in {e["action"] for e in c["trace"]["timeline"]} & stages.keys():
            counts[action] += 1
    return "".join(f'<li><strong>{counts[k]}</strong>{label}</li>' for k, label in stages.items())


def review(c, score):
    label = c["label"]
    if score:
        reason = REASONS[score["reason"]]
    elif c["dry_run"]:
        reason = "Chạy thử"
    elif label in LABELS:
        reason = LABELS[label]
    elif not c["notified"]:
        reason = "Chưa thông báo"
    else:
        reason = "Ngoài nhóm chấm điểm"
    status = {True: "ok", False: "bad", None: "na"}[score.get("correct")]
    evidence = "Có mã băm" if c["evidence_digest"] else "Thiếu mã băm"
    requested, effective, expected = (PLANS.get(k, "—") for k in
                                      (c["requested"], c["effective"], score.get("expected_plan")))
    target = {True: "Đích khớp", False: "Đích khác", None: "Chưa đối chiếu đích"}[score.get("target_matches")]
    state = c["status"]
    title = TITLES.get(str(c["rule_id"]), c["rule_id"])
    name = SOURCES.get(c["source"], c["source"])
    a = c["attribution"]
    badge = f'<em class="{a["kind"]}">{ORIGINS[a["kind"]]}</em>'
    if a["verdict"] in {"benign", "threat", "false_alarm"}:
        badge += f'<em>{VERDICTS[a["verdict"]]}</em>'
    if c["dry_run"]:
        badge += "<em>Chạy thử</em>"
    when = next((e["time"] for e in c["trace"]["timeline"] if e["action"] == "case_created"), None)
    return (f'<tr data-grade="{status}" data-state="{text(state)}" data-group="{group(state)}"'
            f' data-origin="{a["kind"]}" data-verdict="{a["verdict"]}">'
            f'<th><button class="incident" data-id="{text(c["case_id"])}">{text(title)}</button>{badge}'
            f'<small>{text(name)} · <time>{text(when)}</time></small>'
            f'<div class="trace" hidden><h3>{text(title)}</h3><p>{text(name)} · {text(c["rule_id"])}'
            f' · {text(c["severity"])} · {text(state)}</p>{attribution_panel(a)}'
            f'<b>Đề xuất</b><p>{effective} · {evidence}</p>'
            f'<b>Đánh giá</b><p class="{status}">{reason}</p>'
            f'<p>Yêu cầu ban đầu · {requested}<br>Kỳ vọng · {expected}<br>{target}</p>'
            f'{trace_panel(c)}</div></th><td>{effective}</td>'
            f'<td><span class="pill {group(state)}">{text(STATES.get(state, state))}</span></td>'
            f'<td class="arrow" aria-hidden="true">›</td></tr>')


def render_dashboard(m: dict, *, live=False) -> str:
    d, counts = m["decision_quality"], m["counts"]
    grades = {r["case_id"]: r for r in d["cases"]}
    cases = sorted(m["case_review"], key=lambda c: c["case_id"], reverse=True)
    cases.sort(key=lambda c: group(c["status"]) != "open")
    rows = "".join(review(c, grades.get(c["case_id"], {})) for c in cases)
    times = []
    for key, name in TIMES.items():
        stat = m[key]
        values = "".join(f'<td>{text(stat[k])}</td>' for k in ("n", "p50", "p95", "max"))
        times.append(f"<tr><th>{name}</th>{values}</tr>")
    ci = d["accuracy_ci95"]
    certainty = f"Khoảng 95% từ {percent(ci[0])} đến {percent(ci[1])}" if ci else "Chưa đủ dữ liệu để kết luận"
    template = Template(Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8"))
    return template.substitute(
        window=f'Từ <time>{text(m["scope"]["since"])}</time>' if m["scope"].get("since") else "Toàn bộ lịch sử",
        mode="live" if live else "offline", mode_label="Trực tuyến · 30 giây" if live else "Báo cáo ngoại tuyến",
        flow=flow_stats(cases), samples=m["origins"]["sample"], simulated=m["origins"]["simulation"],
        unknown=m["origins"]["unknown"],
        recovery=restore_table(cases), cohorts=cohort_table(m["detection_quality"]["benign_cohorts"]),
        plans=d["plans_checked"], matching=d["plans_matching"], wrong=d["wrong_targets"],
        pending=sum(group(c["status"]) == "open" for c in cases),
        closed=sum(group(c["status"]) == "closed" for c in cases),
        issues=sum(group(c["status"]) == "issues" for c in cases),
        failures=sum(c["status"] == "FAILED" for c in cases),
        generated=text(m["generated_at"]), since=text(m["scope"].get("since") or "Toàn bộ dữ liệu"),
        runs=counts["runs"], total=counts["cases"], excluded=counts["excluded_cases"],
        measured=counts["measured_cases"], scored=d["scored"], correct=d["correct"],
        missing=d["missing_expectation"], accuracy=percent(d["accuracy"]), certainty=certainty,
        checked=d["target_checked"], matches=d["target_matches"], times="".join(times),
        detection=rules_table(m["detection_quality"]["rules"]), cases=rules_table(m["rule_quality"]),
        unseen=m["detection_quality"]["unobserved_runs"], reviews=rows,
    )
