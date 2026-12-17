"""Self-contained report. Only insert escaped text into the static HTML template."""
from html import escape
from pathlib import Path
from string import Template

from evaluation import activity

REASONS = {
    "unknown_truth": "Thiếu nhãn thực nghiệm",
    "no_snapshot": "Thiếu bản kỳ vọng độc lập trước khi chạy",
    "invalid_snapshot_time": "Không xác nhận được thời điểm ghi kỳ vọng",
    "changed_expectation": "Kỳ vọng ban đầu khác bản kết quả",
    "unsupported_expectation": "Chưa hỗ trợ phương án kỳ vọng này",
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
    return "".join(rows) or '<tr><td colspan="7">Chưa có luật đủ dữ liệu.</td></tr>'


RECOVERY = {"verified": "Đã xác minh", "legacy": "Xác minh theo nhật ký cũ", "unknown": "Thiếu bằng chứng",
            "simulation": "Chạy thử", "conflict": "Cần kiểm tra kết quả", "incomplete": "Chưa hoàn tất"}


def group(state):
    if state in {"FAILED", "EXPIRED"}:
        return "issues"
    if state in {"ACKNOWLEDGED", "DISMISSED", "RESTORED"}:
        return "closed"
    return "open" if state in {"NEW", "NOTIFIED", "APPROVED", "ISOLATING", "ISOLATED", "RESTORING"} else "unknown"


def trace_panel(case):
    t = case["trace"]
    match = {None: "Chưa đối chiếu", True: "Khớp số lượng", False: "Lệch số lượng"}[t["history_matches"]]
    return (f'<b>origin.basis</b><p>{text(t["basis"])}</p>'
            f'<p>resource_exists · {text(t.get("resource_exists"))} · criticality · {text(t["criticality"])}</p>'
            f'<p>rule_revision · {text(t["revision"])}</p><p>policy_sha256 · {text(t["policy"])}</p>'
            f'<p>alert_count · {text(t["alerts"])} · {match}</p>')


def source_panel(c):
    check = c.get("source_check") or {}
    labels = {"match": "Khớp ID, luật và tiêu đề", "title_mismatch": "ID và luật khớp, tiêu đề khác",
              "reference_mismatch": "Tham chiếu, ID hoặc luật không khớp", "digest_mismatch": "SHA-256 không khớp"}
    label = labels.get(check.get("state"), "Chưa đối chiếu S3")
    if check.get("title"):
        label += " · " + ("Đúng phiên bản S3" if check.get("versioned") else "Bản S3 hiện có")
        label += " · " + ("SHA-256 khớp" if check.get("digest_verified") else "Chưa xác minh SHA-256")
    if check.get("time_mismatch"):
        label += " · Khác eventLastSeen"
    fields = {"S3 · title / description / signature": check.get("title"), "case.title": c.get("title"),
              "event_time": c.get("event_time"), "severity_native": c.get("severity_native"),
              "severity": c.get("severity"), "severity_id": c.get("severity_id")}
    if check.get("s3_last_seen") or check.get("case_last_seen"):
        fields.update({"case.extra.last_seen": check.get("case_last_seen"), "S3 · eventLastSeen": check.get("s3_last_seen")})
    rows = "".join(f'<dt>{k}</dt><dd>{text(v)}</dd>' for k, v in fields.items())
    return f'<details><summary>Cảnh báo mở hồ sơ · {label}</summary><dl>{rows}</dl></details>'


def restore_table(cases):
    rows = []
    for c in cases:
        result = c["trace"]["recovery"]
        if result:
            rows.append(f'<tr><th>{text(c["case_id"])}</th><td>{text(c["status"])}</td>'
                        f'<td>{text(c["effective"])}</td><td>{RECOVERY[result]}</td></tr>')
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
    "provider_sample": "Hồ sơ có cờ sample.",
    "event_id": "Mã lượt thử, nguồn và mã luật khớp duy nhất với hồ sơ thử nghiệm.",
    "runner_action": "Trình mô phỏng đã xử lý sự cố này. Chưa đủ để kết luận ai tạo sự kiện ban đầu.",
    "target_window": "Suy luận từ cùng tài nguyên, khoảng thời gian và luật dự kiến.",
    "unique_target": "Khớp tài nguyên dành riêng cho lượt thử và luật dự kiến.",
    "ambiguous": "Nhiều lượt thử cùng khớp.",
    "invalid_run": "Lượt thử hoặc bước thu thập dữ liệu gặp lỗi.",
    "time_only": "Chỉ trùng thời gian. Không có tài nguyên đích để đối chiếu.",
    "unexpected_rule": "Không tìm được duy nhất một kỳ vọng khớp nguồn và mã luật.",
    "evidence_conflict": "Có chênh lệch trong chuỗi cảnh báo hoặc bằng chứng.",
    "target_conflict": "Tài nguyên ghi trong hồ sơ khác đích của lượt thử.",
    "no_link": "Chưa tìm thấy lượt thử phù hợp trong phạm vi báo cáo.",
    "conflict": "Mã lượt thử trong cảnh báo khác mã trong nhật ký duyệt.",
}
VERDICTS = {"threat": "Người duyệt · true_positive", "benign": "Người duyệt · benign",
            "false_alarm": "Người duyệt · false_positive",
            "test": "Dữ liệu thử nghiệm", "benign_test": "Kịch bản lành tính", "unverified": "Chưa có kết luận"}


def attribution_panel(a):
    link = f'<p>{text(a["scenario"])} · {text(a["run_id"])}</p>' if a["run_id"] else ""
    actor = "<p>Quyết định do trình mô phỏng ghi nhận.</p>" if a["runner_decision"] else ""
    return (f'<div class="origin"><b>{ORIGINS[a["kind"]]} · {VERDICTS[a["verdict"]]}</b>'
            f'<p>{BASIS[a["basis"]]}</p>{link}{actor}</div>')


def flow_stats(cases):
    """Observed stages, counted once per case. Never infer an approval from notification alone."""
    stages = ("case_created", "enriched", "status:NOTIFIED", "status:APPROVED", "status:ISOLATED", "status:RESTORED")
    counts = dict.fromkeys(stages, 0)
    for c in cases:
        if c["dry_run"] or c["attribution"]["kind"] == "sample":
            continue
        for action in {e["action"] for e in c["trace"]["timeline"]} & set(stages):
            counts[action] += 1
    return "".join(f'<li><strong>{counts[k]}</strong>{k}</li>' for k in stages)


def differs(c):
    check = c.get("source_check") or {}
    return check.get("state", "").endswith("_mismatch") or bool(check.get("time_mismatch"))


def title_diff(c):
    return (c.get("source_check") or {}).get("state") == "title_mismatch"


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
    chain = c["trace"]["lineage"]
    integrity = activity.INTEGRITY[chain["state"]]
    evidence = "Có mã băm" if c["evidence_digest"] else "Thiếu mã băm"
    requested, effective, expected = (text(k) for k in
                                      (c["requested"], c["effective"], score.get("expected_plan")))
    target = {True: "Đích khớp", False: "Đích khác", None: "Chưa đối chiếu đích"}[score.get("target_matches")]
    state = c["status"]
    title = activity.title(c)
    name = c["source"]
    a = c["attribution"]
    badge = f'<em class="{a["kind"]}">{ORIGINS[a["kind"]]}</em>'
    if a["verdict"] in {"benign", "threat", "false_alarm"}:
        badge += f'<em>{VERDICTS[a["verdict"]]}</em>'
    if differs(c):
        badge += "<em class=bad>Chênh lệch S3</em>"
    if c["dry_run"]:
        badge += "<em>Chạy thử</em>"
    when = next((e["time"] for e in c["trace"]["timeline"] if e["action"] == "case_created"), None)
    return (f'<tr data-grade="{status}" data-state="{text(state)}" data-group="{group(state)}"'
            f' data-chain="{chain["state"]}" data-diff="{int(differs(c))}" data-title="{int(title_diff(c))}"'
            f' data-origin="{a["kind"]}" data-verdict="{a["verdict"]}">'
            f'<th><button class="incident" data-id="{text(c["case_id"])}">{text(title)}</button>{badge}'
            f'<small>{text(name)} · <time>{text(when)}</time></small>'
            f'<div class="trace" hidden><h3>{text(title)}</h3><p>{text(name)} · {text(c["rule_id"])}'
            f' · {text(c["severity"])} · {text(state)}</p>{attribution_panel(a)}'
            f'<b>Đề xuất</b><p>{effective} · {evidence}</p>'
            f'<b>Chuỗi cảnh báo · {integrity}</b>'
            f'<p>{chain["verified"]}/{text(c["trace"]["alerts"])} cảnh báo khớp phiên bản và SHA-256.</p>'
            f'{source_panel(c)}<details><summary>Đối chiếu đề xuất và bằng chứng</summary>'
            f'<p class="{status}">{reason}</p>'
            f'<p>Kỳ vọng ghi lúc · {text(score.get("recorded_at"))}</p>'
            f'<p>Yêu cầu ban đầu · {requested}<br>Kỳ vọng · {expected}<br>{target}</p>'
            f'{trace_panel(c)}</details>{activity.journey(c)}</div></th><td>{effective}</td>'
            f'<td><span class="pill {group(state)}">{text(state)}</span></td>'
            f'<td class="arrow" aria-hidden="true">›</td></tr>')


def render_dashboard(m: dict, *, live=False) -> str:
    d, counts = m["decision_quality"], m["counts"]
    grades = {r["case_id"]: r for r in d["cases"]}
    cases = sorted(m["case_review"], key=lambda c: c["case_id"], reverse=True)
    cases.sort(key=lambda c: group(c["status"]) != "open")
    rows = "".join(review(c, grades.get(c["case_id"], {})) for c in cases)
    operations = m.get("operations") or {}
    checked = operations.get("checked")
    times = []
    for key, name in TIMES.items():
        stat = m[key]
        values = "".join(f'<td>{text(stat[k])}</td>' for k in ("n", "p50", "p95", "max"))
        times.append(f"<tr><th>{name}</th>{values}</tr>")
    ci = d["accuracy_ci95"]
    certainty = f"Khoảng 95% từ {percent(ci[0])} đến {percent(ci[1])}" if ci else "Chưa đủ dữ liệu"
    eligibility = m.get("trial_eligibility", {})
    reasons = {"sample": "Mẫu", "pipeline_only": "Thử luồng", "robustness": "Độ bền", "invalid_run": "Lỗi",
               "no_snapshot": "Thiếu bản ghi trước", "changed_expectation": "Kỳ vọng thay đổi",
               "invalid_snapshot_time": "Sai thời điểm", "unknown_truth": "Thiếu nhãn"}
    excluded_trials = " · ".join(f"{reasons[k]} {int(eligibility[k])}" for k in reasons if eligibility.get(k))
    template = Template(Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8"))
    return template.substitute(
        window=f'Từ <time>{text(m["scope"]["since"])}</time>' if m["scope"].get("since") else "Toàn bộ lịch sử",
        mode="live" if live else "offline", mode_label="Live · 30s" if live else "Offline",
        services=activity.services(operations), recent=activity.recent(cases),
        aws_checked=(f'AWS · <time>{text(checked)}</time>' if checked else "AWS · —"),
        flow=flow_stats(cases), samples=m["origins"]["sample"], simulated=m["origins"]["simulation"],
        unknown=m["origins"]["unknown"], differences=sum(map(differs, cases)),
        complete=sum(c["trace"]["lineage"]["state"] == "verified" for c in cases),
        conflicts=sum(c["trace"]["lineage"]["state"] == "conflict" for c in cases),
        incomplete=sum(c["trace"]["lineage"]["state"] == "unknown" for c in cases),
        title_changes=sum(map(title_diff, cases)),
        recovery=restore_table(cases), cohorts=cohort_table(m["detection_quality"]["benign_cohorts"]),
        plans=d["plans_checked"], matching=d["plans_matching"], wrong=d["wrong_targets"],
        pending=sum(group(c["status"]) == "open" for c in cases),
        closed=sum(group(c["status"]) == "closed" for c in cases),
        issues=sum(group(c["status"]) == "issues" for c in cases),
        failures=sum(c["status"] == "FAILED" for c in cases),
        generated=text(m["generated_at"]), since=text(m["scope"].get("since") or "Toàn bộ dữ liệu"),
        eligible=eligibility.get("eligible", 0), excluded_trials=excluded_trials,
        runs=counts["runs"], total=counts["cases"], excluded=counts["excluded_cases"],
        measured=counts["measured_cases"], scored=d["scored"], correct=d["correct"],
        missing=d["missing_expectation"], accuracy=percent(d["accuracy"]), certainty=certainty,
        checked=d["target_checked"], matches=d["target_matches"], times="".join(times),
        detection=rules_table(m["detection_quality"]["rules"]), cases=rules_table(m["rule_quality"]),
        unseen=m["detection_quality"]["unobserved_runs"], reviews=rows,
    )
