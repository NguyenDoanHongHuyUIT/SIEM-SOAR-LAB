"""Render an already computed report without reading lab data."""
import json

from evaluation.metrics import UNKNOWN_PLAN


def _rate(value: float | None, ci: tuple | list | None) -> str:
    """0.8 [0.284–0.995]: the observed rate with its exact 95 % interval, so a 1/1 is not read as a certainty."""
    if value is None:
        return "n/a"
    return f"{value} [{ci[0]}–{ci[1]}]" if ci else str(value)


def _fmt(s: dict) -> str:
    if not s or not s.get("n"):
        return "n/a"
    return f"n={s['n']} · p50 {s['p50']}s · p95 {s['p95']}s · max {s['max']}s"


def _render_cost(oc: dict) -> list[str]:
    if oc.get("available") is False:
        return [f"- n/a: {oc['note']}"]
    lines = []
    sessions = oc.get("sessions")
    if sessions is not None:
        still_open = [x for x in sessions if x.get("open")]
        # an open session is cut at the report time: the lab may still be up, or its stop (manual or the auto-stop
        # schedule) is not in CloudTrail yet, so its hours are a lower bound
        lines.append(f"- Phiên lab (CloudTrail): {len(sessions)}; tổng {round(sum(x['hours'] for x in sessions), 2)} giờ"
                     + (f" (tối thiểu: {len(still_open)} phiên còn mở, chỉ tính đến lúc sinh báo cáo "
                        f"{', '.join(str(x.get('end', '?'))[:19] for x in still_open)})" if still_open else ""))
    for name, label in (("actual", "Thực tế (Cost Explorer)"), ("estimate", "Ước tính (giá niêm yết AWS Pricing API)")):
        part = oc.get(name) or {}
        if part.get("error"):
            lines.append(f"- {label}: không lấy được ({part['error']})")
        elif "total_usd" in part:
            lines.append(f"- {label}: **${part['total_usd']}** theo dịch vụ {json.dumps(part['by_service_usd'])}. "
                         f"_{part['note']}_")
        elif "total_usd_compute_estimate" in part:
            lines.append(f"- {label}: **${part['total_usd_compute_estimate']}** "
                         f"(TB ${part['avg_usd_per_session']}/phiên). _{part['note']}_")
    return lines or ["- n/a"]


EXCLUDED_LABELS = {"sample": "mẫu GuardDuty", "invalid_run": "thuộc lượt mô phỏng lỗi",
                   "pipeline_only": "lượt chỉ kiểm pipeline"}
PLANS_SHOWN = ("ec2_isolate", "iam_key_disable")  # always listed, so a plan without data shows as n/a, not missing


def _by_plan(per_plan: dict | None) -> str:
    per_plan = per_plan or {}
    return "; ".join(f"{p}: {_fmt(per_plan.get(p))}" for p in sorted(set(PLANS_SHOWN) | set(per_plan)))


def _robustness_verdict(r: dict) -> str:
    if r.get("executed", True):
        harness = [c for c in r.get("checks", []) if c.get("harness") and not c.get("ok")]
        return ("PASS" if r["pass"] else "FAIL") + (
            f" (bước khôi phục của công cụ kiểm thử lỗi: {harness[0].get('detail')})" if harness else "")
    o = r.get("system_outcome")
    if o:
        safe = " và dừng ở trạng thái an toàn" if o["status"] == "FAILED" and o.get("safe_state") else ""
        return (f"hệ thống đã thực thi{safe} (case {o['case_id']} → {o['status']}, {o.get('safe_state') or '-'}); công "
                f"cụ kiểm thử lỗi sau đó nên không chấm PASS/FAIL")
    return "không thực thi (lỗi công cụ)"


def render_markdown(m: dict) -> str:
    scope = m.get("scope") or {}
    n = m["counts"]
    measured = n.get("measured_cases", n["cases"] - n.get("excluded_cases", 0))
    why = ", ".join(f"{k} {EXCLUDED_LABELS.get(r, r)}" for r, k in (n.get("excluded_by_reason") or {}).items())
    L = ["# Báo cáo đánh giá SIEM/SOAR lab", f"_Sinh lúc {m['generated_at']}_", "",
         f"- Phạm vi: các lượt chạy từ {scope.get('since') or scope.get('first_run') or '-'}; bản phát hành rule: "
         f"{', '.join(s[:8] for s in scope.get('rules_releases', [])) or 'không ghi nhận'}",
         f"- Cases: **{n['cases']}** (đo: **{measured}**; loại trừ {n['cases'] - measured}"
         + (f": {why}" if why else "") + f"); alert gộp vào {measured} case đo: **{n['alerts']}**; "
         f"lượt mô phỏng: **{n['runs']}**",
         f"- Trạng thái (mọi case): {json.dumps(n['by_status'])}", "",
         "## Độ trễ phát hiện (Detection latency per source)", "",
         "| Nguồn | alert → case | bắt đầu mô phỏng → case |", "|---|---|---|"]
    if eligibility := m.get("trial_eligibility"):
        breakdown = " · ".join(f"{k} {v}" for k, v in eligibility.items() if k != "eligible")
        L[1:1] = ["", f'Lượt đủ điều kiện đánh giá · {eligibility.get("eligible", 0)}/{n["runs"]}',
                  f'Loại khỏi điểm phát hiện · {breakdown or "—"}']
    if origins := m.get("origins"):
        L[1:1] = ["", f"Nguồn cảnh báo mở case · {origins['sample']} mẫu thử · {origins['simulation']} liên kết mô phỏng"
                  f" · {origins['unknown']} chưa xác minh. Chưa xác minh không đồng nghĩa với tấn công."]
    chains = [(row.get("trace") or {}).get("lineage") for row in m.get("case_review", [])]
    if chains and all(chains):
        counts = {k: sum(c["state"] == k for c in chains) for k in ("verified", "unknown", "conflict")}
        L[1:1] = ["", f'Chuỗi cảnh báo · {counts["verified"]} hồ sơ khớp toàn bộ · {counts["unknown"]} thiếu bằng chứng'
                  f' · {counts["conflict"]} có chênh lệch. Kết quả không xác nhận tính đúng đắn của đề xuất.']
    lat = m["detection_latency_by_source_s"]
    for s in sorted(set(lat["alert_to_case"]) | set(lat["run_start_to_case"])):
        L.append(f"| {s} | {_fmt(lat['alert_to_case'].get(s))} | {_fmt(lat['run_start_to_case'].get(s))} |")
    if decisions := m.get("decision_quality"):
        scored = decisions["scored"]
        score = "chưa đủ dữ liệu"
        if scored:
            lower, upper = decisions["accuracy_ci95"]
            score = f"{decisions['correct']}/{scored} ({decisions['accuracy']:.1%}), khoảng tin cậy 95% [{lower:.1%}–{upper:.1%}]"
        unchecked = len(decisions["cases"]) - scored
        L += ["", "## Đối chiếu đề xuất phản ứng SOAR", "",
              f"- Đúng phương án và đích theo kỳ vọng ghi trước khi chạy: {score}.",
              f"- Có {unchecked} case chưa chấm được, trong đó {decisions['missing_expectation']} case thiếu "
              "phương án kỳ vọng trong bản ghi lượt chạy.",
              f"- Đích trong tham số đề xuất khớp mục tiêu của lượt chạy: {decisions['target_matches']}"
              f"/{decisions['target_checked']}." if decisions["target_checked"] else "- Chưa có đích để đối chiếu.",
              "- Chỉ xét case đã đến bước thông báo và ghép được với lượt chạy. Phép ghép có thể dùng chính mã tài nguyên, "
              "nên tỷ lệ khớp đích chỉ đo tính nhất quán trong nhóm này.",
              "- Chi tiết theo case trong `decision_quality.cases` của metrics.json. Giá trị null là chưa xác định."]
        if rates := decisions.get("rates"):
            if decisions.get("excluded"):
                counts = ", ".join(f"{key}={n}" for key, n in decisions["excluded"].items())
                L.append(f"- Đưa vào đối chiếu {len(decisions['cases'])}/{decisions['input_cases']} hồ sơ. "
                         f"Các nhóm bị loại gồm {counts}.")
            for key, label in [
                ("unnecessary_containment", "Đề xuất tác động khi chỉ cần xem xét"),
                ("missed_containment", "Chỉ xem xét khi cần tác động"),
                ("wrong_action_or_target", "Sai hành động hoặc đích khi cần tác động"),
                ("unscored", "Chưa đủ căn cứ trong nhóm đề xuất được đối chiếu"),
            ]:
                row = rates[key]
                value = f"{row['count']}/{row['total']} ({row['rate']:.2%})" if row["total"] else "chưa có mẫu"
                L.append(f"- {label} — {value}.")
            L.append(f"- Từ lúc tạo case đến thông báo — {_fmt(decisions['case_to_notification_s'])}.")
    ex = m.get("response_exclusions") or {}
    L += ["", "## Thời gian phản ứng", "",
          f"- Time to containment (từ lúc duyệt đến khi xác minh): {_fmt(m['time_to_containment_s'])}",
          f"  - theo kế hoạch phản ứng: {_by_plan(m.get('time_to_containment_by_plan_s'))}",
          f"- Thời gian chờ người duyệt (thông báo → duyệt): {_fmt(m.get('approval_wait_s'))}",
          f"- Từ khi có case đến khi ngăn chặn xong (gồm chờ duyệt): {_fmt(m.get('case_to_containment_s'))}",
          f"  - theo kế hoạch phản ứng: {_by_plan(m.get('case_to_containment_by_plan_s'))}",
          f"- Time to evidence preservation: {_fmt(m['time_to_evidence_preservation_s'])}",
          f"- Time to restore: {_fmt(m['time_to_restore_s'])}",
          f"- Loại khỏi mọi số đo trên: {len(ex.get('dry_run', []))} case dry-run (không thay đổi gì trên AWS nhưng "
          f"bước verify vẫn ghi là đã ngăn chặn): {', '.join(ex.get('dry_run', [])) or '-'}",
          f"- Loại khỏi thời gian chờ duyệt, case → ngăn chặn và số thao tác thủ công của baseline: "
          f"{len(ex.get('decided_by_assistant', []))} case có trường `decided_by_assistant` (gắn tay trong DynamoDB, "
          f"commit 25af333: trợ lý AI duyệt qua CLI, không phải quyết định của người duyệt): "
          f"{', '.join(ex.get('decided_by_assistant', [])) or '-'}",
          "", "## Chất lượng rule (ground truth)", "",
          "Tầng case (SOAR). Rule shadow không được kỳ vọng mở case: recall tầng case là n/a, kết quả của nó nằm ở "
          "cột Shadow và ở tầng phát hiện bên dưới.", "",
          "| Rule | TP | FP | FP (người duyệt) | Vi phạm shadow | FN (phát hiện / pipeline / chưa kiểm) "
          "| Ngoài dự kiến | Shadow (đã alert / không alert / chưa kiểm) | Chưa gán nhãn | Precision | Recall | F1 |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for rid, b in sorted(m["rule_quality"].items()):
        prec, rec = _rate(b["precision"], b.get("precision_ci95")), _rate(b["recall"], b.get("recall_ci95"))
        shadow = (b.get("shadow_ok", 0), b.get("shadow_missed", 0), b.get("shadow_unverified", 0))
        if b["recall"] is None and any(shadow):
            rec = "n/a (shadow)"
        tp = f"{b['tp']} ({b['tp_merged']} gộp vào case đang mở)" if b.get("tp_merged") else b["tp"]
        L.append(f"| {rid} | {tp} | {b['fp']} | {b['human_fp']} | {b['shadow_violation']} | {b['fn']} "
                 f"({b['fn_detection']} / {b['fn_pipeline']} / {b['fn_unverified']}) | {b['unplanned']} "
                 f"| {' / '.join(map(str, shadow))} | {b.get('unlabelled', 0)} | {prec} | {rec} | {_rate(b.get('f1'), None)} |")
    dq = m["detection_quality"]
    L += ["", f"Tầng phát hiện (alert SIEM, mọi trạng thái vòng đời; {dq['benign_runs']} lượt lành tính, "
              f"{dq['unobserved_runs']} lượt chưa quan sát):", "",
          "| Rule | Trạng thái | TP | FP | FN | Ngoài dự kiến | Lượt lành tính (rule đã deploy) | Precision | Recall | F1 |",
          "|---|---|---|---|---|---|---|---|---|---|"]
    for rid, b in sorted(dq["rules"].items()):
        prec, rec = _rate(b["precision"], b.get("precision_ci95")), _rate(b["recall"], b.get("recall_ci95"))
        prec = prec if b["precision"] is not None or not (b["tp"] + b["fp"]) else "chưa đo (0 lượt lành tính)"
        L.append(f"| {rid} | {b['state'] or '?'} | {b['tp']} | {b['fp']} | {b['fn']} | {b['unplanned']} "
                 f"| {b.get('benign_runs', 0)} | {prec} | {rec} | {_rate(b.get('f1'), None)} |")
    if dq.get("benign_expected"):
        L += ["", "Hoạt động lành tính được rule nhận đúng như kịch bản khai báo (rule ngoại lệ hoặc rule sức khỏe; "
              "không tính TP/FP): "
              + ", ".join(f"{rid} ({n} lượt)" for rid, n in dq["benign_expected"].items())]
    k = m["pipeline_canary"]
    L += ["", "## Canary pipeline (không tính vào chất lượng rule)", "",
          f"- Rule canary: {', '.join(k['rules']) or '-'}; kỳ vọng {k['expected']}, quan sát {k['observed']} "
          f"→ pipeline {'OK' if k['pipeline_ok'] else 'n/a' if k['pipeline_ok'] is None else 'LỖI'}"]
    c = m["attack_coverage"]
    cov = "n/a" if c["coverage_of_exercised"] is None else c["coverage_of_exercised"]
    L += ["", "## Độ phủ ATT&CK", "",
          f"- Kỹ thuật trong rule active/enforce: {', '.join(c['techniques_in_active_rules']) or '-'}",
          f"- Kỹ thuật đã mô phỏng (Atomic/Stratus/pcap): {', '.join(c['techniques_exercised']) or '-'}",
          f"- Kỹ thuật do thủ tục lab tự khai (không tính coverage): "
          f"{', '.join(c['techniques_declared_by_lab_procedures']) or '-'}",
          f"- Kỹ thuật phát hiện đúng: {', '.join(c['techniques_detected']) or '-'} (coverage {cov})", ""]
    v = m.get("variant_coverage") or {}
    if v.get("techniques"):
        L += ["## Độ phủ thủ tục công khai (Atomic Red Team, chỉ mục Linux đã ghim)", "",
              f"Chỉ mục `{str(v.get('index_ref'))[:8]}`: {v['index_tests']} test, {v['index_techniques']} kỹ thuật. "
              "Bảng chỉ liệt kê kỹ thuật lab đã chạy; test chạy ở chế độ quan sát (chưa có rule) tính là đã chạy, "
              "chưa phát hiện.", "", "| Kỹ thuật | Test trong chỉ mục | Test đã chạy | Test được phát hiện |",
              "|---|---|---|---|"]
        L += [f"| {t} | {r['in_index']} | {r['run']} | {r['detected']} |" for t, r in v["techniques"].items()]
        L += [""]
    L += [
          "Khoảng tin cậy 95% trong ngoặc vuông là khoảng chính xác Clopper–Pearson của tỉ lệ; khoảng rộng nghĩa là "
          "còn ít lượt chạy.", "",
          "## Giảm trùng lặp cảnh báo", "",
          f"- {m['alert_duplication_reduction']['alerts']} alert → {m['alert_duplication_reduction']['cases']} case "
          f"(giảm {m['alert_duplication_reduction']['reduction']}; chỉ các case đo, như dòng Cases ở đầu báo cáo)", "",
          "## Rule deployment lead time", "", f"- {_fmt(m['rule_deployment_lead_time_s'])}"
          + (" (commit → deploy xong; chỉ release đã lên ít nhất một host; không tính "
             f"{m['rule_releases']['lab_off']} release phát hành khi lab tắt, {m['rule_releases']['failed']} release "
             "deploy lỗi trên mọi host"
             + (f"; đã tính {m['rule_releases']['partial_failure']} release lỗi trên một host"
                if m["rule_releases"].get("partial_failure") else "")
             + ")" if m.get("rule_releases") else ""), "",
          "## Cửa sổ chờ của kịch bản (kiểm chứng bằng số đo)", "",
          "| Kịch bản | Lượt | Phát hiện muộn nhất sau khi chạy xong | Cửa sổ | Đánh giá |", "|---|---|---|---|---|"]
    for sid, w in sorted((m.get("window_headroom") or {}).items()):
        verdict = ("không cắt (target riêng của lượt)" if not w["cut_off"] else
                   "SÁT: nới cửa sổ" if w["tight"] else "đủ dư" if w["max_lag_s"] is not None else "chưa có phát hiện")
        L.append(f"| {sid} | {w['runs']} | {w['max_lag_s'] if w['max_lag_s'] is not None else '-'} s | "
                 f"{w['settle_s']} s | {verdict} |")
    rb = m["robustness"]
    L += ["",
          "## Robustness", "", f"- Đạt {rb['passed']}/{rb['runs']} lượt chạy"
          + (f" ({rb.get('not_executed')} lượt không thực thi được do lỗi công cụ, không tính)"
             if rb.get("not_executed") else "")
          + (f" ({rb.get('harness_failed')} lượt hệ thống đã thực thi nhưng công cụ kiểm thử lỗi sau đó, không chấm)"
             if rb.get("harness_failed") else "")]
    for r in rb["detail"]:
        L.append(f"  - {r['scenario']} ({r['run']}): {_robustness_verdict(r)}")
    failed = m.get("failed_cases") or []
    if failed:
        origin = {"robustness": "lỗi do kiểm thử robustness cố ý tiêm", "simulation": "trong lượt mô phỏng",
                  "operational": "lỗi vận hành thật"}
        L += ["", "## Case FAILED (dừng ở trạng thái an toàn)", ""]
        for f in failed:
            L.append(f"- {f['case_id']} · {f['source']} {f['rule_id']} · {f['error']} · {origin[f['origin']]}"
                     + (f" ({f['run']})" if f["run"] else "") + f" · trạng thái giữ lại: {f['safe_state']}"
                     + f" · khôi phục tay: {f['manual_recovery_at'] or 'không ghi nhận'}")
    L += ["", "## Chi phí vận hành mỗi phiên", ""] + _render_cost(m["operating_cost"]) + [
        "", "## So sánh baseline (GuardDuty email + cách ly thủ công)", ""]
    b = m["baseline_comparison"]
    if not b["available"]:
        L.append(f"- {b['note']}")
    else:
        L.append(f"- {b['drills']} lượt ngăn chặn thủ công đo từ CloudTrail, so với SOAR (hoạt động → ngăn chặn) theo "
                 f"từng kế hoạch phản ứng. {b['note']}")
        for plan, p in b["by_plan"].items():
            manual = (f"{p['drills']} lượt, p50 {p['baseline_contain_p50_s']}s, {p['baseline_manual_steps_mean']} thao "
                      "tác" if p["drills"] else "chưa có dữ liệu")
            soar = (f"{p['soar_cases']} case, p50 {p['soar_activity_to_contained_p50_s']}s, {p['soar_manual_steps']} "
                    "thao tác" if p["soar_cases"] else "chưa có dữ liệu")
            verdict = (f"chênh p50 {p['contain_time_delta_s']}s" if p["comparable"] else
                       "không so sánh được (không rõ kế hoạch phản ứng)" if plan == UNKNOWN_PLAN else
                       "không so sánh được (một phía chưa có dữ liệu)")
            L.append(f"  - {plan}: thủ công {manual}; SOAR {soar}; {verdict}")
    L += ["", "## Giới hạn", "", "Xem docs/limitations.md. Số liệu chỉ phản ánh lab một tài khoản với lưu lượng mô phỏng."]
    return "\n".join(L) + "\n"
