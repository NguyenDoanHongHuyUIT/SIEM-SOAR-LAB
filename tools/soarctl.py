"""soarctl: operator CLI for the SOAR lab (uses your AWS credentials; no secrets of its own).

  python -m tools.soarctl list [--status NOTIFIED]
  python -m tools.soarctl show <case_id>
  python -m tools.soarctl explain <case_id>
  python -m tools.soarctl investigate <case_id> --verify-bucket <bucket> --out reports/review.json
  python -m tools.soarctl decide <case_id> --gate approval --decision approve     # Slack-less fallback channel
  python -m tools.soarctl decide <case_id> --gate approval --decision approve_and_stop   # ec2_isolate: also stop the host
  python -m tools.soarctl decide <case_id> --gate approval --decision dismiss --reason benign_admin
  python -m tools.soarctl recover <case_id> --approver U012 --reason "..."         # FAILED case, host contained
  python -m tools.soarctl feedback > feedback.json                                  # feed `rulesctl tune`
  python -m tools.soarctl lab status|up --hours 4|down

Resource names default to the Terraform module defaults (prefix `siemsoar`); override with --prefix or
CASES_TABLE / EVIDENCE_BUCKET / NAME_PREFIX.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

SRC = os.path.join(os.path.dirname(__file__), "..", "src", "lambdas")
if SRC not in sys.path:
    sys.path.insert(0, SRC)


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON fields")
    return result


def _evidence_digest(evidence):
    if not evidence.is_file() or not evidence.stat().st_size:
        raise ValueError("external evidence must be a nonempty local file")
    with evidence.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _check_assessment(path, evidence, reference, decision, opening_digest):
    from siemsoar.decision import review

    assessment = json.loads(path.read_bytes(), object_pairs_hook=_unique_fields)
    digest = _evidence_digest(evidence)
    if digest == opening_digest:
        raise ValueError("opening alert is not independent evidence")
    state = review.assessment_state(assessment, reference["sha256"], decision, digest)
    if state not in ("supports_containment", "no_containment"):
        raise ValueError("assessment requires human review: " + state)
    reference.update(assessment=assessment, checked_evidence_sha256=digest)
    return state


def _selected_cases(store, case, selected):
    rows = []
    resource = case.get("resource_id")
    if resource and resource != "unknown":
        for row in store.cases_for_resource(resource):
            if row["case_id"] != case["case_id"] and (selected is None or row["case_id"] in selected):
                row["audit"] = store.list_audit(row["case_id"])
                rows.append(row)
    return rows


def _context_runs(store, case):
    from evaluation.evidence.provenance import read_history

    if case.get("source") not in ("wazuh", "suricata") or not case.get("resource_id"):
        return None
    return read_history(store.table, run_target=case["resource_id"])[1]


def _env(prefix: str) -> None:
    os.environ.setdefault("NAME_PREFIX", prefix)
    os.environ.setdefault("CASES_TABLE", f"{prefix}-cases")


def _principal() -> str:
    from siemsoar import aws
    return aws.client("sts").get_caller_identity()["Arn"]


def _approvers(prefix: str) -> set[str]:
    from siemsoar.ssm import get_param
    raw = get_param(f"/{prefix}/slack/approver_ids", "") or ""
    return {a.strip() for a in raw.split(",") if a.strip() and a.strip() != "CHANGE_ME"}


def confirm_human_decision(case_id: str, approver: str, approvers: set[str], tty: bool, typed: str | None) -> str | None:
    """The CLI is the fallback of a HUMAN gate: the approver must be on the same list Slack enforces, and the decision
    is only taken from an interactive terminal where that person retypes the case id. AWS credentials alone (a script,
    an automation, an AI assistant) are not an approval. Returns the refusal reason, or None."""
    if approver not in approvers:
        return f"{approver!r} is not an authorised approver (/<prefix>/slack/approver_ids)"
    if not tty:
        return "decisions need an interactive terminal (a human retyping the case id); refusing a non-interactive call"
    if (typed or "").strip() != case_id:
        return "case id not confirmed"
    return None


def recover(store, case_id: str, actor: str, reason: str, principal: str) -> dict:
    """Runbook recovery of a FAILED EC2 case whose host was left contained: restore from the hashed pre-action state
    (the same procedure as the workflow's restore), verify, and audit who decided and why. A key disabled by an IAM case
    is not re-enabled here: whether to reactivate or rotate it is an IAM decision taken in the console."""
    from botocore.exceptions import WaiterError
    from siemsoar import aws
    from siemsoar.detection.schema import PLAN_EC2
    from siemsoar.response import actions as response
    from siemsoar.storage import evidence
    case = store.get_case(case_id)
    if case["status"] != "FAILED":
        raise ValueError(f"case is {case['status']}: only a FAILED case is recovered by hand (otherwise use decide)")
    if case.get("response_plan", {}).get("type") != PLAN_EC2:
        raise ValueError("not an EC2 containment: review the IAM key in the console")
    iid = case["response_plan"]["params"]["instance_id"]
    holder = response.describe_instance(iid)["tags"].get(response.CASE_TAG)
    if holder != case_id:
        raise ValueError(f"{iid} is not held by this case (isolation tag: {holder})")
    pre, digest = evidence.get_json(case_id, "pre_action_state")
    if digest != (case.get("pre_action_state_ref") or {}).get("sha256"):
        raise ValueError("pre_action_state does not match the hash recorded when it was saved: do not restore from it")
    start = bool(case.get("instance_stopped"))  # containment stopped it: a recovered host runs again, as after a restore
    out = response.restore_ec2_from_state(iid, pre, start=start)
    restarted = start and pre.get("state") == "running"
    if restarted:
        try:
            aws.client("ec2").get_waiter("instance_running").wait(InstanceIds=[iid], WaiterConfig={"Delay": 5, "MaxAttempts": 36})
        except WaiterError:
            pass  # the check below reports it
    restored, summary = response.ec2_matches_state(iid, pre, expect_running=restarted)
    detail = {"reason": reason, "aws_principal": principal, "evidence_sha256": digest, "restored": out,
              "verified": restored, "summary": summary}
    store.audit(case_id, "manual_recovery", actor, detail)
    from siemsoar.util import iso
    store.update_case(case_id, manual_recovery_at=iso())
    return detail


def feedback_stats(store) -> dict:
    """Count explicit reviewer verdicts only. A dismissal alone is not a label."""
    from siemsoar.decision.approval import reviewed

    stats: dict[str, dict] = defaultdict(lambda: {"cases": 0, "false_positive": 0, "reasons": defaultdict(int)})
    for case in store.list_cases():
        # Acknowledging or dismissing a sample validates delivery, not a real analyst verdict.
        if not reviewed(case) or case.get("verdict") not in {"true_positive", "false_positive", "benign"}:
            continue
        s = stats[str(case["rule_id"])]
        s["cases"] += 1
        if case.get("verdict") == "false_positive":
            s["false_positive"] += 1
            if case.get("fp_reason"):
                s["reasons"][case["fp_reason"]] += 1
    return {rid: {**s, "reasons": dict(s["reasons"])} for rid, s in stats.items()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="soarctl")
    ap.add_argument("--prefix", default=os.environ.get("NAME_PREFIX", "siemsoar"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("playbooks", help="show locally compiled containment paths without accessing AWS")
    checkpoint = sub.add_parser("audit-checkpoint", help="save audit hashes to a new local file")
    checkpoint.add_argument("path", type=Path)
    verify = sub.add_parser("audit-verify", help="compare all audit rows with a pinned checkpoint")
    verify.add_argument("path", type=Path)
    verify.add_argument("--sha256", required=True, help="trusted digest printed at checkpoint creation")
    ls = sub.add_parser("list")
    ls.add_argument("--status")
    sh = sub.add_parser("show")
    sh.add_argument("case_id")
    explain = sub.add_parser("explain", help="recorded rationale, evidence references and decision history")
    explain.add_argument("case_id")
    explain.add_argument("--opa", type=Path, help="cross-check the review allowlist using a trusted local OPA executable")
    explain.add_argument("--evidence-file", type=Path, help="recheck the independent file against the assessment audit")
    explain.add_argument("--verify-bucket", help="verify digests and replay the opening selection with the matching policy")
    related = sub.add_parser("related", help="review shared resource timelines without changing any case")
    related.add_argument("case_id")
    related.add_argument("--since", help="inclusive event time, ISO 8601 with offset")
    related.add_argument("--until", help="exclusive event time, ISO 8601 with offset")
    related.add_argument("--verify-bucket", help="require matching versioned S3 details for each alert")
    from evaluation.intel.intelligence import ABUSE_DEFAULT_DAYS, PROVIDERS

    investigation = sub.add_parser("investigate", help="build an investigation without changing AWS cases")
    investigation.add_argument("case_id")
    for command in (related, investigation):
        command.add_argument("--max-gap-seconds", type=int,
                             help="compare other sources directly to the opening alert within this gap (requires S3 replay)")
    investigation.add_argument("--auto-context", action="store_true", help="find and verify prior cases for --brief")
    investigation.add_argument("--brief", action="store_true", help="verify and cite direct associations")
    investigation.add_argument("--bedrock", action="store_true", help="opt in to paid, metadata-only Bedrock selection")
    investigation.add_argument("--include-case", action="append", default=[], help="explicitly select a related case")
    investigation.add_argument("--reason", help="analyst rationale for selecting related cases")
    investigation.add_argument("--verify-bucket", help="replay versioned evidence from S3")
    investigation.add_argument("--lookup-ip", help="send this verified public peer IP only to the selected providers")
    investigation.add_argument("--provider", action="append", choices=sorted(PROVIDERS), default=[])
    investigation.add_argument("--cache-file")
    investigation.add_argument("--cache-ttl-seconds", type=int)
    investigation.add_argument("--abuse-days", type=int,
                               help=f"AbuseIPDB report window (provider default {ABUSE_DEFAULT_DAYS} days)")
    investigation.add_argument("--out", type=Path, help="save to a new local JSON file, without overwriting")
    dc = sub.add_parser("decide")
    dc.add_argument("case_id")
    dc.add_argument("--verify-bucket", help="replay evidence before a live rule approval")
    dc.add_argument("--investigation", type=Path, help="record the digest of the local investigation reviewed")
    dc.add_argument("--assessment", type=Path, help="analyst assessment JSON bound to the investigation digest")
    dc.add_argument("--evidence-file", type=Path, help="local independent record, only its SHA-256 is retained")
    dc.add_argument("--check-only", action="store_true", help="validate assessment and evidence without submitting a decision")
    dc.add_argument("--gate", choices=["approval", "restore"], required=True)
    dc.add_argument("--decision", required=True)
    dc.add_argument("--approver", help="your Slack member id (must be in /<prefix>/slack/approver_ids)")
    dc.add_argument("--reason", help="decision rationale recorded in the audit (up to 200 characters). "
                                     "For dismiss / restore_fp it also feeds feedback.")
    rc = sub.add_parser("recover")
    rc.add_argument("case_id")
    rc.add_argument("--approver", required=True, help="your Slack member id (must be in /<prefix>/slack/approver_ids)")
    rc.add_argument("--reason", required=True, help="why the containment can be lifted (kept in the audit)")
    sub.add_parser("feedback")
    lab = sub.add_parser("lab")
    lab.add_argument("action", choices=["status", "up", "extend", "down", "watch"])
    lab.add_argument("--watch", action="store_true", help="refresh context after up/extend")
    lab.add_argument("--hours", type=float, default=4)
    args = ap.parse_args(argv)
    if args.cmd == "playbooks":
        from siemsoar.decision.playbooks import catalog

        print(json.dumps(catalog(), indent=2))
        return 0
    _env(args.prefix)

    from siemsoar.decision.approval import DecisionRejected, apply_decision
    from siemsoar.detection.schema import severity_summary
    from siemsoar.storage.store import CaseNotFound, CaseStore

    if args.cmd == "lab":
        from tools import labctl
        return labctl.main(["--prefix", args.prefix, args.action, "--hours", str(args.hours),
                            *(["--watch"] if args.watch else [])])

    store = CaseStore()
    if args.cmd in {"audit-checkpoint", "audit-verify"}:
        from botocore.exceptions import BotoCoreError, ClientError

        from tools import audit_checkpoint
        try:
            if args.cmd == "audit-checkpoint":
                report = audit_checkpoint.create(store.table, args.path)
            else:
                report = audit_checkpoint.verify(store.table, args.path, args.sha256)
        except (OSError, ValueError, KeyError, BotoCoreError, ClientError) as err:
            print(f"audit check failed: {err}", file=sys.stderr)
            return 1
        print(json.dumps(report, indent=2))
        return 2 if report.get("identical") is False else 0
    if args.cmd == "list":
        for c in sorted(store.list_cases(args.status), key=lambda c: c["created_at"]):
            print(f"{c['case_id']}  {c['status']:<10} {c['source']:<9} {c['rule_id'][:38]:<38} "
                  f"{severity_summary(c)}  {c['resource_id']}")
        return 0
    if args.cmd in {"show", "explain", "related", "investigate"}:
        try:
            case = store.get_case(args.case_id)
        except CaseNotFound:
            print("case not found", file=sys.stderr)
            return 1
        if args.cmd in {"related", "investigate"}:
            from siemsoar import aws

            from evaluation.evidence.correlation import correlate, evidence_reader

            case["audit"] = store.list_audit(case["case_id"])
            selection = None if args.cmd == "related" else set(args.include_case)
            candidates = [case] + (_selected_cases(store, case, selection) if selection is None or selection else [])
            if args.cmd == "investigate":
                from evaluation.intel.identity import IdentityReplay
                from evaluation.intel.investigation import investigate

                if args.auto_context and (not args.brief or args.include_case or args.reason or args.lookup_ip):
                    ap.error("--auto-context requires --brief and cannot combine with manual selection or IP lookup")
                if args.bedrock and not args.brief:
                    ap.error("--bedrock requires --brief")
                if args.brief and (not args.verify_bucket or not args.max_gap_seconds or args.max_gap_seconds < 1):
                    ap.error("--brief requires --verify-bucket and positive --max-gap-seconds")
                verify = IdentityReplay(aws.client("s3"), args.verify_bucket) if args.verify_bucket else None
                if args.out and (args.out.exists() or not args.out.parent.is_dir()):
                    ap.error("--out requires a new file in an existing directory")
                try:
                    include, reason = args.include_case, args.reason
                    if args.auto_context:
                        from evaluation.evidence.auto_context import discover, separate_later

                        prior, search = discover(store, case, args.verify_bucket, args.max_gap_seconds)
                        candidates = [case, *prior]
                        include = [r["case_id"] for r in prior]
                        reason = "automatic_verified_resource_window" if prior else None
                    result = investigate(candidates, args.case_id, verify=verify, include=include,
                                         reason=reason, address=args.lookup_ip, providers=args.provider,
                                         days=args.abuse_days, max_gap_seconds=args.max_gap_seconds,
                                         cache_file=args.cache_file, cache_ttl=args.cache_ttl_seconds,
                                         runs=_context_runs(store, case))
                except (ValueError, OverflowError) as exc:
                    ap.error(str(exc))
                if args.auto_context:
                    result["context_search"] = search
                if args.brief:
                    from evaluation.evidence.analyst import build
                    from evaluation.evidence.brief_summary import summarize

                    result["analyst"] = build(result, candidates, args.verify_bucket, args.max_gap_seconds)
                    if args.auto_context:
                        separate_later(result["analyst"])
                    result["evidence_summary"] = summarize(result["analyst"])
                    if args.bedrock:
                        from evaluation.intel.bedrock_brief import select
                        if args.auto_context and search["state"] != "read":
                            result["model_selection"] = {"state": "not_sent", "citations": []}
                        else:
                            result["model_selection"] = select(result["analyst"])
                        result["model_summary"] = summarize(result["analyst"], result["model_selection"])
                payload = json.dumps(result, indent=2, ensure_ascii=False)
                if args.out:
                    try:
                        with args.out.open("x", encoding="utf8") as stream:
                            stream.write(payload + "\n")
                    except OSError as exc:
                        print(f"could not write investigation: {exc}", file=sys.stderr)
                        return 1
                else:
                    print(payload)
                if args.auto_context and search["state"] != "read":
                    return 2
                if args.brief and result["analyst"]["state"] != "verified":
                    return 2
                if args.bedrock and result["model_selection"]["state"] not in {"selected", "abstained"}:
                    return 2
                reports = (result["intelligence"] or {}).get("reports", [])
                return 2 if any(r["status"] != "observed" for r in reports) else 0
            verify = evidence_reader(aws.client("s3"), args.verify_bucket) if args.verify_bucket else None
            try:
                result = correlate(candidates, verify=verify, focus=case["case_id"], since=args.since,
                                   until=args.until, max_gap_seconds=args.max_gap_seconds)
            except (ValueError, OverflowError) as exc:
                ap.error(str(exc))
            print(json.dumps(result, indent=2, default=str))
            return 0
        case.pop("raw", None)
        audit = store.list_audit(args.case_id)
        if args.cmd == "explain":
            from siemsoar.analysis.explanation import decision_record, verify_evidence

            from tools.review_replay import opa_binding, replay
            result = decision_record(case, audit)
            result["rule_review_replay"] = replay(result)
            failed = result["rule_review_replay"] not in {"match", "unavailable", "not_evaluated"}
            if args.opa:
                result["opa_binding"] = opa_binding(result, args.opa)
                failed |= result["opa_binding"] != "match"
            if args.evidence_file:
                try:
                    digest = _evidence_digest(args.evidence_file)
                    ref = case.get("approval_investigation") or {}
                    matched = result["assessment_replay"] == "match" and digest == ref.get("checked_evidence_sha256")
                    result["external_file"] = "digest_match" if matched else "unverified"
                except (OSError, ValueError):
                    result["external_file"] = "unavailable"
                failed |= result["external_file"] != "digest_match"
            if (args.verify_bucket and not verify_evidence(result, args.verify_bucket)) or failed:
                print(json.dumps(result, indent=2, default=str))
                return 2
        else:
            result = {"case": case, "audit": audit}
        print(json.dumps(result, indent=2, default=str))
        return 0
    if args.cmd == "decide":
        from siemsoar.decision import review
        from siemsoar.decision.approval import APPROVING

        detail = {}
        approving = args.gate == "approval" and args.decision in APPROVING
        if not args.check_only and not args.approver:
            ap.error("--approver is required to submit a decision")
        if args.assessment or args.evidence_file or args.check_only:
            if not (args.assessment and args.evidence_file and args.investigation and args.verify_bucket
                    and args.gate == "approval" and (approving or args.decision == "acknowledge")):
                ap.error("provide --investigation, --assessment, --evidence-file, --verify-bucket and an approval decision")
        if args.investigation:
            if args.gate != "approval":
                ap.error("--investigation is for the approval gate only")
            from evaluation.intel.investigation import review_reference
            try:
                case = store.get_case(args.case_id)
                needs_assessment = (approving or bool(args.assessment)) and review.required(case)
                if args.assessment and not needs_assessment:
                    raise ValueError("assessment applies only to live host or network rule approvals")
                case["audit"] = store.list_audit(args.case_id)
                runs = _context_runs(store, case) if needs_assessment else None
                replay = None
                if needs_assessment and args.verify_bucket:
                    from siemsoar import aws

                    from evaluation.intel.identity import IdentityReplay
                    replay = IdentityReplay(aws.client("s3"), args.verify_bucket)
                reference = review_reference(args.investigation, case, runs=runs, identity_replay=replay,
                                             related=lambda ids: _selected_cases(store, case, ids))
                if needs_assessment:
                    if not args.assessment or not args.evidence_file or not args.verify_bucket:
                        raise ValueError("live rule approval requires --assessment, --evidence-file and --verify-bucket")
                    state = _check_assessment(args.assessment, args.evidence_file, reference, args.decision,
                                              ((case.get("origin") or {}).get("evidence") or {}).get("sha256"))
                detail["investigation"] = reference
                if args.verify_bucket:
                    from siemsoar.analysis.explanation import decision_record, verify_evidence
                    record = decision_record(case, case["audit"])
                    if record.get("triage_replay") in {"different_revision", "mismatch"}:
                        raise ValueError("triage revision or recommendation mismatch")
                    if (not verify_evidence(record, args.verify_bucket) or record.get("scope_consistent") is not True
                            or record.get("scope_audit_matches") is not True):
                        raise ValueError("opening, history or scope verification failed")
                    detail["investigation"]["verified_opening"] = case["origin"]["evidence"]["sha256"]
                    if needs_assessment:
                        if not review.valid(case, reference, (args.reason or "").strip()[:200], args.decision):
                            raise ValueError("check rule eligibility, rationale and separate stop justification")
                        if args.check_only:
                            print(json.dumps({"assessment": state, "decision": args.decision,
                                              "external_content_authenticated": False, "submitted": False}))
                            return 0
            except (CaseNotFound, OSError, ValueError) as err:
                print(f"rejected: {err}", file=sys.stderr)
                return 1
            print("Investigation SHA-256", detail["investigation"]["sha256"])
        if args.check_only:
            return 1
        tty = sys.stdin.isatty()
        typed = input(f"{args.decision} on gate {args.gate} as {args.approver}. Type the case id to confirm: ") \
            if tty else None
        refusal = confirm_human_decision(args.case_id, args.approver, _approvers(args.prefix), tty, typed)
        if refusal:
            print(f"rejected: {refusal}", file=sys.stderr)
            return 1
        try:
            out = apply_decision(store, args.case_id, args.gate, args.decision, actor=f"cli:{args.approver}",
                                 channel="cli", detail={"aws_principal": _principal(), **detail}, reason=args.reason)
        except (DecisionRejected, CaseNotFound) as err:
            print(f"rejected: {err}", file=sys.stderr)
            return 1
        print(json.dumps(out))
        return 0
    if args.cmd == "recover":
        tty = sys.stdin.isatty()
        typed = input(f"lift the containment of {args.case_id} as {args.approver}. Type the case id to confirm: ") \
            if tty else None
        refusal = confirm_human_decision(args.case_id, args.approver, _approvers(args.prefix), tty, typed)
        if refusal:
            print(f"rejected: {refusal}", file=sys.stderr)
            return 1
        os.environ.setdefault("EVIDENCE_BUCKET", f"{args.prefix}-evidence-{_principal().split(':')[4]}")
        try:
            out = recover(store, args.case_id, f"cli:{args.approver}", args.reason, _principal())
        except (ValueError, CaseNotFound) as err:
            print(f"rejected: {err}", file=sys.stderr)
            return 1
        print(json.dumps(out, indent=2, default=str))
        return 0 if out["verified"] else 1
    if args.cmd == "feedback":
        print(json.dumps(feedback_stats(store), indent=2))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
