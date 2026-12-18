"""Read-only IAM simulations for the lab's data boundaries. Never read a parameter or write a table."""
import argparse
import json
from collections import Counter

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def checks(target_count=0):
    for role in ("lab-host", "lab-manager", *(f"lab-target-{i + 1}" for i in range(target_count))):
        yield role, "ssm:GetParameter", "slack/approver_ids", False
        yield role, "ssm:GetParameters", "wazuh/admin_password", False
    yield "lab-manager", "ssm:PutParameter", "wazuh/admin_password", True
    yield "lab-manager", "ssm:PutParameter", "wazuh/unrelated", False
    for role in ("fn-ingest", "fn-enrich", "fn-notify", "fn-slack_interact", "fn-preflight",
                 "fn-save_state", "fn-contain", "fn-restore", "fn-case_ops", "sfn-role"):
        yield role, "dynamodb:PutItem", "CASE#probe", True
        yield role, "dynamodb:PutItem", "RUN#probe", False
    for key in ("CASE#probe", "RUN#probe", "ALERT#probe", "DEDUP#probe"):
        yield "fn-ingest", "dynamodb:DeleteItem", key, key.startswith(("ALERT#", "DEDUP#"))
    yield "fn-preflight", "dynamodb:UpdateItem", "BREAKER#isolation", True
    yield "fn-ingest", "dynamodb:UpdateItem", "BREAKER#isolation", False
    yield "fn-ingest", "dynamodb:PutItem", "ALERT#probe", True
    yield "fn-ingest", "dynamodb:PutItem", "DEDUP#probe", True
    yield "fn-ingest", "dynamodb:PutItem", "DISPATCH#probe", True
    yield "fn-dispatch", "dynamodb:GetItem", "DISPATCH#probe", True
    yield "fn-dispatch", "dynamodb:UpdateItem", "CASE#probe", True
    yield "fn-dispatch", "dynamodb:PutItem", "RUN#probe", False


def review(iam, prefix, region, target_count=0):
    roles, rows = {}, []
    for role, action, resource, allow in checks(target_count):
        row = {"role": role, "action": action, "scope": resource, "expected": "allow" if allow else "deny",
               "state": "unavailable"}
        rows.append(row)
        try:
            if role not in roles:
                roles[role] = iam.get_role(RoleName=f"{prefix}-{role}")["Role"]["Arn"]
            arn = roles[role]
            _, partition, _, _, account, _ = arn.split(":", 5)
            context = []
            if action.startswith("dynamodb:"):
                target = f"arn:{partition}:dynamodb:{region}:{account}:table/{prefix}-cases"
                context = [{"ContextKeyName": "dynamodb:LeadingKeys", "ContextKeyType": "stringList",
                            "ContextKeyValues": [resource]}]
            else:
                target = f"arn:{partition}:ssm:{region}:{account}:parameter/{prefix}/{resource}"
            result = iam.simulate_principal_policy(PolicySourceArn=arn, ActionNames=[action],
                                                   ResourceArns=[target], ContextEntries=context)
            decision, = result["EvaluationResults"]
            observed = decision["EvalDecision"]
            row["decision"] = observed
            if decision.get("MissingContextValues"):
                row["missing_context"] = sorted(decision["MissingContextValues"])
            if (not decision.get("MissingContextValues") and not result.get("IsTruncated")
                    and observed in {"allowed", "explicitDeny", "implicitDeny"}):
                row["state"] = "match" if (observed == "allowed") == allow else "mismatch"
        except (BotoCoreError, ClientError, ValueError, KeyError):
            pass
    return {"mode": "iam_simulation", "region": region, "counts": Counter(r["state"] for r in rows), "rows": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", default="siemsoar")
    parser.add_argument("--region", required=True)
    parser.add_argument("--target-count", type=int, choices=range(6), default=0,
                        help="number of lab target roles in this deployment")
    args = parser.parse_args(argv)
    report = review(boto3.client("iam", region_name=args.region), args.prefix, args.region, args.target_count)
    print(json.dumps(report, indent=2))
    return 1 if report["counts"]["mismatch"] else 2 if report["counts"]["unavailable"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
