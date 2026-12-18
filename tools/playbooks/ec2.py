from .states import audit, ddb_mark, sdk, task

ACTION = "ec2_isolate"
ENTRY = "SnapshotEvidence"
PARAMETERS = ("instance_id",)
APPROVALS = ("approve", "approve_and_stop")


def states():
    s = {}
    s["SnapshotEvidence"] = task("contain", "snapshot", "snapshot", "IsolateNetwork")
    s["IsolateNetwork"] = task("contain", "isolate_network", "isolate", "RevokeSessions")
    s["RevokeSessions"] = task("contain", "revoke_sessions", "revoke", "ShouldStopInstance")

    # stop the instance only when the approver chose approve_and_stop, after snapshot, isolation and revocation, and never
    # in dry run: a single ec2:StopInstances call (SDK integration). No source ties stopping to a severity or a score.
    s["ShouldStopInstance"] = {"Type": "Choice", "Default": "AuditStopSkipped", "Choices": [{"And": [
        {"Variable": "$.config.dry_run", "BooleanEquals": False},
        {"Variable": "$.approval.decision", "StringEquals": "approve_and_stop"}], "Next": "StopInstance"}]}
    s["StopInstance"] = sdk("ec2", "stopInstances",
                            {"InstanceIds.$": "States.Array($.steps.enrich.out.plan_params.instance_id)"},
                            "stop", "MarkInstanceStopped")
    s["MarkInstanceStopped"] = ddb_mark("instance_stopped = :t", {":t": {"BOOL": True}}, "AuditStopped")
    s["AuditStopped"] = audit("contain:stop_instance", {"stopped": {"BOOL": True}}, "VerifyContainment")
    s["AuditStopSkipped"] = audit("contain:stop_instance", {"stopped": {"BOOL": False},
                                                            "dry_run": {"BOOL.$": "$.config.dry_run"}}, "VerifyContainment")
    return s
