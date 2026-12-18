from .states import audit, sdk, task

ACTION = "iam_key_disable"
ENTRY = "ShouldDisableKey"
PARAMETERS = ("user_name", "access_key_id")
APPROVALS = ("approve",)


def states():
    s = {}
    # IAM key containment: iam:UpdateAccessKey (SDK integration), skipped in dry-run
    s["ShouldDisableKey"] = {"Type": "Choice", "Default": "AuditKeyDisableSkipped", "Choices": [
        {"Variable": "$.config.dry_run", "BooleanEquals": False, "Next": "DisableKey"}]}
    s["DisableKey"] = sdk("iam", "updateAccessKey", {
        "UserName.$": "$.steps.enrich.out.plan_params.user_name",
        "AccessKeyId.$": "$.steps.enrich.out.plan_params.access_key_id", "Status": "Inactive"},
        "disable_key", "AuditKeyDisabled")
    s["AuditKeyDisabled"] = audit("contain:disable_key", {"status": {"S": "Inactive"}}, "RevokeUserSessions")
    s["AuditKeyDisableSkipped"] = audit("contain:disable_key", {"status": {"S": "unchanged"}, "dry_run": {"BOOL": True}},
                                        "RevokeUserSessions")
    s["RevokeUserSessions"] = task("contain", "revoke_user_sessions", "revoke", "VerifyContainment")
    return s
