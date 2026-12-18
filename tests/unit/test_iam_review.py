import json
from unittest.mock import Mock

from botocore.exceptions import ClientError

from evaluation.iam_review import checks, review


def test_role_probes_simulate_only_and_keep_unknowns():
    iam = Mock()
    iam.get_role.return_value = {"Role": {"Arn": "arn:aws:iam::123456789012:role/test"}}

    def simulate(**kwargs):
        if kwargs["ActionNames"] == ["ssm:GetParameters"]:
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "SimulatePrincipalPolicy")
        result = {"EvalDecision": "allowed"}
        if kwargs["ContextEntries"]:
            assert kwargs["ContextEntries"][0]["ContextKeyName"] == "dynamodb:LeadingKeys"
            if kwargs["ContextEntries"][0]["ContextKeyValues"] == ["RUN#probe"]:
                result = {"EvalDecision": "implicitDeny", "MissingContextValues": ["other"]}
        return {"EvaluationResults": [result]}

    iam.simulate_principal_policy.side_effect = simulate
    report = review(iam, "test", "us-east-1", target_count=2)
    assert sum(report["counts"].values()) == len(list(checks(2)))
    assert any(row["role"] == "lab-target-2" for row in report["rows"])
    assert all(report["counts"][k] for k in ("unavailable", "mismatch", "match"))
    assert all(row["state"] == "unavailable" for row in report["rows"] if row["scope"] == "RUN#probe")
    assert "123456789012" not in json.dumps(report)
    assert {call[0] for call in iam.mock_calls} == {"get_role", "simulate_principal_policy"}
