"""Independent expectation rows for synthetic unit tests only."""
from copy import deepcopy


def trials(rows):
    output = []
    for i, row in enumerate(rows):
        run = {"scenario": "fixture", "run_id": f"fixture-{i}", "started_at": "2026-01-01T00:00:00Z",
               "kind": "fixture", "expect": [], **row}
        fields = ("run_id", "scenario", "kind", "malicious", "expect", "canary", "evaluation_scope", "techniques")
        before = {k: deepcopy(run[k]) for k in fields if k in run}
        output.append({**run, "predeclared": {**before, "recorded_at": run["started_at"]}})
    return output
