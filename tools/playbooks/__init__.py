"""Compile trusted, explicitly registered containment modules into the shared case workflow."""
import hashlib
import json

from . import ec2, iam
from .states import FAIL_CATCH

MODULES = (ec2, iam)
EXIT = "VerifyContainment"


def _validate_graph(entry, states):
    active, done = set(), set()

    def visit(name):
        if name == EXIT or name in done:
            return
        if name in active or name not in states:
            raise ValueError(f"cycle or invalid containment transition to {name}")
        active.add(name)
        state = states[name]
        if state["Type"] == "Task" and state.get("Catch") == [FAIL_CATCH] and "End" not in state:
            visit(state["Next"])
        elif state["Type"] == "Choice" and state.get("Choices"):
            visit(state["Default"])
            for choice in state["Choices"]:
                visit(choice["Next"])
        else:
            raise ValueError(f"unsupported state or missing failure handler at {name}")
        active.remove(name)
        done.add(name)

    visit(entry)
    if done != set(states) or not done:
        raise ValueError("empty or unreachable playbook states")


def _matches(rule, context):
    if "And" in rule:
        return all(_matches(child, context) for child in rule["And"])
    key = rule.get("Variable")
    if key not in context:
        raise ValueError(f"unsupported playbook input {key}")
    value = context[key]
    operator = "BooleanEquals" if isinstance(value, bool) else "StringEquals"
    if type(rule.get(operator)) is not type(value):
        raise ValueError(f"expected {operator} for {key}")
    return rule[operator] == value


def _route(module, states, decision, dry):
    """Derive possible successful paths from ASL. No actions are executed."""
    context = {"$.approval.decision": decision, "$.config.dry_run": dry}
    name, path = module.ENTRY, []
    while name != EXIT:
        path.append(name)
        state = states[name]
        if state["Type"] == "Choice":
            name = next((c["Next"] for c in state["Choices"] if _matches(c, context)), state["Default"])
        else:
            name = state["Next"]
    return path + [EXIT]


def assemble(workflow, modules=MODULES):
    states = workflow["States"]
    catalog, choices, branches = {}, [], {}
    allowed = {c["StringEquals"] for c in states["ApprovalChoice"]["Choices"] if c["Next"] == "Preflight"}
    for module in modules:
        name = module.ACTION
        if not name or name == "none" or name in catalog:
            raise ValueError(f"invalid or duplicate playbook {name}")
        if not module.APPROVALS or not set(module.APPROVALS) <= allowed or not module.PARAMETERS:
            raise ValueError(f"invalid approval or target contract for {name}")
        branch = module.states()
        if set(branch) & (states.keys() | branches.keys()):
            raise ValueError(f"state name collision in {name}")
        _validate_graph(module.ENTRY, branch)
        paths = {mode: {decision: _route(module, branch, decision, dry) for decision in module.APPROVALS}
                 for mode, dry in (("live", False), ("dry_run", True))}
        catalog[name] = {"entry": module.ENTRY, "parameters": list(module.PARAMETERS),
                         "approvals": list(module.APPROVALS), "paths": paths}
        choices.append({"Variable": "$.steps.enrich.out.plan_type", "StringEquals": name, "Next": module.ENTRY})
        branches.update(branch)
    if not choices:
        raise ValueError("no playbooks registered")
    states["PlanChoice"] = {"Type": "Choice", "Default": "FailSafe", "Choices": choices}
    # Keep the rendered order stable for review. Never let a module replace shared approval or recovery states.
    compiled = {}
    for key, state in states.items():
        compiled[key] = state
        if key == "PlanChoice":
            compiled.update(branches)
    workflow["States"] = compiled
    digest = hashlib.sha256(json.dumps([workflow, catalog], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    for task in ("Enrich", "Preflight"):
        compiled[task]["Parameters"]["Payload"]["workflow_sha256"] = digest
    return workflow, {"workflow_sha256": digest, "playbooks": catalog}
