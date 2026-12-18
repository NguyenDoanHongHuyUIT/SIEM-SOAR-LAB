"""Round-trip the compiled ASL paths as an inert Shuffle design. No worker, webhook or execution."""
import argparse
import json
import uuid

from lab import ENV, ROOT

BASE = "http://127.0.0.1:13001/api/v1/"
NAME = "DACN - Evidence review (draft)"


def design(catalog):
    variables = {"mode": "observe_only", "workflow_sha256": catalog["workflow_sha256"]}
    comments = []
    for action, spec in catalog["playbooks"].items():
        for mode, paths in spec["paths"].items():
            for decision, states in paths.items():
                key = f"{action}_{mode}_{decision}"
                variables[key] = json.dumps(states, separators=(",", ":"))
                comments.append({"id": str(uuid.uuid5(uuid.NAMESPACE_URL, NAME + key)),
                                 "position": {"x": 20, "y": len(comments) * 160}, "width": 700, "height": 145,
                                 "backgroundcolor": "#16334a", "color": "#ffffff",
                                 "label": f"{action} / {mode} / {decision}\n" + " → ".join(states)})
    return {"name": NAME + " v2 " + catalog["workflow_sha256"][:12],
            "description": "Step Functions path comparison only. No actions or triggers.",
            "actions": [], "triggers": [], "comments": comments,
            "workflow_variables": [{"name": k, "value": v} for k, v in variables.items()]}


def check(w):
    if w.get("actions") or w.get("triggers") or w.get("public") or w.get("branches"):
        raise ValueError("refusing a public or executable workflow")


def main():
    import requests

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--initialize", action="store_true", help="register the first user on a fresh local lab")
    args = parser.parse_args()
    credentials = dict(line.split("=", 1) for line in ENV.read_text().splitlines())
    auth = {"username": "analyst@dacn.invalid", "password": credentials["DACN_SHUFFLE_PASSWORD"]}
    client = requests.Session()
    client.trust_env = False

    def call(method, path, body=None):
        r = client.request(method, BASE + path, json=body, timeout=20, allow_redirects=False)
        if not 200 <= r.status_code < 300 or (isinstance(r.json(), dict) and r.json().get("success") is False):
            raise RuntimeError(f"Shuffle rejected {method} {path} ({r.status_code})")
        return r.json()

    if args.initialize:
        call("POST", "users/register", auth)
    call("POST", "login", auth)
    catalog = json.loads((ROOT.parents[1] / "src/lambdas/siemsoar/decision/playbooks.json").read_bytes())
    expected = design(catalog)
    matches = [w for w in call("GET", "workflows") if w["name"] == expected["name"]]
    if not matches:
        matches = [call("POST", "workflows", expected)]
    workflow, = matches
    check(workflow)
    path = "workflows/" + str(uuid.UUID(workflow["id"]))
    if workflow.get("description") not in {expected["description"], "Read-only design. No trigger or live response."}:
        raise ValueError("draft was edited")
    saved = call("GET", path)
    check(saved)
    for field, key, value in (("workflow_variables", "name", "value"), ("comments", "id", "label")):
        if sorted((v[key], v[value]) for v in saved[field]) != sorted((v[key], v[value]) for v in expected[field]):
            raise ValueError("Shuffle comparison failed for " + field)
    print(json.dumps({"workflow": workflow["id"], "paths": len(expected["comments"]),
                      "sha256": catalog["workflow_sha256"], "comparison": "design_only"}))


if __name__ == "__main__":
    main()
