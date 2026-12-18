"""GitHub silently refuses to run a workflow whose YAML does not parse ("Invalid workflow file"), so a typo here
means CI never runs at all. Parse every workflow in the test suite."""

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
FILES = sorted((ROOT / ".github").rglob("*.yml"))


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_github_yaml_parses(path):
    doc = yaml.safe_load(path.read_text())
    assert isinstance(doc, dict)
    if path.parent.name == "workflows":
        assert "jobs" in doc and doc["jobs"], path.name
        for name, job in doc["jobs"].items():
            assert "steps" in job or "uses" in job, f"{path.name}:{name}"


def test_deployment_triggers_cover_host_files_and_workflow():
    import fnmatch

    paths = [p for p in (ROOT / "infra/hosts").rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    assert {p.relative_to(ROOT / "infra/hosts").parts[0] for p in paths} == {"agent", "wazuh", "suricata", "scripts"}
    paths.append(ROOT / "src/workflow/case_workflow.asl.json")
    wf = _workflow("terraform.yml")
    for event in ("pull_request", "push"):
        patterns = (wf.get("on") or wf[True])[event]["paths"]
        for path in paths:
            assert path.is_file()
            assert any(fnmatch.fnmatchcase(path.relative_to(ROOT).as_posix(), pattern) for pattern in patterns), path
    release = _workflow("rules-deploy.yml")
    assert "infra/hosts/scripts/deploy_rules.sh" in (release.get("on") or release[True])["push"]["paths"]


def _workflow(name):
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text())


def _tf_vars(wf):
    return {k: v for k, v in wf["env"].items() if k.startswith("TF_VAR_")}


def test_lab_session_applies_with_the_same_terraform_variables_as_the_terraform_workflow():
    """Both workflows apply the same state: a TF_VAR_* missing in one silently resets that setting to its default on
    every apply of the other (lab-session lacked TF_VAR_enable_fault_injection, so `up` turned fault injection off)."""
    assert _tf_vars(_workflow("lab-session.yml")) == _tf_vars(_workflow("terraform.yml"))


def test_lab_on_off_is_read_from_the_state_and_fails_closed():
    """`terraform output lab || echo null` read any error (a transient state read failure) as "lab off": the
    auto-approved apply would then destroy the on-demand plane. The decision must come from a state read that fails
    the step on error (bash -eo pipefail through the pipe)."""
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        text = path.read_text()
        assert "output -json lab" not in text and "|| echo null" not in text, path.name
    wf = _workflow("terraform.yml")
    assert wf["defaults"]["run"]["shell"] == "bash"
    plan = next(s["run"] for s in wf["jobs"]["plan"]["steps"] if s.get("id") == "plan")
    apply = next(s["run"] for s in wf["jobs"]["apply"]["steps"] if s.get("name") == "Apply")
    for run in (plan, apply):
        assert "$(terraform -chdir=$TF_DIR state pull | jq " in run
        assert 'startswith("module.lab[")' in run


def test_workflows_run_a_terraform_version_the_configuration_accepts():
    """infra/envs/lab uses write-only arguments (Terraform >= 1.11): every pinned CLI must satisfy required_version."""
    import re
    need = re.search(r'required_version = ">= ([\d.]+)"', (ROOT / "infra/envs/lab/backend.tf").read_text()).group(1)
    pins = [s["with"]["terraform_version"] for p in (ROOT / ".github/workflows").glob("*.yml")
            for job in yaml.safe_load(p.read_text())["jobs"].values() for s in job.get("steps", [])
            if str(s.get("uses", "")).startswith("hashicorp/setup-terraform")]
    assert pins

    def version(v):
        return tuple(int(x) for x in v.split("."))

    assert all(version(pin)[:len(version(need))] >= version(need) for pin in pins), (need, pins)


def test_terraform_manages_no_secure_string():
    """`value` + ignore_changes still refreshed the decrypted Slack token into the state (seen in the live state), and
    `value_wo` would write its placeholder over the real value on the first apply. Terraform must not manage any
    SecureString, and the parameters that were in state are forgotten, not destroyed."""
    import re
    text = ""
    for tf in (ROOT / "infra").rglob("*.tf"):
        if ".terraform" not in tf.parts:
            text += tf.read_text(encoding="utf-8") + "\n"
    assert '"SecureString"' not in text
    assert "value_wo" not in re.sub(r"^\s*#.*$", "", text, flags=re.M)
    removed = re.search(r"removed \{\n\s+from = aws_ssm_parameter\.slack_secure\n(.*?)\n\}", text, re.S)
    assert removed and re.search(r"destroy = false", removed.group(1))


def test_plan_role_writes_only_the_state_lock_file():
    """gha-plan is assumable by any same-repo pull request: it reads the state and may write only the lock file."""
    import re
    oidc = (ROOT / "infra/bootstrap/oidc.tf").read_text(encoding="utf-8")
    block = re.search(r'data "aws_iam_policy_document" "plan_state" \{\n(.*?)\n\}', oidc, re.S).group(1)
    key = re.search(r'key\s+= "([^"]+)"', (ROOT / "infra/envs/lab/backend.tf").read_text()).group(1)
    for stmt in re.findall(r"statement \{(.*?)\n  \}", block, re.S):
        if "PutObject" in stmt or "DeleteObject" in stmt:
            assert re.findall(r'resources = \[(.*?)\]', stmt) == [f'"${{aws_s3_bucket.tfstate.arn}}/{key}.tflock"'], stmt
            assert "GetObject" not in stmt


def test_ci_scans_the_tree_for_secrets_and_fails_on_findings():
    job = _workflow("ci.yml")["jobs"]["secret-scan"]
    run = " ".join(s.get("run", "") for s in job["steps"])
    assert "zricethezav/gitleaks@sha256:" in run  # pinned by digest
    assert "--exit-code 1" in run and "--redact" in run


def test_terraform_workflow_asks_only_for_the_permissions_it_uses():
    assert _workflow("terraform.yml")["permissions"] == {"id-token": "write", "contents": "read"}
