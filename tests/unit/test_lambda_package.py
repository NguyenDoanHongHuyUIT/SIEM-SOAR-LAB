"""Exercise Lambda imports without the checkout, pytest path or a configured AWS account."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_isolated_lambda_package(tmp_path):
    shutil.copytree(ROOT / "src/lambdas", tmp_path / "task", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    check = """
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path("task").resolve()))
for file in Path("task/handlers").glob("*.py"):
    if not file.name.startswith("_"):
        module = importlib.import_module("handlers." + file.stem)
        assert callable(module.handler), file.name
from siemsoar.decision import playbooks, policy
assert playbooks.revision()
assert policy.policy()
assert policy.finding_reference()["finding_types"]
"""
    subprocess.run([sys.executable, "-I", "-c", check], cwd=tmp_path, check=True, timeout=60,
                   env={**os.environ, "AWS_EC2_METADATA_DISABLED": "true"})
