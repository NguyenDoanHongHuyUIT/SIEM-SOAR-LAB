"""Look up the rule metadata that was present in a historical release."""
from pathlib import Path

from evaluation import ROOT

_RELEASE_FILES: dict[str, set[str] | None] = {}


def release_metadata(sha: str) -> set[str] | None:
    """Metadata file names (`wazuh-100140.yml`) present in the rule release `sha`, read from the git history; None when
    the commit is not available (shallow clone, other repository)."""
    if sha not in _RELEASE_FILES:
        import subprocess
        try:
            out = subprocess.run(["git", "ls-tree", "--name-only", sha, "rules/metadata/"], cwd=ROOT,
                                 capture_output=True, text=True, check=True, timeout=30).stdout
            _RELEASE_FILES[sha] = {Path(line).name for line in out.splitlines() if line.strip()}
        except (OSError, subprocess.SubprocessError):
            _RELEASE_FILES[sha] = None
    return _RELEASE_FILES[sha]


def rule_was_deployed(meta_key: str, meta: dict, run: dict, releases=release_metadata) -> bool:
    """Could this rule have fired during `run`? Yes if its metadata is in the rule release the run recorded. Runs
    recorded before releases were tracked fall back to the rule's `created` date: a rule created after the run did
    not exist on the lab. A benign run is a false-positive opportunity only for the rules deployed at the time."""
    files = releases(run["rules_release"]) if run.get("rules_release") else None
    if files is not None:
        return f"{meta_key}.yml" in files
    created, started = str(meta.get("created") or ""), str(run.get("started_at") or "")[:10]
    return bool(created) and bool(started) and created <= started
