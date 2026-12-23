import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from tools import rulesctl

ROOT = Path(__file__).resolve().parents[2]
HOSTS = ROOT / "infra/hosts"


def test_repository_rules_lint_clean():
    assert rulesctl.lint() == []


def test_every_rule_has_positive_and_negative_tests_that_a_real_engine_can_run():
    for mid, m in rulesctl.load_metadata().items():
        assert {t["expect"] for t in m["tests"]} == {"match", "no_match"}, mid
        assert all(any(k in t for k in rulesctl.RUNNABLE_TEST_KEYS[m["engine"]]) for t in m["tests"]), mid


# ------------------------------------------------------------------ lint negative cases (on a scratch ruleset)
@pytest.fixture(autouse=True)
def scenario_copy(tmp_path, monkeypatch):
    """Every test works on a copy of the scenarios: promote/sync_scenarios must never rewrite the repository's files."""
    from simulation import catalog
    copy = tmp_path / "scenarios-copy"
    shutil.copytree(ROOT / "simulation" / "scenarios", copy)
    monkeypatch.setattr(catalog, "SCENARIO_DIR", copy)
    return copy


@pytest.fixture
def scratch(tmp_path):
    shutil.copytree(ROOT / "rules", tmp_path / "rules")
    return tmp_path / "rules"


def _edit_meta(root, name, fn):
    p = root / "metadata" / name
    data = yaml.safe_load(p.read_text())
    fn(data)
    p.write_text(yaml.safe_dump(data))


def test_lint_refuses_a_hand_typed_level_on_suricata_metadata(scratch):
    _edit_meta(scratch, "suricata-2009582.yml", lambda d: d.update(level=8))
    assert any("remove `level`" in e for e in rulesctl.lint(scratch))


def test_lint_accepts_wazuh_level_16_and_refuses_17(scratch):
    path = next(iter((scratch / "wazuh").glob("*.xml")))
    text = path.read_text()
    assert 'level="12"' in text
    path.write_text(text.replace('level="12"', 'level="16"', 1))
    assert not any("level must be" in e for e in rulesctl.lint(scratch))
    path.write_text(text.replace('level="12"', 'level="17"', 1))
    assert any("level must be 0-16" in e for e in rulesctl.lint(scratch))


def test_a_new_higher_level_official_child_of_the_suricata_rule_fails_lint(scratch):
    """analysisd tries child rules highest level first: one the mapping rules do not hang under would pre-empt them."""
    official = {"86601": {"level": 3, "parents": [86600]}, "99999": {"level": 9, "parents": [86601]}}
    assert any("pre-empt the mapping rules" in e and "99999" in e for e in rulesctl._mapping_parent_problems(official))
    assert rulesctl._mapping_parent_problems({**official, "99999": {"level": 2, "parents": [86601]}}) == []


def test_level_3_mapping_rules_reach_the_integration():
    """A level 3 alert is logged (log_alert_level default 3, not overridden) and the integration selects by group only."""
    additions = (HOSTS / "wazuh" / "ossec_manager_additions.xml").read_text()
    assert "<level>" not in additions and "log_alert_level" not in additions
    assert "siemsoar_active,siemsoar_enforce" in additions
    assert "log_alert_level" not in (HOSTS / "wazuh" / "bootstrap_manager.sh").read_text()


def test_lint_requires_metadata_for_every_rule(scratch):
    (scratch / "metadata" / "wazuh-100121.yml").unlink()
    assert any("no metadata file" in e for e in rulesctl.lint(scratch))


def test_lint_rejects_metadata_without_negative_test(scratch):
    _edit_meta(scratch, "wazuh-100100.yml", lambda d: d.update(tests=[t for t in d["tests"] if t["expect"] == "match"]))
    assert any("negative test" in e for e in rulesctl.lint(scratch))


def test_lint_rejects_tests_no_engine_can_run(scratch):
    _edit_meta(scratch, "wazuh-100100.yml",
               lambda d: d["tests"].append({"name": "hand written", "expect": "match", "event": {"parents": [550]}}))
    assert any("must define one of" in e for e in rulesctl.lint(scratch))


def test_lint_rejects_bad_state_and_mitre(scratch):
    def bad(d):
        d["state"] = "live"
        d["mitre"] = ["X123"]
    _edit_meta(scratch, "wazuh-100100.yml", bad)
    errs = rulesctl.lint(scratch)
    assert any("state must be" in e for e in errs) and any("bad ATT&CK id" in e for e in errs)


def test_lint_requires_https_reference_for_every_mitre_id(scratch):
    _edit_meta(scratch, "wazuh-100100.yml", lambda d: d.update(references=["http://example.invalid/source"]))
    errs = rulesctl.lint(scratch)
    assert any("use an HTTPS URL" in e for e in errs)
    assert any("canonical ATT&CK URL" in e for e in errs)


def test_lint_rejects_mitre_mismatch_with_xml(scratch):
    _edit_meta(scratch, "wazuh-100100.yml", lambda d: d.update(mitre=["T1059"]))
    assert any("!= XML" in e for e in rulesctl.lint(scratch))


def test_lint_blocks_hand_written_lifecycle_groups(scratch):
    p = scratch / "wazuh" / "siemsoar_host.xml"
    p.write_text(p.read_text().replace('<description>SIEMSOAR: /etc/passwd was modified</description>',
                                       '<description>SIEMSOAR: /etc/passwd was modified</description>\n'
                                       '    <group>siemsoar_active,</group>'))
    assert any("injected by the build" in e for e in rulesctl.lint(scratch))


def test_lint_rejects_out_of_range_ids(scratch):
    p = scratch / "wazuh" / "siemsoar_host.xml"
    p.write_text(p.read_text().replace('id="100121"', 'id="5000"'))
    assert any("outside custom range" in e for e in rulesctl.lint(scratch))


def test_lint_rejects_suricata_drop_and_missing_namespace(scratch):
    p = scratch / "suricata" / "siemsoar.rules"
    p.write_text(p.read_text() + 'drop http any any -> any any (msg:"evil path"; classtype:bad-unknown; sid:9000050; rev:1;)\n')
    errs = rulesctl.lint(scratch)
    assert any("must start with 'SIEMSOAR'" in e for e in errs) and any("write rules as `alert`" in e for e in errs)
    assert any("9000050: no metadata file" in e for e in errs)


def test_lint_requires_an_explicit_unique_wazuh_rule_for_every_suricata_rule(scratch):
    _edit_meta(scratch, "suricata-2009525.yml", lambda d: d.update(wazuh_rule_id=110101))  # taken by 2009582
    assert any("wazuh_rule_id 110101 is already used" in e for e in rulesctl.lint(scratch))
    _edit_meta(scratch, "suricata-2009525.yml", lambda d: d.pop("wazuh_rule_id"))
    assert any("`wazuh_rule_id` must be an integer" in e for e in rulesctl.lint(scratch))


def test_lint_rejects_a_managed_sid_that_is_not_in_the_pinned_et_open_snapshot(scratch):
    _edit_meta(scratch, "suricata-2009525.yml", lambda d: d.update(rule_id=2999999, id="suricata-2999999"))
    (scratch / "metadata" / "suricata-2009525.yml").rename(scratch / "metadata" / "suricata-2999999.yml")
    assert any("2999999 is not in rules/reference/et-open-managed.json" in e for e in rulesctl.lint(scratch))


def test_lint_rejects_an_attack_label_that_no_source_backs(scratch):
    # sudoers rule labelled T1098: not on the official parent 550 (T1565.001), and the only procedure that triggers it
    # is Atomic Red Team T1548.003 -> the label has no source
    def relabel(d):
        d["mitre"] = ["T1098"]
        d["references"] = [*d["references"], "https://attack.mitre.org/techniques/T1098/"]
    _edit_meta(scratch, "wazuh-100103.yml", relabel)
    p = scratch / "wazuh" / "siemsoar_host.xml"
    p.write_text(p.read_text().replace("<id>T1548.003</id>", "<id>T1098</id>"))
    errs = rulesctl.lint(scratch)
    assert any("wazuh-100103" in e and "ATT&CK T1098 has no source" in e for e in errs)
    # and the scenario that exercises the rule now contradicts it
    assert any("host-sudoers executes ['T1548.003']" in e for e in errs)


def test_every_attack_label_in_the_repository_has_a_source():
    from simulation import catalog
    meta = rulesctl.load_metadata()
    proven = catalog.evidence(catalog.load_scenarios(), meta, catalog.References.load().pcaps)
    assert proven["wazuh-100104"] == {"T1098.004"} and proven["suricata-2009582"] == {"T1046"}
    assert {"T1136.001", "T1078.003"} <= proven["wazuh-100102"]


def test_lint_reports_unparseable_files(scratch):
    (scratch / "wazuh" / "siemsoar_host.xml").write_text("<group><rule></group>")
    assert any("do not parse" in e for e in rulesctl.lint(scratch))


# ------------------------------------------------------------------ build
def test_build_injects_lifecycle_groups_and_manifest(tmp_path):
    manifest = rulesctl.build(tmp_path, "deadbee", commit_time="2026-10-06T10:00:00+00:00")
    xml = (tmp_path / "deadbee" / "wazuh" / "siemsoar_rules.xml").read_text()
    rules = rulesctl.parse_wazuh_xml(xml)
    assert all("siemsoar_rev_deadbee" in rules[rid].groups for rid in (100100, 110101))
    # first import: every rule enters in shadow (lifecycle gate); the response plan is still carried for later
    assert "siemsoar_shadow" in " ".join(rules[100100].groups) and "resp_ec2_isolate" in " ".join(rules[100100].groups)
    assert "siemsoar_shadow" in " ".join(rules[100101].groups)
    assert 110101 in rules and "siemsoar_shadow" in " ".join(rules[110101].groups)  # generated suricata mapping rule
    mapping = rules[110101].element
    assert mapping.findtext("if_sid") == "86601, 99915, 99916, 99917, 99918" and mapping.findtext("field") == "^2009582$"
    assert {rules[r].level for r in (110101, 110102, 110103)} == {3}  # like vendor rule 86601, not hand-typed
    assert rules[110103].element.find("mitre") is None  # no technique claimed -> no empty <mitre/>
    states = [m["state"] for m in rulesctl.load_metadata().values()]
    assert manifest["summary"] == {s: states.count(s) for s in rulesctl.STATES} and sum(manifest["summary"].values()) == len(states)
    assert manifest["commit_time"].startswith("2026") and manifest["et_open_version"]
    suri = (tmp_path / "deadbee" / "suricata" / "siemsoar.rules").read_text()
    assert 'msg:"ET SCAN NMAP -sS window 1024"' in suri and not any(
        line.startswith("#alert") for line in suri.splitlines())  # disabled upstream, enabled (pinned) by SIEMSOAR
    disabled = (tmp_path / "deadbee" / "suricata" / "disable.conf").read_text().split()
    assert {"1:2009582", "1:2009525", "1:2034567"} <= set(disabled)
    for f in manifest["files"]:
        data = (tmp_path / "deadbee" / f["path"]).read_bytes()
        import hashlib
        assert hashlib.sha256(data).hexdigest() == f["sha256"]


def _drop_expectations(monkeypatch, tmp_path, *rule_ids: str):
    """Scenario copy without expectations on `rule_ids` (a deprecated rule may not be expected by any scenario)."""
    from simulation import catalog
    out = tmp_path / "scenarios"
    out.mkdir()
    for f in catalog.SCENARIO_DIR.glob("*.yml"):
        doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        doc["expect"] = [e for e in doc.get("expect", []) if str(e["rule_id"]) not in rule_ids]
        (out / f.name).write_text(yaml.safe_dump(doc), encoding="utf-8")
    monkeypatch.setattr(catalog, "SCENARIO_DIR", out)


def test_lint_rejects_a_scenario_that_expects_a_deprecated_rule(scratch):
    _edit_meta(scratch, "wazuh-100110.yml", lambda d: d.update(state="deprecated"))
    assert any("expects wazuh-100110, which is deprecated" in e for e in rulesctl.lint(scratch))


def test_build_excludes_deprecated_rules(scratch, tmp_path, monkeypatch):
    _drop_expectations(monkeypatch, tmp_path, "100110", "110103")
    _edit_meta(scratch, "wazuh-100110.yml", lambda d: d.update(state="deprecated"))
    _edit_meta(scratch, "suricata-2034567.yml", lambda d: d.update(state="deprecated"))
    monkeypatch.setattr(rulesctl, "RULES", scratch)
    rulesctl.build(tmp_path, "cafe123")
    xml = (tmp_path / "cafe123" / "wazuh" / "siemsoar_rules.xml").read_text()
    rules = rulesctl.parse_wazuh_xml(xml)
    assert 100110 not in rules and 110103 not in rules and 100100 in rules
    assert "sid:2034567;" not in (tmp_path / "cafe123" / "suricata" / "siemsoar.rules").read_text()
    # still disabled in the floating ET set: a retired rule must not keep alerting through suricata-update
    assert "1:2034567" in (tmp_path / "cafe123" / "suricata" / "disable.conf").read_text()


def test_enforce_becomes_drop_only_when_allowed(scratch, tmp_path, monkeypatch):
    _drop_expectations(monkeypatch, tmp_path, "110102")  # the scenario would now expect a case: not the point here
    _edit_meta(scratch, "suricata-2009525.yml", lambda d: d.update(state="enforce"))
    monkeypatch.setattr(rulesctl, "RULES", scratch)
    rulesctl.build(tmp_path / "a", "s1")
    rulesctl.build(tmp_path / "b", "s2", allow_drop=True)
    assert (tmp_path / "a/s1/suricata/siemsoar.rules").read_text().count("\nalert http") == 2
    assert "\ndrop http" in (tmp_path / "b/s2/suricata/siemsoar.rules").read_text()


# ------------------------------------------------------------------ promote / lifecycle / coverage / tune
def test_promote_changes_only_state_line_and_keeps_scenarios_consistent(scratch, monkeypatch, scenario_copy):
    monkeypatch.setattr(rulesctl, "RULES", scratch)
    path = scratch / "metadata" / "wazuh-100100.yml"
    assert "state: shadow" in path.read_text()
    before = path.read_text()
    msg = rulesctl.promote("wazuh-100100", "active")
    after = path.read_text()
    assert msg.startswith("wazuh-100100: shadow -> active (scenario expectations updated: ")
    diff = [(a, b) for a, b in zip(before.splitlines(), after.splitlines(), strict=True) if a != b]
    assert diff == [("state: shadow", "state: active")]
    useradd = (scenario_copy / "host-useradd.yml").read_text()
    assert 'rule_id: "100100", case: true}' in useradd and 'rule_id: "100102", case: false}' in useradd
    assert rulesctl.lint(scratch) == []  # promotion leaves rules and scenarios consistent: no hand edits needed
    assert (ROOT / "simulation/scenarios/host-useradd.yml").read_text().count('"100100", case: false') == 1


def test_promote_rejects_illegal_jump(scratch, monkeypatch):
    monkeypatch.setattr(rulesctl, "RULES", scratch)
    with pytest.raises(SystemExit):
        rulesctl.promote("wazuh-100101", "enforce")  # shadow -> enforce skips active


def test_lifecycle_gate_against_git_base(tmp_path):
    """Create a throwaway repo: new rules must enter as shadow; illegal moves are rejected."""
    repo = tmp_path / "r"
    shutil.copytree(ROOT / "rules", repo / "rules")
    run = lambda *a: subprocess.run(a, cwd=repo, check=True, capture_output=True)  # noqa: E731
    run("git", "init", "-q")
    run("git", "-c", "user.email=t@t", "-c", "user.name=t", "add", "-A")
    run("git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "base")
    import tools.rulesctl as rc
    orig_root, orig_rules = rc.ROOT, rc.RULES
    try:
        rc.ROOT, rc.RULES = repo, repo / "rules"
        assert rc.lifecycle_check("HEAD") == []
        _edit_meta(repo / "rules", "wazuh-100101.yml", lambda d: d.update(state="enforce"))  # shadow -> enforce
        assert any("illegal lifecycle move shadow -> enforce" in e for e in rc.lifecycle_check("HEAD"))
        # a "Revert" title alone no longer opens the gate: nothing on this branch reverts a commit
        errs = rc.lifecycle_check("HEAD", allow_revert=True)
        assert any("illegal lifecycle move shadow -> enforce" in e for e in errs)
        assert any("no commit of HEAD is reverted" in e for e in errs)
        _edit_meta(repo / "rules", "wazuh-100101.yml", lambda d: d.update(state="active"))
        assert rc.lifecycle_check("HEAD") == []
        new = repo / "rules" / "metadata" / "wazuh-100199.yml"
        data = yaml.safe_load((repo / "rules/metadata/wazuh-100100.yml").read_text())
        data.update(id="wazuh-100199", rule_id=100199, state="active")
        new.write_text(yaml.safe_dump(data))
        assert any("new rules must be introduced as `shadow`" in e for e in rc.lifecycle_check("HEAD"))
        assert any("new rules must be introduced as `shadow`" in e
                   for e in rc.lifecycle_check("HEAD", allow_revert=True))
    finally:
        rc.ROOT, rc.RULES = orig_root, orig_rules


def test_lifecycle_gate_removed_rules_and_reverts(tmp_path):
    """A rule leaves only from `deprecated`; a revert may only restore the states the reverted commits had before."""
    repo = tmp_path / "r"
    shutil.copytree(ROOT / "rules", repo / "rules")
    git = lambda *a: subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a],  # noqa: E731
                                    cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
    meta = repo / "rules" / "metadata"

    def commit(msg):
        git("add", "-A")
        git("commit", "-qm", msg)
        return git("rev-parse", "HEAD")

    git("init", "-q")
    commit("base")
    _edit_meta(repo / "rules", "wazuh-100101.yml", lambda d: d.update(state="active"))
    promote = commit("promote 100101")
    _edit_meta(repo / "rules", "wazuh-100101.yml", lambda d: d.update(state="enforce"))
    enforce = commit("enforce 100101")
    _edit_meta(repo / "rules", "wazuh-100102.yml", lambda d: d.update(state="deprecated"))
    commit("deprecate 100102")
    data = yaml.safe_load((meta / "wazuh-100100.yml").read_text())
    data.update(id="wazuh-100199", rule_id=100199)
    (meta / "wazuh-100199.yml").write_text(yaml.safe_dump(data))
    added = commit("add 100199")
    git("branch", "base")
    import tools.rulesctl as rc
    orig_root, orig_rules = rc.ROOT, rc.RULES
    try:
        rc.ROOT, rc.RULES = repo, repo / "rules"
        # removal: only a deprecated rule may go
        (meta / "wazuh-100100.yml").unlink()
        (meta / "wazuh-100102.yml").unlink()
        errs = rc.lifecycle_check("base")
        assert errs == ["wazuh-100100: rule removed while `shadow`: move it to `deprecated` first, remove it later"]
        git("checkout", "--", "rules")
        # reverting two commits at once: enforce -> shadow is the way back, legal only as a revert
        git("revert", "--no-edit", enforce, promote)
        assert any("illegal lifecycle move enforce -> shadow" in e for e in rc.lifecycle_check("base"))
        assert rc.lifecycle_check("base", allow_revert=True) == []
        # the revert exemption covers only the reverted rule and only the way back
        _edit_meta(repo / "rules", "wazuh-100103.yml", lambda d: d.update(state="enforce"))
        assert [e.split(":")[0] for e in rc.lifecycle_check("base", allow_revert=True)] == ["wazuh-100103"]
        _edit_meta(repo / "rules", "wazuh-100103.yml", lambda d: d.update(state="shadow"))
        _edit_meta(repo / "rules", "wazuh-100101.yml", lambda d: d.update(state="deprecated"))
        assert rc.lifecycle_check("base", allow_revert=True) == []  # enforce -> deprecated is legal anyway
        git("checkout", "--", "rules")
        # reverting the commit that added a rule removes it while still in shadow
        git("revert", "--no-edit", added)
        assert any(e.startswith("wazuh-100199: rule removed") for e in rc.lifecycle_check("base"))
        assert rc.lifecycle_check("base", allow_revert=True) == []
        # a branch cannot revert a commit of its own to fake a way back
        _edit_meta(repo / "rules", "wazuh-100104.yml", lambda d: d.update(state="enforce"))
        commit("own: 100104 enforce")
        _edit_meta(repo / "rules", "wazuh-100104.yml", lambda d: d.update(state="shadow"))
        own = commit("own: 100104 shadow")
        git("revert", "--no-edit", own)  # its "way back" is shadow -> enforce, but `own` is not in the base
        assert any("wazuh-100104: illegal lifecycle move shadow -> enforce" in e
                   for e in rc.lifecycle_check("base", allow_revert=True))
    finally:
        rc.ROOT, rc.RULES = orig_root, orig_rules


def test_coverage_counts_only_active_and_enforce(scratch, monkeypatch):
    monkeypatch.setattr(rulesctl, "RULES", scratch)

    def expected():
        out: dict[str, list[str]] = {}
        for key, m in rulesctl.load_metadata().items():
            if m["state"] in ("active", "enforce"):
                for t in m["mitre"]:
                    out.setdefault(t, []).append(key)
        return out

    assert rulesctl.coverage()["techniques"] == expected()
    assert "T1110" not in rulesctl.coverage()["techniques"]  # 100120/100121 are shadow
    rulesctl.promote("wazuh-100121", "active")
    assert rulesctl.coverage()["techniques"]["T1110"] == ["wazuh-100121"]


def test_tune_counts_are_never_a_promotion_or_demotion():
    data = {"100100": {"cases": 4, "false_positive": 3}, "100101": {"cases": 5, "false_positive": 0},
            "9999999": {"cases": 1, "false_positive": 1}}
    assert rulesctl.tune(data, min_cases=3) == [
        "100100 | reviewed=4 | labeled_false_positive=3 | quality=unassessed",
        "100101 | reviewed=5 | labeled_false_positive=0 | quality=unassessed",
    ]
    assert len(rulesctl.tune(data)) == 3
    for invalid in ({"cases": 3}, {"cases": 0, "false_positive": 1}, {"cases": True, "false_positive": 0}):
        with pytest.raises(ValueError):
            rulesctl.tune({"100100": invalid})


def test_fim_watches_directories_not_files():
    """A real-time watch on a file dies when useradd/usermod/visudo replace it by rename: on the lab and on
    wazuh-manager 4.14.8 only the first of three changes alerted. Every real-time entry must be a directory."""
    import re
    xml = (HOSTS / "agent/ossec_agent_additions.xml").read_text()
    # Wazuh's OS_XML parser rejects a line break inside a tag ("Error reading XML file etc/ossec.conf"): one line each
    assert not re.search(r"<[^>]*\n[^>]*>", re.sub(r"<!--.*?-->", "", xml, flags=re.S)), "line break inside a tag"
    for attrs, paths in re.findall(r"<directories([^>]*)>([^<]+)</directories>", xml):
        if 'realtime="yes"' in attrs or 'whodata="yes"' in attrs:
            for path in paths.split(","):
                assert not re.search(r"/(passwd|shadow|sudoers|sshd_config|authorized_keys)$", path.strip()), path


def test_audit_rules_follow_the_wazuh_documented_forms():
    """Only the rule shapes and keys of the Wazuh system-calls-monitoring documentation: execve by euid 0 (rule 80792)
    and file watches with the audit-wazuh-{r,w,a,x} keys of the manager's audit-keys CDB list."""
    import re
    lines = [ln.strip() for ln in (HOSTS / "agent/siemsoar.rules").read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    keys = {"audit-wazuh-c", "audit-wazuh-r", "audit-wazuh-w", "audit-wazuh-a", "audit-wazuh-x"}
    for ln in lines:
        assert (re.fullmatch(r"-a always,exit -F euid=0 -F arch=b(64|32) -S execve -k audit-wazuh-c", ln)
                or re.fullmatch(r"-w /\S+ -p [rwax] -k (audit-wazuh-[rwax])", ln)), ln
        assert ln.split("-k ")[1] in keys
    assert {"-a always,exit -F euid=0 -F arch=b64 -S execve -k audit-wazuh-c",
            "-a always,exit -F euid=0 -F arch=b32 -S execve -k audit-wazuh-c"} <= set(lines)
    xml = (HOSTS / "agent/ossec_agent_additions.xml").read_text()
    assert "<log_format>audit</log_format>" in xml and "<location>/var/log/audit/audit.log</location>" in xml


def test_agent_install_keeps_kernel_auditing_on_and_fails_when_who_data_does_not_start():
    """Lab 2026-10-20: unattended-upgrade upgraded systemd, journald restarted with Ubuntu's Audit=no and turned kernel
    auditing off on both targets (audit_enabled=0 by systemd-journald, 07:11:19); the next refresh reported Success
    while syscheckd had switched who-data to real-time (6913)."""
    sh = (HOSTS / "agent/install_wazuh_agent.sh").read_text()
    assert "printf '[Journal]\\nAudit=yes\\n' > /etc/systemd/journald.conf.d/60-siemsoar-audit.conf" in sh
    assert sh.index("Audit=yes") < sh.index("apt-get install -y auditd")      # before auditd, which enables auditing
    assert 'APT::Periodic::Unattended-Upgrade "0";' in sh and "disable --now apt-daily-upgrade.timer" in sh
    assert "logcollector.queue_size=16384" in sh
    tail = sh[sh.index("systemctl restart wazuh-agent"):]
    assert "grep -q '^enabled 1'" in tail and 'grep -q "(6019)"' in tail and tail.count("exit 1") == 2
    mgr = (HOSTS / "wazuh/bootstrap_manager.sh").read_text()
    assert 'APT::Periodic::Unattended-Upgrade "0";' in mgr


def test_eve_input_drops_suricata_stats_events_only():
    """Lab 2026-10-17..20: EVE stats events (462 fields) overflowed Wazuh's 256-field JSON decoder ~1,400 times a
    minute. The agent drops them (<ignore>, documented localfile option); alerts and protocol events still go through.
    Line prefixes as written by Suricata 7.0.17 on the lab sensor."""
    import re
    xml = (HOSTS / "suricata/ossec_eve_localfile.xml").read_text()
    assert not re.search(r"<[^>]*\n[^>]*>", re.sub(r"<!--.*?-->", "", xml, flags=re.S)), "line break inside a tag"
    ignores = re.findall(r'<ignore type="PCRE2">([^<]+)</ignore>', xml)
    assert len(ignores) == 1
    pattern = re.compile(ignores[0])
    stats = '{"timestamp":"2026-10-17T16:34:18.856971+0000","event_type":"stats","stats":{"uptime":40,"'
    alert = ('{"timestamp":"2026-10-17T16:46:09.199109+0000","flow_id":562241518942996,"in_iface":"ens5",'
             '"event_type":"alert","src_ip":"10.42.0.91"')
    assert pattern.search(stats)
    assert not pattern.search(alert)


# ------------------------------------------------------------------ rule files
def test_duplicate_ids_rejected():
    with pytest.raises(ValueError):
        rulesctl.parse_wazuh_xml('<group name="a"><rule id="1" level="1"/><rule id="1" level="1"/></group>')
    with pytest.raises(ValueError):
        rulesctl.parse_suricata_rules('alert tcp any any -> any any (msg:"a"; sid:1; rev:1;)\n'
                                      'alert tcp any any -> any any (msg:"b"; sid:1; rev:1;)')


def test_unparseable_suricata_rule_is_reported():
    with pytest.raises(ValueError):
        rulesctl.parse_suricata_rules("this is not a rule")


@pytest.mark.skipif(not shutil.which("suricata"), reason="suricata not installed")
def test_real_suricata_accepts_rules_and_every_pcap_test_passes(tmp_path):
    from tools import suricata_pcap_test
    rulesctl.build(tmp_path, "t")
    assert suricata_pcap_test.main(["--rules", str(tmp_path / "t" / "suricata" / "siemsoar.rules")]) == 0


# ------------------------------------------------------------------ wazuh custom integration
def _load_integration():
    import importlib.util
    spec = importlib.util.spec_from_file_location("custom_eventbridge", HOSTS / "wazuh/integrations/custom-eventbridge.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_integration_hook_parsing_and_entry():
    m = _load_integration()
    assert m.parse_hook("eventbridge://default?region=ap-southeast-1") == ("default", "ap-southeast-1")
    with pytest.raises(ValueError):
        m.parse_hook("https://evil")
    entry = m.build_entry({"id": "1", "full_log": "x" * 10_000, "rule": {"id": "100100"}}, "default")
    assert entry["Source"] == "siemsoar.wazuh" and len(json.loads(entry["Detail"])["full_log"]) == 4000
    big = {"id": "1", "data": {"blob": "y" * 300_000}, "rule": {"id": "1"}}
    assert len(m.build_entry(big, "default")["Detail"].encode()) <= 200_000


def test_integration_roundtrip_matches_normalizer(tmp_path):
    """What the integration emits must be accepted by the ingest normaliser (contract test)."""
    import boto3
    from moto import mock_aws
    from siemsoar.detection import schema

    from tests.fixtures import events as ev
    m = _load_integration()
    alert_file = tmp_path / "alert.json"
    alert_file.write_text(json.dumps(ev.WAZUH_FIM["detail"]))
    with mock_aws():
        boto3.client("events", region_name="ap-southeast-1")
        assert m.main(["x", str(alert_file), "key", "eventbridge://default?region=ap-southeast-1"]) == 0
    entry = m.build_entry(ev.WAZUH_FIM["detail"], "default")
    event = {"source": entry["Source"], "detail-type": entry["DetailType"], "detail": json.loads(entry["Detail"])}
    assert schema.normalize_event(event)["rule_id"] == "100100"


# ------------------------------------------------------------------ references are checked against pinned official data
def test_lint_rejects_revoked_or_unknown_attack_ids(scratch):
    def revoked(d):
        d["mitre"] = ["T1562.008"]
        d["references"] = [*d["references"], "https://attack.mitre.org/techniques/T1562/008/"]
    _edit_meta(scratch, "wazuh-100100.yml", revoked)
    errs = rulesctl.lint(scratch)
    assert any("T1562.008" in e and "revoked; use T1685.002" in e for e in errs)
    _edit_meta(scratch, "wazuh-100100.yml", lambda d: d.update(mitre=["T9999"]))
    assert any("does not exist in the pinned ATT&CK snapshot" in e for e in rulesctl.lint(scratch))


def test_lint_rejects_a_parent_rule_that_does_not_exist_in_the_official_ruleset(scratch):
    p = scratch / "wazuh" / "siemsoar_host.xml"
    p.write_text(p.read_text().replace("<if_sid>5902</if_sid>", "<if_sid>5902999</if_sid>"))
    assert any("parent rule 5902999 exists neither here nor in Wazuh" in e for e in rulesctl.lint(scratch))


def test_lint_requires_wraps_to_match_the_official_parents(scratch):
    _edit_meta(scratch, "wazuh-100120.yml", lambda d: d.update(wraps=[5712]))
    assert any("`wraps`" in e and "5763" in e for e in rulesctl.lint(scratch))
    _edit_meta(scratch, "wazuh-100120.yml", lambda d: d.pop("wraps"))
    assert any("`wraps`" in e for e in rulesctl.lint(scratch))


def test_lint_rejects_a_custom_id_that_collides_with_the_official_ruleset(scratch):
    p = scratch / "wazuh" / "siemsoar_host.xml"
    p.write_text(p.read_text().replace('id="100121"', 'id="5712"'))
    assert any("already used by the official ruleset" in e for e in rulesctl.lint(scratch))


def test_lint_demands_the_reference_snapshots(scratch):
    for f in (scratch / "reference").glob("*.json"):
        f.unlink()
    errs = rulesctl.lint(scratch)
    assert any("no ATT&CK snapshot" in e for e in errs) and any("no Wazuh ruleset snapshot" in e for e in errs)


def test_reference_snapshots_record_where_they_came_from():
    from tools import refdata
    for path in sorted((ROOT / "rules" / "reference").glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        assert refdata.check_snapshot(doc) == [], path.name
        assert doc["source"].startswith("https://") and len(doc["upstream_sha256"]) == 64
    wz = refdata.load_wazuh_reference()
    assert wz["rules"]["5763"]["frequency"] == 8 and wz["rules"]["5763"]["parents"] == [5760]


def test_the_reference_snapshot_matches_the_wazuh_version_the_lab_installs():
    import re
    tf = (ROOT / "infra/modules/lab-ondemand/variables.tf").read_text()
    version = re.search(r'variable "wazuh_version".*?default\s*=\s*"([\d.]+)"', tf, re.S).group(1)
    from tools import refdata
    reference = refdata.load_wazuh_reference()["wazuh_version"]
    assert reference == version or reference.startswith(version + ".")  # lab pins the minor, the snapshot a patch


def test_refdata_parsers_on_small_inputs():
    from tools import refdata
    bundle = {"objects": [
        {"type": "attack-pattern", "id": "attack-pattern--old", "name": "Old", "revoked": True,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1000.001"}]},
        {"type": "attack-pattern", "id": "attack-pattern--new", "name": "New",
         "external_references": [{"source_name": "mitre-attack", "external_id": "T2000.002"}]},
        {"type": "relationship", "id": "relationship--1", "relationship_type": "revoked-by", "source_ref": "attack-pattern--old",
         "target_ref": "attack-pattern--new"}]}
    t = refdata.parse_attack(bundle)
    assert t["T1000.001"]["revoked"] and t["T1000.001"]["revoked_by"] == "T2000.002" and not t["T2000.002"]["revoked"]
    rules = refdata.parse_wazuh_rules(
        '<group name="g,"><rule id="1" level="3" frequency="$F" timeframe="60"><if_sid>2, 3</if_sid>'
        '<description>a b</description><mitre><id>T1110</id></mitre></rule></group>', "x.xml")
    assert rules[1]["parents"] == [2, 3] and rules[1]["frequency"] == "$F" and rules[1]["timeframe"] == 60
    assert rules[1]["description"] == "a b" and rules[1]["mitre"] == ["T1110"]
