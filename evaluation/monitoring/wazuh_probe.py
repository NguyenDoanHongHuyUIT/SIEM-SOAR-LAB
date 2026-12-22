"""Run on the lab Manager through SSM. Read-only DB and isolated logtest sessions."""
import hashlib
import re
import sqlite3
import subprocess
import xml.etree.ElementTree as ET
from contextlib import closing
from pathlib import Path

ROOT = Path("/var/ossec")


def sca(db):
    db.execute("BEGIN")
    policy, = db.execute("SELECT id,name,hash_file FROM sca_policy WHERE id LIKE 'cis_%'")
    scan, = db.execute("SELECT end_scan,pass,fail,invalid,total_checks,score FROM sca_scan_info WHERE policy_id=?",
                       (policy[0],))
    checks = db.execute("SELECT c.id,c.result,x.value FROM sca_check c LEFT JOIN sca_check_compliance x "
                        "ON c.id=x.id_check AND x.key='cis' WHERE c.policy_id=? ORDER BY c.id", (policy[0],)).fetchall()
    return {"policy": policy[0], "name": policy[1], "sha256": policy[2], "end_epoch": scan[0],
            "passed": scan[1], "failed": scan[2], "invalid": scan[3], "total": scan[4], "score": scan[5], "checks": checks}


def groups(xml):
    # Only installed ruleset files, never XML from an alert.
    return ET.fromstring("<root>" + xml + "</root>").findall(".//rule")  # noqa: S314


def agent_id(sensor):
    agents = subprocess.check_output([ROOT / "bin/agent_control", "-lc"], text=True)
    agent, = re.findall(r"ID: (\d+), Name: " + re.escape(sensor) + r",.*?, Active\s*$", agents, re.M)
    return agent


def probe(sensor, tests):
    path = ROOT / "queue/db" / (agent_id(sensor) + ".db")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        posture = sca(db)
    xml = (ROOT / "etc/rules/siemsoar_rules.xml").read_bytes()
    native = (ROOT / "ruleset/rules/0095-sshd_rules.xml").read_text(encoding="utf8")
    results = {}
    for rid, samples in tests.items():
        wrapper, = [rule for rule in groups(xml.decode()) if rule.get("id") == rid]
        parent, = [rule for rule in groups(native) if rule.get("id") == wrapper.findtext("if_sid")]
        cases = []
        for lines in samples:
            text = subprocess.run([ROOT / "bin/wazuh-logtest"], input="\n".join(lines) + "\n", text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True, timeout=15).stdout
            ids = re.findall(r"^\s*id: '(\d+)'", text, re.M)
            cases.append({"ids": ids, "revision": sorted(set(re.findall(r"siemsoar_rev_([a-f0-9]+)", text))),
                          "shadow": "siemsoar_shadow" in text})
        results[rid] = {"parent": parent.attrib, "if_matched_sid": parent.findtext("if_matched_sid"),
                        "same_source_ip": parent.find("same_source_ip") is not None, "samples": cases}
    return {"sca": posture, "ssh": results, "xml_sha256": hashlib.sha256(xml).hexdigest(),
            "manager_version": subprocess.check_output([ROOT / "bin/wazuh-control", "info", "-v"], text=True).strip()}
