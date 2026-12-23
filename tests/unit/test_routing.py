"""Compiled artifacts and local fixtures. No use of live detectors or notification channels."""
import pytest

from evaluation.monitoring import routing
from tools import rulesctl


def test_published_routing_requires_valid_bytes_groups_and_sids(tmp_path):
    sha = "a" * 40
    rulesctl.build(tmp_path, sha)
    folder = tmp_path / sha

    def read(path):
        return (folder / path).read_bytes()

    manifest, xml, network = routing.release(read, sha)
    groups = routing.manager_groups()
    result = routing.compare(manifest, xml, network, groups)
    assert not result["issues"]
    assert routing.declared_tests(manifest)["missing_or_changed"] == []
    assert sum(result["verified_counts"].values()) == len(xml)
    assert routing.compare(manifest, xml, network, groups | {"siemsoar_shadow"})["issues"]
    mapping = next(x for x in manifest["rules"] if x["engine"] == "suricata" and x["state"] != "deprecated")
    wrapper = xml[mapping["wazuh_rule_id"]]
    wrapper.element.find("field[@name='alert.signature_id']").text = "^1$"
    assert mapping["id"] in routing.compare(manifest, xml, network, groups)["issues"]
    with (folder / routing.NETWORK).open("ab") as stream:
        stream.write(b" ")
    with pytest.raises(ValueError, match="artifact mismatch"):
        routing.release(read, sha)
