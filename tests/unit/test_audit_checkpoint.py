import json
from decimal import Decimal

import pytest

from tools import audit_checkpoint, soarctl


def test_checkpoint_identifies_edits_deletions_and_new_rows(store, tmp_path, capsys):
    path = tmp_path / "baseline.json"
    store.audit("first", "decision:approval:approve", "slack:private", {"reason": "private reason"})
    store.audit("second", "contain:stop_instance", "system", {"stopped": False})
    assert soarctl.main(["audit-checkpoint", str(path)]) == 0
    baseline = json.loads(capsys.readouterr().out)
    assert baseline["entries"] == 2 and "private" not in path.read_text()
    check = ["audit-verify", str(path), "--sha256", baseline["sha256"]]
    assert soarctl.main(check) == 0
    assert json.loads(capsys.readouterr().out)["matched"] == 2
    row = store.list_audit("first")[0]
    store.table.put_item(Item={**row, "actor": "other"})
    store.table.delete_item(Key={"pk": "CASE#second", "sk": store.list_audit("second")[0]["sk"]})
    store.audit("third", "case_created", "system")
    assert soarctl.main(check) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["modified"] == [{"pk": "CASE#first", "sk": row["sk"]}]
    assert result["missing"][0]["pk"] == "CASE#second"
    assert result["added"][0]["pk"] == "CASE#third"
    assert soarctl.main(["audit-checkpoint", str(path)]) == 1
    path.write_bytes(path.read_bytes() + b" ")
    assert soarctl.main(check) == 1
    assert "digest mismatch" in capsys.readouterr().err


def test_checkpoint_preserves_precise_numbers_and_skips_other_items(store, tmp_path):
    path = tmp_path / "baseline.json"
    store.table.put_item(Item={"pk": "CASE#x", "sk": "TOKEN#approval", "token": "secret"})
    with pytest.raises(ValueError, match="no audit"):
        audit_checkpoint.create(store.table, path)
    item = {"pk": "CASE#x", "sk": "AUDIT#1", "detail": {"value": Decimal("1.000000000000000001"), "tags": {"b", "a"}}}
    store.table.put_item(Item=item)
    digest = audit_checkpoint.create(store.table, path)["sha256"]
    item["detail"]["value"] = Decimal("1.000000000000000002")
    store.table.put_item(Item=item)
    assert len(audit_checkpoint.verify(store.table, path, digest)["modified"]) == 1
