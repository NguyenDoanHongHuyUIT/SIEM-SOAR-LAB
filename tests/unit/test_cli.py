"""The common CLI must preserve the original parsers and avoid implicit operations."""
import json
import sys

import pytest

from tools import __main__ as cli


@pytest.mark.parametrize("command", cli.COMMANDS)
def test_command_without_options_only_shows_help(command, capsys):
    original = sys.argv[0]
    with pytest.raises(SystemExit) as exc:
        cli.main([command])
    assert exc.value.code == 0
    assert "usage:" in capsys.readouterr().out
    assert sys.argv[0] == original


def test_unknown_command_cannot_import_arbitrary_modules(monkeypatch):
    monkeypatch.setattr(cli, "import_module", lambda _: pytest.fail("unexpected import"))
    assert cli.main([]) == 0
    with pytest.raises(SystemExit) as exc:
        cli.main(["os"])
    assert exc.value.code == 2


def test_cli_preserves_exit_status_and_arguments(monkeypatch):
    from tools import soarctl

    seen = []
    monkeypatch.setattr(soarctl, "main", lambda argv: seen.extend(argv) or 2)
    assert cli.main(["soar", "investigate", "C-test", "--out", "folder name/file.json"]) == 2
    assert seen == ["investigate", "C-test", "--out", "folder name/file.json"]


def test_offline_validation_matches_original_entrypoint(tmp_path):
    from evaluation import validation

    source = tmp_path / "empty.json"
    source.write_text("[]")
    original, report = tmp_path / "original.json", tmp_path / "report.json"
    args = ["--offline", str(source), str(source), "--out"]
    validation.main([*args, str(original)])
    assert cli.main(["validate", *args, str(report)]) == 0
    assert report.read_bytes() == original.read_bytes()
    assert json.loads(report.read_bytes())["input"] == "offline"


def test_history_reads_are_isolated_between_commands(monkeypatch):
    from types import SimpleNamespace

    from siemsoar.storage import store

    from evaluation.evidence import provenance

    monkeypatch.delenv("CASES_TABLE", raising=False)
    monkeypatch.setattr(store, "CaseStore", lambda name: SimpleNamespace(table=name))
    monkeypatch.setattr(provenance, "read_history", lambda table: table)
    assert provenance.live_history("first") == "first-cases"
    assert provenance.live_history("second") == "second-cases"
    monkeypatch.setenv("CASES_TABLE", "override")
    assert provenance.live_history("third") == "override"
