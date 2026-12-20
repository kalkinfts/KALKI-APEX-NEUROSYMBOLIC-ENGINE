import json
from pathlib import Path

from apex_spec.cli import main


def test_cli_reads_stdin_and_emits_json(monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.stdin",
        __import__("io").StringIO("limit must be at least 3"),
    )
    assert main([]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["candidates"][0]["predicate"] == "limit >= 3"


def test_cli_reads_github_issue_event(tmp_path: Path, capsys):
    event = tmp_path / "event.json"
    issue = {"number": 7, "title": "Limit", "body": "count must be less than 9"}
    event.write_text(json.dumps({"issue": issue}), encoding="utf-8")

    assert main(["--github-event", str(event)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["issue_number"] == 7
    assert payload["candidates"][0]["predicate"] == "count < 9"
