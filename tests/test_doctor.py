from __future__ import annotations

import json

from sealwright.cli import EXIT_OK, main


def test_doctor_reports_without_leaking(project, capsys):
    assert main(["--project", str(project.root), "doctor"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "sealwright doctor" in out and "inventory:" in out and "findings:" in out
    assert "A" * 36 not in out  # inline secret in the fixture's MCP config
    assert "id_rsa" not in out  # extension contents are never printed
    assert str(project.root.parent.parent) not in out or "~" in out


def test_doctor_json(clean_project, capsys):
    main(["--project", str(clean_project.root), "lock"])
    capsys.readouterr()
    assert main(["--project", str(clean_project.root), "doctor", "--json"]) == EXIT_OK
    info = json.loads(capsys.readouterr().out)
    assert info["project"]["status"] == "ok" and info["project"]["changes_since_lock"] == 0


def test_doctor_outside_project(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["doctor"]) == EXIT_OK
    assert "not found" in capsys.readouterr().out
