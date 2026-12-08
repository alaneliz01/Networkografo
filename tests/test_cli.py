from typer.testing import CliRunner

from networkografo import __version__
from networkografo.cli import app

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_ports_refuses_target_outside_scope(tmp_path):
    scope = tmp_path / "scope.toml"
    scope.write_text('allowed = ["192.168.56.0/24"]\n', encoding="utf-8")

    result = runner.invoke(app, ["ports", "8.8.8.8", "--scope", str(scope), "-o", str(tmp_path / "out")])

    assert result.exit_code == 1
    assert "outside the authorized scope" in result.output


def test_analyze_saved_scan_with_rules_only(tmp_path):
    import json
    from pathlib import Path

    from networkografo.nmap import parse_nmap_xml

    fixture = Path(__file__).parent / "fixtures" / "nmap_ports.xml"
    scan_file = tmp_path / "ports.json"
    scan_file.write_text(json.dumps(parse_nmap_xml(fixture.read_text(encoding="utf-8")).to_dict()), encoding="utf-8")
    out = tmp_path / "out"

    result = runner.invoke(app, ["analyze", str(scan_file), "-o", str(out)])

    assert result.exit_code == 0, result.output
    assert "CRITICAL" in result.output
    report = next(out.glob("report-*.md")).read_text(encoding="utf-8")
    assert "vsftpd 2.3.4 backdoor" in report
    assert (out / "audit-log.jsonl").exists()


def test_claude_asks_first_and_sends_nothing_on_no(tmp_path, monkeypatch):
    from networkografo import cli

    def must_not_run(*args, **kwargs):
        raise AssertionError("Claude was called without consent")

    monkeypatch.setattr(cli, "analyze", must_not_run)
    scan_file = tmp_path / "ports.json"
    scan_file.write_text('{"command": "", "hosts": []}', encoding="utf-8")

    result = runner.invoke(app, ["analyze", str(scan_file), "--ai", "claude", "-o", str(tmp_path / "out")], input="n\n")

    assert result.exit_code == 0, result.output
    assert "Skipped" in result.output


def test_analyze_rejects_other_json(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"not": "a scan"}', encoding="utf-8")
    result = runner.invoke(app, ["analyze", str(bad), "-o", str(tmp_path / "out")])
    assert result.exit_code == 1


def test_scope_is_required():
    result = runner.invoke(app, ["discover", "192.168.56.0/24"])
    assert result.exit_code != 0
