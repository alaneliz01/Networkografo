from typer.testing import CliRunner

from networkografo import __version__
from networkografo.ui.cli import app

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

    from networkografo.core.nmap import parse_nmap_xml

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
    from networkografo.ui import cli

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


def test_no_command_shows_banner_and_help():
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "N E T W O R K O G R A F O" in result.output
    assert "doctor" in result.output


def test_no_banner_option():
    result = runner.invoke(app, ["--no-banner", "doctor"])
    assert result.exit_code == 0
    assert "N E T W O R K O G R A F O" not in result.output
    assert "Networkografo doctor" in result.output


def test_trace_needs_a_target_or_internet(tmp_path):
    result = runner.invoke(app, ["--no-banner", "trace", "-o", str(tmp_path / "out")])
    assert result.exit_code == 1
    assert "--internet" in result.output


def test_firewall_refuses_a_whole_network(tmp_path):
    scope = tmp_path / "scope.toml"
    scope.write_text('allowed = ["192.168.56.0/24"]\n', encoding="utf-8")
    result = runner.invoke(app, ["--no-banner", "firewall", "192.168.56.0/24", "-s", str(scope),
                                 "-o", str(tmp_path / "out")])
    assert result.exit_code == 1
    assert "works on one host" in result.output


def test_missing_scope_file_explains_how_to_create_it(tmp_path):
    result = runner.invoke(app, ["--no-banner", "ports", "10.0.0.1", "-s", str(tmp_path / "nope.toml"),
                                 "-o", str(tmp_path / "out")])
    assert result.exit_code == 1
    assert "scope.example.toml" in result.output


def test_no_scope_accepts_any_target_but_warns_and_logs(tmp_path):
    out = tmp_path / "out"
    # firewall refuses whole networks before touching Nmap, so this runs offline
    result = runner.invoke(app, ["--no-banner", "--no-scope", "firewall", "10.99.0.0/24", "-s",
                                 str(tmp_path / "missing.toml"), "-o", str(out)])
    assert "Scope check is OFF" in result.output
    assert "works on one host" in result.output  # got past the scope check: no 'outside the scope' error
    assert "outside the authorized scope" not in result.output


def test_open_target_and_local_network():
    from networkografo.core.scope import local_network, open_target

    assert open_target("10.0.0.0/8") == "10.0.0.0/8"
    assert open_target("192.168.1.7") == "192.168.1.7"
    assert local_network("192.168.1.77") == "192.168.1.0/24"


def test_scope_is_required():
    result = runner.invoke(app, ["discover", "192.168.56.0/24"])
    assert result.exit_code != 0
