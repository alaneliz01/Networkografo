from pathlib import Path

from networkografo.core import settings
from networkografo.ui.gui import build_command


def test_gui_commands():
    ports = build_command("ports", "10.0.0.5", "auto", "en", True, False, None)
    assert ports[3:] == ["--no-banner", "ports", "10.0.0.5", "--ai", "auto", "--lang", "en", "--all-ports"]
    assert build_command("trace", "", "off", "es", False, False, None)[-2:] == ["trace", "--internet"]
    assert build_command("map", "", "off", "es", False, True, None)[-2:] == ["map", "--quick"]


def test_gui_asks_for_missing_input():
    assert isinstance(build_command("ports", "", "off", "es", False, False, None), str)
    assert isinstance(build_command("analyze", "", "off", "es", False, False, None), str)
    analyze = build_command("analyze", "", "off", "es", False, False, Path("scan.json"))
    assert analyze[4:6] == ["analyze", "scan.json"]


def test_settings_round_trip(tmp_path):
    file = tmp_path / "settings.json"
    assert settings.load(file)["lang"] == "es" and settings.load(file)["scope_enforced"] is True
    settings.save({"lang": "en", "scope_enforced": False}, file)
    assert settings.load(file)["lang"] == "en" and settings.load(file)["scope_enforced"] is False
    file.write_text("not json", encoding="utf-8")
    assert settings.load(file)["lang"] == "es"


def test_summary_for_the_penguin():
    from networkografo.ui.gui import SAY, summarize

    serious = ["│ CRITICAL │ 10.0.0.5 │\n", "│ HIGH     │ 10.0.0.5 │\n", "│ INFO     │ 10.0.0.5 │\n"]
    mood, message = summarize(serious, 0, "es")
    assert mood == "alert" and "1 crítico(s) y 1 alto(s)" in message
    mood, message = summarize(["│ LOW      │ x │\n", "│ INFO     │ y │\n"], 0, "en")
    assert mood == "happy" and "2 minor finding(s)" in message
    assert summarize(["Error: 8.8.8.8 is outside the authorized scope 'lab'.\n"], 1, "en")[0] == "alert"
    mood, message = summarize(["│ Firewall confirmed │\n"], 0, "es")
    assert mood == "alert" and "Firewall confirmado" in message
    assert any(message.startswith(line.split("{")[0]) for line in SAY["es"]["firewall_yes"])
    mood, message = summarize(["│ 45.33.32.156 │ 22 │ 138 CVE-2006-20001, CVE-2007-4723 │\n"], 0, "en")
    assert mood == "alert" and "138" in message
    assert "5 devices" in summarize(["── Network map ──\n", "3 live hosts.\n", "2 live hosts.\n"], 0, "en")[1]


def test_tux_has_every_line_in_both_languages():
    from networkografo.ui.gui import SAY

    assert set(SAY["es"]) == set(SAY["en"])


def test_scope_editor_helpers(tmp_path):
    from networkografo.ui.gui import parse_networks, write_scope
    from networkografo.core.scope import load_scope

    networks, bad = parse_networks("192.168.1.0/24\n\n10.0.0.5, 10.0.0.0/8\n")
    assert networks == ["192.168.1.0/24", "10.0.0.5/32", "10.0.0.0/8"] and bad is None
    assert parse_networks("192.168.1.0/24\nnot-a-net")[1] == "not-a-net"

    path = tmp_path / "scope.toml"
    write_scope(["192.168.1.0/24"], ["192.168.1.1/32"], path)
    scope = load_scope(path)
    assert [str(n) for n in scope.allowed] == ["192.168.1.0/24"] and [str(n) for n in scope.excluded] == ["192.168.1.1/32"]
