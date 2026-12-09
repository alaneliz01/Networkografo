import json

import pytest

from networkografo.recon import shodan
from networkografo.ui.gui import build_command, is_alert, reaction_for
from networkografo.analysis.rules import analyze_scan


def test_only_public_ips(monkeypatch):
    with pytest.raises(shodan.ShodanError, match="not a public IP"):
        shodan.lookup("192.168.1.10")


def test_internetdb_found(monkeypatch):
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    calls = []

    def fake_get(url, timeout):
        calls.append(url)
        return {"ip": "45.33.32.156", "ports": [80, 22, 23], "hostnames": ["scanme.nmap.org"],
                "tags": ["cloud"], "vulns": ["CVE-2023-0002", "CVE-2021-0001"], "cpes": []}

    monkeypatch.setattr(shodan, "_get", fake_get)
    result = shodan.lookup("45.33.32.156")
    assert calls == ["https://internetdb.shodan.io/45.33.32.156"]
    assert result.found and result.source == "internetdb"
    assert result.ports == [22, 23, 80]
    assert result.vulns == ["CVE-2021-0001", "CVE-2023-0002"]
    # the built-in rules grade what Shodan sees
    assert {f.rule for f in analyze_scan({"hosts": [result.as_scan_host()]})} >= {"telnet", "http-cleartext", "ssh"}


def test_internetdb_not_found(monkeypatch):
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    monkeypatch.setattr(shodan, "_get", lambda url, timeout: None)
    assert shodan.lookup("8.8.4.4").found is False


def test_api_key_uses_full_api(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "test-key")
    seen = {}

    def fake_get(url, timeout):
        seen["url"] = url
        return {"ports": [443], "hostnames": [], "org": "Example Org", "os": None,
                "vulns": {"CVE-2020-1": {}}, "data": [{"port": 443, "transport": "tcp", "product": "nginx", "version": "1.18"}]}

    monkeypatch.setattr(shodan, "_get", fake_get)
    result = shodan.lookup("1.1.1.1")
    assert seen["url"].startswith("https://api.shodan.io/shodan/host/1.1.1.1?") and "key=test-key" in seen["url"]
    assert result.source == "shodan" and result.org == "Example Org" and result.vulns == ["CVE-2020-1"]
    assert result.as_scan_host()["ports"][0]["product"] == "nginx"


def test_public_ips_from_results(tmp_path):
    (tmp_path / "context-1.json").write_text(json.dumps({"public_ip": "203.0.113.25"}))
    (tmp_path / "ports-1.json").write_text(json.dumps({"hosts": [
        {"address": "45.33.32.156", "state": "up"}, {"address": "192.168.1.5", "state": "up"},
        {"address": "8.8.8.8", "state": "down"}]}))
    (tmp_path / "broken.json").write_text("{not json")
    # 203.0.113.0/24 is documentation space, not global, so only scanme counts
    assert shodan.public_ips_from_results(tmp_path) == ["45.33.32.156"]


def test_gui_penguin_reactions():
    assert reaction_for("map") == "scanning"
    assert reaction_for("analyze") == "working"
    assert is_alert("│ CRITICAL │ 10.0.0.5")
    assert is_alert("138 CVE-2006-20001")
    assert not is_alert("│ INFO     │ SSH exposed")
    assert build_command("shodan", "", "off", "es", False, False, None)[-1] == "shodan"
