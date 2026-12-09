from networkografo.recon.visibility import Facts, assess, is_vpn_name, parse_ss
from networkografo.ui.gui import summarize


def facts(**overrides):
    base = dict(hostname="kali", username="alan", local_ip="192.168.1.50", vpn_interfaces=[], proxies={},
                dns_servers=["192.168.1.1"], firewall_enabled=True, listening=[], ipv6_global=False)
    base.update(overrides)
    return Facts(**base)


def test_hidden_machine_is_ninja():
    report = assess(facts(vpn_interfaces=["wg0"], proxies={"https": "http://proxy:3128"},
                          dns_servers=["9.9.9.9"], public_ip="185.1.1.1", public_tags=["vpn"], public_ports=[]))
    assert report.score >= 80 and report.level == "ninja"


def test_exposed_machine():
    report = assess(facts(local_ip="45.33.32.10", firewall_enabled=False, hostname="alan-laptop",
                          listening=[("0.0.0.0", 445), ("0.0.0.0", 3389), ("::", 22), ("0.0.0.0", 5900)],
                          dns_servers=["8.8.8.8"], public_ip="45.33.32.10", public_tags=[], public_ports=[3389]))
    assert report.level == "exposed"
    names = {check.name: check.status for check in report.checks}
    assert names["NAT"] == "bad" and names["Local firewall"] == "bad" and names["Device name"] == "warn"
    assert names["Ports on your public IP"] == "bad"


def test_loopback_listeners_do_not_count():
    report = assess(facts(listening=[("127.0.0.1", 11434), ("::1", 5432)]))
    assert next(c for c in report.checks if c.name == "Listening services").status == "good"


def test_firewall_softens_listening_ports():
    many = [("0.0.0.0", port) for port in range(49660, 49672)]
    with_fw = next(c for c in assess(facts(listening=many)).checks if c.name == "Listening services")
    without_fw = next(c for c in assess(facts(listening=many, firewall_enabled=False)).checks
                      if c.name == "Listening services")
    assert with_fw.points > without_fw.points


def test_ipv6_leak_warning_on_vpn():
    report = assess(facts(vpn_interfaces=["tun0"], ipv6_global=True))
    assert next(c for c in report.checks if c.name == "IPv6").status == "warn"


def test_vpn_names_and_ss_parsing():
    assert is_vpn_name("WireGuard Tunnel") and is_vpn_name("tun0") and is_vpn_name("PANGP Virtual Ethernet")
    assert not is_vpn_name("Wi-Fi") and not is_vpn_name("Ethernet")
    assert parse_ss("LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::1]:631 [::]:*\n") == [
        ("0.0.0.0", 22), ("::1", 631)]


def test_tux_talks_about_visibility_vulns_and_cleaning():
    mood, message = summarize(["Visibility score: 44/100 (visible)\n"], 0, "es")
    assert mood == "alert" and "44/100" in message
    assert summarize(["Visibility score: 90/100 (ninja)\n"], 0, "en")[0] == "happy"
    mood, message = summarize(["Known vulnerabilities (4) · CVSS 4+\n", "2 have a public exploit: patch\n"], 0, "en")
    assert mood == "alert" and "4 known" in message and "2 with a public exploit" in message
    assert "3 file" in summarize(["Deleted 3 files (10 KB).\n"], 0, "en")[1]
