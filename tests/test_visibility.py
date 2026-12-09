from networkgrafo.recon.visibility import Facts, assess, is_vpn_name, parse_ss
from networkgrafo.ui.gui import summarize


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


def test_tux_talks_about_visibility_and_vulns():
    mood, message = summarize({"visibility": {"score": 44, "level": "visible"}}, 0, "es")
    assert mood == "alert" and "44/100" in message
    assert summarize({"visibility": {"score": 90, "level": "ninja"}}, 0, "en")[0] == "happy"
    mood, message = summarize({"vulns": {"count": 4, "exploits": 2}}, 0, "en")
    assert mood == "alert" and "4 known" in message and "2 with a public exploit" in message
    assert summarize({"vulns": {"count": 0, "exploits": 0}}, 0, "en")[0] == "happy"


def test_visibility_speaks_spanish():
    from networkgrafo.core.i18n import set_lang

    set_lang("es")
    report = assess(facts(vpn_interfaces=["NordVPN (NordLynx)"], dns_servers=["8.8.8.8"]))
    checks = {check.key: check for check in report.checks}
    assert checks["vpn"].detail == "Activa: NordVPN (NordLynx)"
    assert checks["firewall"].name == "Firewall del equipo"
    assert "ve cada dominio" in checks["dns"].detail


def test_vpn_labels():
    from networkgrafo.recon.visibility import vpn_label

    assert vpn_label("NordLynx") == "NordVPN (NordLynx)"
    assert vpn_label("Ethernet 3", "Cisco AnyConnect Secure Mobility Client Virtual Miniport") ==         "Cisco AnyConnect (Ethernet 3)"
    assert vpn_label("wg0") == "WireGuard (wg0)"
