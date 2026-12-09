from networkografo.recon.context import (
    classify_nat,
    parse_linux_default_route,
    parse_macos_default_route,
    parse_resolv_conf,
)


def test_linux_default_route():
    text = "default via 192.168.1.254 dev wlan0 proto dhcp metric 600\n"
    assert parse_linux_default_route(text) == "192.168.1.254"


def test_linux_without_default_route():
    assert parse_linux_default_route("10.0.0.0/8 dev tun0 scope link\n") is None


def test_macos_default_route():
    text = "   route to: default\ndestination: default\n    gateway: 10.0.0.1\n  interface: en0\n"
    assert parse_macos_default_route(text) == "10.0.0.1"


def test_resolv_conf():
    text = "# comment\nnameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 1.1.1.1\nsearch lab\n"
    assert parse_resolv_conf(text) == ["1.1.1.1", "8.8.8.8"]


def test_nat_from_private_network():
    nat, notes = classify_nat("192.168.1.50", "201.141.10.20")
    assert nat == "nat"
    assert "201.141.10.20" in notes[-1]


def test_no_nat_with_public_ip():
    nat, _ = classify_nat("201.141.10.20", "201.141.10.20")
    assert nat == "none"


def test_cgnat_warning():
    nat, notes = classify_nat("100.72.3.4", "201.141.10.20")
    assert nat == "nat"
    assert "carrier-grade NAT" in notes[0]


def test_public_ip_not_checked():
    nat, notes = classify_nat("192.168.1.50", None, public_ip_checked=False)
    assert nat == "unknown"
    assert "--no-public-ip" in notes[-1]


def test_no_local_ip():
    nat, _ = classify_nat(None, "201.141.10.20")
    assert nat == "unknown"
