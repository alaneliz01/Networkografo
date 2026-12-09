from pathlib import Path

import pytest

from networkografo.core.nmap import NmapError, parse_nmap_xml

FIXTURE = Path(__file__).parent / "fixtures" / "nmap_ports.xml"


def test_parse_hosts_and_ports():
    result = parse_nmap_xml(FIXTURE.read_text(encoding="utf-8"))

    assert result.command.startswith("nmap -sV")
    assert len(result.hosts) == 2

    host = result.hosts[0]
    assert host.address == "192.168.56.101"
    assert host.state == "up"
    assert host.mac == "08:00:27:AA:BB:CC"
    assert host.vendor == "Oracle VirtualBox virtual NIC"
    assert host.hostnames == ["metasploitable.lab"]
    assert [(p.port, p.service) for p in host.ports] == [(21, "ftp"), (22, "ssh")]
    assert host.ports[0].product == "vsftpd"
    assert host.ports[0].version == "2.3.4"

    assert result.hosts[1].ports == []


def test_parse_reasons_os_trace_and_extraports():
    xml = (Path(__file__).parent / "fixtures" / "nmap_inventory.xml").read_text(encoding="utf-8")
    (host,) = parse_nmap_xml(xml).hosts
    telnet = host.ports[0]
    assert (telnet.reason, telnet.reason_ttl, telnet.reason_ip) == ("admin-prohibited", 254, "10.0.0.1")
    assert host.extraports[0].state == "filtered" and host.extraports[0].count == 97
    assert host.extraports[0].reasons == {"no-responses": 97}
    assert host.os == "Fortinet FortiGate 100D firewall" and host.os_type == "firewall" and host.os_accuracy == 96
    assert [(h.ttl, h.address) for h in host.hops] == [(1, "192.168.1.1"), (2, "10.0.0.1"), (3, "10.10.20.5")]
    assert host.hops[1].hostname == "core.lab" and host.hops[0].rtt_ms == 1.2


def test_invalid_xml():
    with pytest.raises(NmapError):
        parse_nmap_xml("not xml")
