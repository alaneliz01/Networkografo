from pathlib import Path

import pytest

from networkografo.nmap import NmapError, parse_nmap_xml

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


def test_invalid_xml():
    with pytest.raises(NmapError):
        parse_nmap_xml("not xml")
